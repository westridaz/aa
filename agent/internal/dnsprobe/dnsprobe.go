// Package dnsprobe sends one hand-built DNS query and reports whether a valid
// DNS response came back. It is the keepalived health check, over UDP or over
// TCP (RFC 1035 section 4.2.2: a two-byte length, then the message).
//
// The two transports never stand in for each other: a TCP probe that fails is
// a failure, it does not retry over UDP. A server that answers UDP but not TCP
// must be taken out of the TCP virtual service, and the reverse.
package dnsprobe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Query builds a standard A query for name with the given ID.
func Query(id uint16, name string) []byte {
	buf := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(buf[0:], id)
	binary.BigEndian.PutUint16(buf[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(buf[4:], 1)      // QDCOUNT
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" {
			continue
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)          // root
	buf = append(buf, 0, 1, 0, 1) // QTYPE A, QCLASS IN
	return buf
}

// Valid checks that resp is a response to the query with id: QR bit set,
// matching ID, at least a header.
func Valid(resp []byte, id uint16) bool {
	if len(resp) < 12 {
		return false
	}
	if binary.BigEndian.Uint16(resp[0:]) != id {
		return false
	}
	return resp[2]&0x80 != 0
}

// Probe sends a query to addr and waits up to timeout for a valid answer.
func Probe(addr, name string, timeout time.Duration) error {
	return ProbeAvoiding(addr, name, timeout, nil)
}

// SourceFor picks the local address to send to target from when the kernel's own
// choice would be one of avoid (a virtual IP this host holds). It returns nil to
// leave the choice to the kernel: target is not IPv6, or nothing better exists.
func SourceFor(target net.IP, avoid []net.IP, addrs []net.Addr) net.IP {
	if target == nil || target.To4() != nil || len(avoid) == 0 {
		return nil
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.To4() != nil || !ipn.IP.IsGlobalUnicast() {
			continue
		}
		skip := false
		for _, v := range avoid {
			if v.Equal(ipn.IP) {
				skip = true
			}
		}
		if !skip && ipn.Contains(target) {
			return ipn.IP
		}
	}
	return nil
}

// ProbeAvoiding is Probe, but never sends from one of the avoid addresses. A
// load-balancer director holds its VIP on the same network card as its real
// address; if the VIP became the source, a backend that holds the VIP on lo
// would reply to itself and the probe would time out.
func ProbeAvoiding(addr, name string, timeout time.Duration, avoid []net.IP) error {
	if name == "" {
		name = DefaultName
	}
	d := net.Dialer{Timeout: timeout}
	if src := sourceAvoiding(addr, avoid); src != nil {
		d.LocalAddr = &net.UDPAddr{IP: src}
	}
	conn, err := d.Dial("udp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return err
	}
	id := binary.BigEndian.Uint16(idb[:])
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := conn.Write(Query(id, name)); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return err
	}
	if !Valid(buf[:n], id) {
		return errors.New("not a valid DNS response")
	}
	return nil
}

// DefaultName is queried when the caller names nothing.
const DefaultName = "a.root-servers.net."

// sourceAvoiding returns the local address to send from, or nil to let the
// kernel choose; shared by both transports so the VIP is avoided the same way.
func sourceAvoiding(addr string, avoid []net.IP) net.IP {
	if len(avoid) == 0 {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	ta := net.ParseIP(host)
	if ta == nil {
		return nil
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	return SourceFor(ta, avoid, addrs)
}

// Transport names for ProbeProto.
const (
	UDP = "udp"
	TCP = "tcp"
	DoT = "dot"
)

// ParseProto validates the --proto value. The empty string means UDP, which is
// what probe-dns always did, so existing keepalived configs keep working.
func ParseProto(s string) (string, error) {
	switch strings.ToLower(s) {
	case "", UDP:
		return UDP, nil
	case TCP:
		return TCP, nil
	case DoT:
		return DoT, nil
	}
	return "", fmt.Errorf("unsupported probe protocol %q (use udp, tcp or dot)", s)
}

// ProbeProto runs the probe for exactly the transport asked for.
func ProbeProto(proto, addr, name string, timeout time.Duration, avoid []net.IP) error {
	p, err := ParseProto(proto)
	if err != nil {
		return err
	}
	if p == DoT {
		return errors.New("the dot probe needs a TLS name: use ProbeDoT")
	}
	if p == TCP {
		return ProbeTCPAvoiding(addr, name, timeout, avoid)
	}
	return ProbeAvoiding(addr, name, timeout, avoid)
}

// ValidTCP checks one DNS-over-TCP response message (length prefix already
// removed) against the query that was sent. Stricter than Valid on purpose: a
// TCP server that accepts the connection but is not a DNS server, or is
// confused, must not look healthy.
//
//   - at least a header, matching transaction ID, QR set, opcode QUERY
//   - TC clear: a truncated answer over TCP is a broken server
//   - exactly one question, equal to ours (name compared case-insensitively,
//     since some resolvers randomise case)
//
// The response code follows the existing UDP policy: any code proves the server
// is a working DNS server that parsed and answered the query, so it is accepted.
// Changing that is a policy decision for both transports, not for this probe.
func ValidTCP(resp []byte, id uint16, query []byte) error {
	if len(resp) < 12 {
		return fmt.Errorf("response of %d bytes is shorter than a DNS header", len(resp))
	}
	if got := binary.BigEndian.Uint16(resp[0:]); got != id {
		return fmt.Errorf("transaction ID %#04x does not match the query %#04x", got, id)
	}
	flags := binary.BigEndian.Uint16(resp[2:])
	if flags&0x8000 == 0 {
		return errors.New("QR bit not set: this is not a response")
	}
	if op := (flags >> 11) & 0xf; op != 0 {
		return fmt.Errorf("opcode %d in the response, expected QUERY", op)
	}
	if flags&0x0200 != 0 {
		return errors.New("TC bit set on a TCP response")
	}
	if qd := binary.BigEndian.Uint16(resp[4:]); qd != 1 {
		return fmt.Errorf("response carries %d questions, expected 1", qd)
	}
	want := query[12:]
	if len(resp)-12 < len(want) || !bytes.EqualFold(resp[12:12+len(want)], want) {
		return errors.New("response question does not match the query")
	}
	return nil
}

// ProbeTCP is ProbeTCPAvoiding with nothing to avoid.
func ProbeTCP(addr, name string, timeout time.Duration) error {
	return ProbeTCPAvoiding(addr, name, timeout, nil)
}

// ProbeTCPAvoiding sends one A query over TCP and validates the answer. One
// deadline bounds connect, write and read together, so a server that accepts and
// then stalls or trickles bytes cannot hold the check (and keepalived's child
// process) longer than timeout. The connection is closed on every path.
func ProbeTCPAvoiding(addr, name string, timeout time.Duration, avoid []net.IP) error {
	if name == "" {
		name = DefaultName
	}
	if timeout <= 0 {
		return errors.New("probe timeout must be positive")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := net.Dialer{}
	if src := sourceAvoiding(addr, avoid); src != nil {
		d.LocalAddr = &net.TCPAddr{IP: src}
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	return exchangeFramed(conn, name)
}

// exchangeFramed sends one A query over an already connected stream (plain TCP
// or TLS) with DNS-over-TCP framing and validates the answer. The caller owns
// the connection and its deadline. Shared by the TCP and DoT probes.
func exchangeFramed(conn io.ReadWriter, name string) error {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return err
	}
	id := binary.BigEndian.Uint16(idb[:])
	query := Query(id, name)
	// Length prefix and message in one write: one segment, no Nagle stall.
	frame := make([]byte, 2, 2+len(query))
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	frame = append(frame, query...)
	if _, err := conn.Write(frame); err != nil {
		return fmt.Errorf("sending the query: %w", err)
	}
	// io.ReadFull keeps reading across partial and fragmented segments and fails
	// with ErrUnexpectedEOF if the peer closes early.
	var lenb [2]byte
	if _, err := io.ReadFull(conn, lenb[:]); err != nil {
		return fmt.Errorf("reading the response length: %w", err)
	}
	n := int(binary.BigEndian.Uint16(lenb[:]))
	if n < 12 {
		return fmt.Errorf("response length prefix %d is shorter than a DNS header", n)
	}
	resp := make([]byte, n)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("reading the response (%d bytes announced): %w", n, err)
	}
	return ValidTCP(resp, id, query)
}
