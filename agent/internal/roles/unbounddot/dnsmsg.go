package unbounddot

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// A minimal DNS client: one UDP question, A or AAAA answers read back. It exists for two read-only questions this role must ask for
// itself: "does the plain resolver answer a real recursive query" and "to what does this name resolve from a given server".

const (
	typeA    = 1
	typeAAAA = 28
)

func buildQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	var b []byte
	b = binary.BigEndian.AppendUint16(b, id)
	b = binary.BigEndian.AppendUint16(b, 0x0100) // RD
	b = binary.BigEndian.AppendUint16(b, 1)
	b = append(b, 0, 0, 0, 0, 0, 0)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" || len(l) > 63 {
			return nil, fmt.Errorf("bad name %q", name)
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, 1)
	return b, nil
}

func skipName(m []byte, off int) (int, error) {
	for hops := 0; hops < 128; hops++ {
		if off >= len(m) {
			return 0, errors.New("truncated name")
		}
		l := int(m[off])
		switch {
		case l == 0:
			return off + 1, nil
		case l&0xC0 == 0xC0:
			return off + 2, nil
		case l&0xC0 != 0:
			return 0, errors.New("bad label")
		}
		off += 1 + l
	}
	return 0, errors.New("name too long")
}

// parseAnswers returns the response code and every A and AAAA address of the answer section.
func parseAnswers(m []byte, id uint16) (rcode int, ips []net.IP, err error) {
	if len(m) < 12 || binary.BigEndian.Uint16(m) != id || m[2]&0x80 == 0 {
		return 0, nil, errors.New("not a DNS response to this query")
	}
	if m[2]&0x02 != 0 {
		return 0, nil, errors.New("the response was truncated")
	}
	rcode = int(m[3] & 0x0f)
	qd, an := int(binary.BigEndian.Uint16(m[4:])), int(binary.BigEndian.Uint16(m[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		if off, err = skipName(m, off); err != nil {
			return 0, nil, err
		}
		off += 4
	}
	for i := 0; i < an; i++ {
		if off, err = skipName(m, off); err != nil {
			return 0, nil, err
		}
		if off+10 > len(m) {
			return 0, nil, errors.New("truncated record")
		}
		t, rdl := binary.BigEndian.Uint16(m[off:]), int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		if off+rdl > len(m) {
			return 0, nil, errors.New("truncated record data")
		}
		switch {
		case t == typeA && rdl == 4, t == typeAAAA && rdl == 16:
			ips = append(ips, net.IP(append([]byte(nil), m[off:off+rdl]...)))
		}
		off += rdl
	}
	return rcode, ips, nil
}

// queryUDP asks one server (host:port) and returns the response code and the addresses.
func queryUDP(ctx context.Context, server, name string, qtype uint16) (int, []net.IP, error) {
	var idb [2]byte
	t := time.Now().UnixNano()
	idb[0], idb[1] = byte(t), byte(t>>8)^byte(t>>20)
	id := binary.BigEndian.Uint16(idb[:])
	q, err := buildQuery(id, name, qtype)
	if err != nil {
		return 0, nil, err
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	c, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return 0, nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := c.Write(q); err != nil {
		return 0, nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return 0, nil, err
	}
	return parseAnswers(buf[:n], id)
}

// AskA asks one DNS server for a name's address. resolved is true for a real answer; err only when nothing valid came back.
func AskA(ctx context.Context, server, name string) (resolved bool, err error) {
	rc, ips, err := queryUDP(ctx, server, name, typeA)
	return err == nil && rc == 0 && len(ips) > 0, err
}
