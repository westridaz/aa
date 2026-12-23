package dnsprobe

// DNS-over-QUIC health probe (RFC 9250).
//
// What a pass means. The endpoint completed a QUIC handshake over TLS 1.3 with a
// certificate valid for the configured name, negotiated the "doq" ALPN protocol,
// accepted a DoQ query on a client-initiated bidirectional stream and answered
// it with a well-formed DNS response on that stream, followed by the stream's
// FIN. A listening UDP socket proves none of that and is never treated as
// readiness. As with the other probes, the response code is not judged: SERVFAIL
// or REFUSED show transport availability, not that recursion works.
//
// Why this is strict where the DoT probe is lenient. RFC 9250 makes ALPN
// mandatory, forbids a non-zero message ID, and requires the FIN after the
// response, so each of those is checked rather than tolerated:
//
//   - TLS 1.3 minimum (QUIC requires it) and the ALPN token "doq" must be the
//     one negotiated; a server that negotiates nothing or anything else is not
//     a DoQ service.
//   - 0-RTT is never used: no session cache, no early data, and a connection
//     that reports early data is refused.
//   - The query goes out with message ID 0 and the response must carry ID 0.
//   - One 2-byte length prefix, exactly that many bytes, then end of stream.
//     Short, long and trailing data are all refused.
//   - There is no fallback to DoT, plain DNS or any other protocol.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"
)

// ALPNDoQ is the IANA-registered ALPN token for DNS-over-QUIC (RFC 9250).
const ALPNDoQ = "doq"

// DoQ is the --proto value that selects this probe. ParseProto does not accept
// it: like DoH it is dispatched on its own, because it needs a TLS name.
const DoQ = "doq"

// doqNoError is DOQ_NO_ERROR (RFC 9250 section 4.3), used when closing cleanly.
const doqNoError quic.ApplicationErrorCode = 0x0

// doqOptions are the knobs tests need; production callers use ProbeDoQ, which
// leaves every one at its safe default (system trust store).
type doqOptions struct {
	roots *x509.CertPool                  // nil: the system trust store
	seen  func(tls.ConnectionState) error // called after the normal verification succeeded; nil in the ordinary probes
}

// ProbeDoQ checks a DNS-over-QUIC endpoint. addr must be an IP literal and
// port: the probe connects to that backend directly and never resolves a name,
// so it does not depend on the DNS service it is checking and never goes
// through the VIP. tlsName is used for SNI and for verifying the certificate.
func ProbeDoQ(addr, tlsName, name string, timeout time.Duration, avoid []net.IP) error {
	return probeDoQ(addr, tlsName, name, timeout, avoid, doqOptions{})
}

func probeDoQ(addr, tlsName, name string, timeout time.Duration, avoid []net.IP, o doqOptions) error {
	if name == "" {
		name = DefaultName
	}
	if timeout <= 0 {
		return errors.New("probe timeout must be positive")
	}
	sni, err := ValidTLSName(tlsName)
	if err != nil {
		return err
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return fmt.Errorf("probe address %q must be an IP address and port: the probe does not resolve names", addr)
	}
	target := net.UDPAddrFromAddrPort(ap)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()

	// A bound UDP socket we own, so the source address can avoid the VIP exactly
	// as the TCP-based probes do, and so every path can release it.
	network := "udp4"
	if ap.Addr().Unmap().Is6() {
		network = "udp6"
	}
	var laddr *net.UDPAddr
	if src := sourceAvoiding(addr, avoid); src != nil {
		laddr = &net.UDPAddr{IP: src}
	}
	pc, err := net.ListenUDP(network, laddr)
	if err != nil {
		return fmt.Errorf("DoQ probe socket: %w", err)
	}
	defer pc.Close()
	tr := &quic.Transport{Conn: pc}
	defer tr.Close()

	conn, err := tr.Dial(ctx, target, &tls.Config{
		ServerName:       sni, // SNI and hostname verification, whatever address was dialled
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{ALPNDoQ},
		RootCAs:          o.roots, // nil means the system trust store
		VerifyConnection: o.seen,
		// No ClientSessionCache: nothing is resumed, so there is no 0-RTT.
	}, &quic.Config{
		HandshakeIdleTimeout:  timeout,
		MaxIdleTimeout:        timeout,
		Allow0RTT:             false,
		EnableDatagrams:       false,
		MaxIncomingStreams:    -1, // the server has no reason to open streams to a client
		MaxIncomingUniStreams: -1,
	})
	if err != nil {
		return fmt.Errorf("QUIC handshake with %s (as %s): %w", addr, sni, describeQUIC(err))
	}
	defer conn.CloseWithError(doqNoError, "")

	st := conn.ConnectionState()
	if st.Used0RTT {
		return errors.New("the connection used 0-RTT early data, which the probe never offers")
	}
	if st.TLS.Version != tls.VersionTLS13 {
		return fmt.Errorf("negotiated TLS version %#04x, QUIC requires TLS 1.3", st.TLS.Version)
	}
	if got := st.TLS.NegotiatedProtocol; got != ALPNDoQ {
		if got == "" {
			return fmt.Errorf("server negotiated no ALPN protocol, DoQ requires %q", ALPNDoQ)
		}
		return fmt.Errorf("server negotiated the incompatible ALPN protocol %q, not %q", got, ALPNDoQ)
	}

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("opening the query stream: %w", describeQUIC(err))
	}
	if err := stream.SetDeadline(deadline); err != nil {
		return err
	}

	// RFC 9250 section 4.2.1: the message ID is 0 on the wire.
	query := Query(0, name)
	frame := make([]byte, 2, 2+len(query))
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	frame = append(frame, query...)
	if _, err := stream.Write(frame); err != nil {
		return fmt.Errorf("sending the query: %w", describeQUIC(err))
	}
	// RFC 9250 section 4.2: the client sends FIN after its single query.
	if err := stream.Close(); err != nil {
		return fmt.Errorf("finishing the query stream: %w", describeQUIC(err))
	}

	resp, err := readDoQResponse(stream)
	if err != nil {
		return err
	}
	return ValidTCP(resp, 0, query)
}

// readDoQResponse reads exactly one length-prefixed message and then requires
// the end of the stream. The prefix bounds the message at 65535 bytes, so no
// response can make the probe buffer more than that.
func readDoQResponse(s *quic.Stream) ([]byte, error) {
	var lb [2]byte
	if _, err := io.ReadFull(s, lb[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the server closed the stream without sending a response")
		}
		return nil, fmt.Errorf("reading the response length: %w", describeQUIC(err))
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n == 0 {
		return nil, errors.New("the response has a zero length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(s, body); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("the response is truncated: its length says %d bytes and the stream ended early", n)
		}
		return nil, fmt.Errorf("reading the response: %w", describeQUIC(err))
	}
	var extra [1]byte
	switch k, err := s.Read(extra[:]); {
	case k > 0:
		return nil, errors.New("the stream carries data after the response")
	case errors.Is(err, io.EOF):
		return body, nil
	default:
		return nil, fmt.Errorf("the server did not finish the stream after the response: %w", describeQUIC(err))
	}
}

// describeQUIC puts the QUIC error classes into words an operator can act on.
// The original error stays wrapped for errors.Is and errors.As.
func describeQUIC(err error) error {
	var (
		app  *quic.ApplicationError
		str  *quic.StreamError
		idle *quic.IdleTimeoutError
		hs   *quic.HandshakeTimeoutError
		tp   *quic.TransportError
	)
	switch {
	case errors.As(err, &hs):
		return fmt.Errorf("handshake timed out: %w", err)
	case errors.As(err, &idle):
		return fmt.Errorf("connection timed out: %w", err)
	case errors.As(err, &app):
		return fmt.Errorf("the server closed the connection (application error): %w", err)
	case errors.As(err, &str):
		return fmt.Errorf("the stream was reset: %w", err)
	case errors.As(err, &tp):
		return fmt.Errorf("QUIC transport error: %w", err)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("timed out: %w", err)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("timed out: %w", err)
	}
	return err
}
