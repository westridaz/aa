package dnsprobe

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeTCPDNS is a real DNS-over-TCP listener on the loopback. handler gets
// each accepted connection and the decoded query; it owns the conn and the
// fixture closes it afterwards, recording whether the client had closed first.
type fakeTCPDNS struct {
	ln              net.Listener
	mu              sync.Mutex
	accepted        int
	closedByClient  int
	handshakeFailed int
	wg              sync.WaitGroup
}

// listen opens a loopback listener. A sandbox without an IPv6 loopback cannot
// run the IPv6 fixtures; in CI that is a failure, never a silent skip, because
// the IPv6 path must be exercised there.
func listen(t *testing.T, network, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		if strings.HasSuffix(network, "6") && os.Getenv("CI") == "" {
			t.Skipf("no IPv6 loopback here (%v); CI requires it", err)
		}
		t.Fatalf("cannot listen on %s %s: %v", network, addr, err)
	}
	return ln
}

func startTCP(t *testing.T, network, addr string, handler func(c net.Conn, q []byte)) *fakeTCPDNS {
	t.Helper()
	return serve(t, listen(t, network, addr), handler)
}

// serve runs the fixture on ln. For a TLS listener the handshake is completed
// first; a failed handshake is counted and the handler is not called.
func serve(t *testing.T, ln net.Listener, handler func(c net.Conn, q []byte)) *fakeTCPDNS {
	t.Helper()
	f := &fakeTCPDNS{ln: ln}
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.accepted++
			f.mu.Unlock()
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
					if err := tc.Handshake(); err != nil {
						f.mu.Lock()
						f.handshakeFailed++
						f.mu.Unlock()
						return
					}
				}
				q, _ := readFrame(c)
				handler(c, q)
				// After the handler, a client that cleaned up has closed its end: EOF, not a timeout.
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Read(make([]byte, 1)); err == io.EOF {
					f.mu.Lock()
					f.closedByClient++
					f.mu.Unlock()
				}
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); f.wg.Wait() })
	return f
}

func (f *fakeTCPDNS) addr() string { return f.ln.Addr().String() }

func readFrame(c net.Conn) ([]byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return nil, err
	}
	q := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(c, q)
	return q, err
}

// reply builds a well-formed response to q, then lets mutate break it.
func reply(q []byte, mutate func(r []byte) []byte) []byte {
	r := append([]byte(nil), q...)
	r[2], r[3] = 0x81, 0x80 // QR RD RA, NOERROR
	r = append(r, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1)
	binary.BigEndian.PutUint16(r[6:], 1) // ANCOUNT
	if mutate != nil {
		r = mutate(r)
	}
	return r
}

func send(c net.Conn, msg []byte) {
	f := make([]byte, 2, 2+len(msg))
	binary.BigEndian.PutUint16(f, uint16(len(msg)))
	_, _ = c.Write(append(f, msg...))
}

func good(c net.Conn, q []byte) { send(c, reply(q, nil)) }

func TestTCPProbeSucceedsOverIPv4(t *testing.T) {
	s := startTCP(t, "tcp4", "127.0.0.1:0", good)
	if err := ProbeTCP(s.addr(), "example.com.", 2*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestTCPProbeSucceedsOverIPv6(t *testing.T) {
	s := startTCP(t, "tcp6", "[::1]:0", good)
	if err := ProbeTCP(s.addr(), "example.com.", 2*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestTCPProbeSendsAProperlyFramedQuery(t *testing.T) {
	got := make(chan []byte, 1)
	s := startTCP(t, "tcp4", "127.0.0.1:0", func(c net.Conn, q []byte) { got <- q; good(c, q) })
	if err := ProbeTCP(s.addr(), "Example.COM.", 2*time.Second); err != nil {
		t.Fatal(err)
	}
	q := <-got
	if len(q) < 12 || q[2]&0x80 != 0 || binary.BigEndian.Uint16(q[4:]) != 1 {
		t.Fatalf("not a one-question query: % x", q)
	}
}

// 3 and 4: the two transports are independent and never stand in for each other.
func TestUDPWorksWhileTCPIsUnavailable(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			buf[2] |= 0x80
			_, _ = pc.WriteTo(buf[:n], a)
		}
	}()
	addr := pc.LocalAddr().String() // same port number, nothing on TCP
	if err := ProbeProto("udp", addr, "example.com.", time.Second, nil); err != nil {
		t.Fatalf("UDP must work: %v", err)
	}
	if err := ProbeProto("tcp", addr, "example.com.", time.Second, nil); err == nil {
		t.Fatal("TCP must fail: only UDP answers, and there is no fallback to it")
	}
}

func TestTCPWorksWhileUDPIsUnavailable(t *testing.T) {
	s := startTCP(t, "tcp4", "127.0.0.1:0", good)
	if err := ProbeProto("tcp", s.addr(), "example.com.", time.Second, nil); err != nil {
		t.Fatalf("TCP must work: %v", err)
	}
	if err := ProbeProto("udp", s.addr(), "example.com.", 300*time.Millisecond, nil); err == nil {
		t.Fatal("UDP must fail: nothing answers on UDP")
	}
}

func TestTCPAcceptedButNoDNSResponse(t *testing.T) {
	cases := map[string]func(c net.Conn, q []byte){
		"accepts and stays silent": func(c net.Conn, q []byte) { time.Sleep(1500 * time.Millisecond) },
		"closes immediately":       func(c net.Conn, q []byte) {},
		"answers with HTTP":        func(c net.Conn, q []byte) { _, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n")) },
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			s := startTCP(t, "tcp4", "127.0.0.1:0", h)
			start := time.Now()
			if err := ProbeTCP(s.addr(), "example.com.", 400*time.Millisecond); err == nil {
				t.Fatal("a listener that is not a DNS server passed the health check")
			}
			if time.Since(start) > time.Second {
				t.Fatalf("took %v with a 400ms timeout", time.Since(start))
			}
		})
	}
}

func TestTCPResponseValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(r []byte) []byte
		want   string
	}{
		{"wrong transaction id", func(r []byte) []byte { r[0] ^= 0xff; return r }, "transaction ID"},
		{"QR not set", func(r []byte) []byte { r[2] &^= 0x80; return r }, "QR"},
		{"truncated flag", func(r []byte) []byte { r[2] |= 0x02; return r }, "TC"},
		{"wrong opcode", func(r []byte) []byte { r[2] |= 0x28; return r }, "opcode"},
		{"no question", func(r []byte) []byte { r[4], r[5] = 0, 0; return r }, "questions"},
		{"two questions", func(r []byte) []byte { r[5] = 2; return r }, "questions"},
		{"different name", func(r []byte) []byte { r[13] = 'z'; return r }, "question"},
		{"different type", func(r []byte) []byte { r[12+len("example.com.")+1+1] = 28; return r }, "question"},
		{"header only", func(r []byte) []byte { return r[:12] }, "question"},
		{"shorter than a header", func(r []byte) []byte { return r[:7] }, "shorter"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := startTCP(t, "tcp4", "127.0.0.1:0", func(co net.Conn, q []byte) { send(co, reply(q, c.mutate)) })
			err := ProbeTCP(s.addr(), "example.com.", time.Second)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, c.want)
			}
		})
	}
}

// Existing policy: any response code shows a working DNS server.
func TestTCPAcceptsAnyResponseCodeLikeUDP(t *testing.T) {
	for _, rcode := range []byte{0, 2, 3, 5} { // NOERROR SERVFAIL NXDOMAIN REFUSED
		s := startTCP(t, "tcp4", "127.0.0.1:0", func(c net.Conn, q []byte) {
			send(c, reply(q, func(r []byte) []byte { r[3] = 0x80 | rcode; return r }))
		})
		if err := ProbeTCP(s.addr(), "example.com.", time.Second); err != nil {
			t.Fatalf("rcode %d: %v", rcode, err)
		}
	}
}

func TestTCPLengthPrefixProblems(t *testing.T) {
	cases := map[string]func(c net.Conn, q []byte){
		"prefix longer than the data": func(c net.Conn, q []byte) {
			r := reply(q, nil)
			f := []byte{0, 0}
			binary.BigEndian.PutUint16(f, uint16(len(r)+200))
			_, _ = c.Write(append(f, r...)) // then the server closes: the body is short
		},
		"prefix zero":           func(c net.Conn, q []byte) { _, _ = c.Write([]byte{0, 0}) },
		"prefix below a header": func(c net.Conn, q []byte) { _, _ = c.Write([]byte{0, 5, 1, 2, 3, 4, 5}) },
		"one byte of prefix":    func(c net.Conn, q []byte) { _, _ = c.Write([]byte{0x00}) },
		"truncated payload": func(c net.Conn, q []byte) {
			r := reply(q, nil)
			f := []byte{0, 0}
			binary.BigEndian.PutUint16(f, uint16(len(r)))
			_, _ = c.Write(append(f, r[:len(r)-6]...))
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			s := startTCP(t, "tcp4", "127.0.0.1:0", h)
			if err := ProbeTCP(s.addr(), "example.com.", 500*time.Millisecond); err == nil {
				t.Fatal("a malformed frame passed the health check")
			}
		})
	}
}

func TestTCPFragmentedPrefixAndBody(t *testing.T) {
	s := startTCP(t, "tcp4", "127.0.0.1:0", func(c net.Conn, q []byte) {
		r := reply(q, nil)
		frame := make([]byte, 2, 2+len(r))
		binary.BigEndian.PutUint16(frame, uint16(len(r)))
		frame = append(frame, r...)
		// One byte at a time: the prefix and the header arrive in pieces.
		for i := range frame {
			if _, err := c.Write(frame[i : i+1]); err != nil {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	})
	if err := ProbeTCP(s.addr(), "example.com.", 3*time.Second); err != nil {
		t.Fatalf("a correct but fragmented response must pass: %v", err)
	}
}

func TestTCPTrickleCannotOutliveTheDeadline(t *testing.T) {
	s := startTCP(t, "tcp4", "127.0.0.1:0", func(c net.Conn, q []byte) {
		for i := 0; i < 100; i++ { // a valid-looking prefix, then a byte every 100 ms
			if _, err := c.Write([]byte{0x01}); err != nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	start := time.Now()
	if err := ProbeTCP(s.addr(), "example.com.", 500*time.Millisecond); err == nil {
		t.Fatal("expected a timeout")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("the probe ran %v with a 500ms deadline", d)
	}
}

func TestTCPConnectionRefusedAndConnectTimeout(t *testing.T) {
	ln, _ := net.Listen("tcp4", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if err := ProbeTCP(addr, "example.com.", time.Second); err == nil {
		t.Fatal("a refused connection passed")
	}
	// A TEST-NET address: no route or a black hole. Either way it must fail within the bound.
	start := time.Now()
	if err := ProbeTCP("192.0.2.1:53", "example.com.", 400*time.Millisecond); err == nil {
		t.Fatal("an unreachable address passed")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("connect took %v with a 400ms timeout", d)
	}
	if err := ProbeTCP(addr, "example.com.", 0); err == nil {
		t.Fatal("a zero timeout must be refused, not mean 'forever'")
	}
}

func TestTCPConnectionIsClosedOnEveryPath(t *testing.T) {
	handlers := map[string]func(c net.Conn, q []byte){
		"success":   good,
		"bad id":    func(c net.Conn, q []byte) { send(c, reply(q, func(r []byte) []byte { r[0] ^= 1; return r })) },
		"truncated": func(c net.Conn, q []byte) { _, _ = c.Write([]byte{0, 90, 1, 2}) },
		"silent":    func(c net.Conn, q []byte) { time.Sleep(700 * time.Millisecond) },
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			s := startTCP(t, "tcp4", "127.0.0.1:0", h)
			_ = ProbeTCP(s.addr(), "example.com.", 300*time.Millisecond)
			s.ln.Close()
			s.wg.Wait()
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.accepted != 1 || s.closedByClient != 1 {
				t.Fatalf("accepted %d, closed by the probe %d: the connection was left open", s.accepted, s.closedByClient)
			}
		})
	}
}

func TestProtoParsingAndNoFallbackByConstruction(t *testing.T) {
	for in, want := range map[string]string{"": "udp", "udp": "udp", "UDP": "udp", "tcp": "tcp", "TCP": "tcp"} {
		if got, err := ParseProto(in); err != nil || got != want {
			t.Fatalf("ParseProto(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"quic", "tls", "udp,tcp", "both", "sctp"} {
		if _, err := ParseProto(bad); err == nil {
			t.Fatalf("%q must be refused", bad)
		}
		if err := ProbeProto(bad, "127.0.0.1:1", "", time.Second, nil); err == nil {
			t.Fatalf("ProbeProto accepted %q", bad)
		}
	}
}

func TestTCPUsesTheSameSourceAvoidanceAsUDP(t *testing.T) {
	// A loopback target is never IPv6-global, so nothing is chosen and the probe still works.
	s := startTCP(t, "tcp6", "[::1]:0", good)
	if err := ProbeTCPAvoiding(s.addr(), "example.com.", time.Second, []net.IP{net.ParseIP("2001:db8::166")}); err != nil {
		t.Fatal(err)
	}
	if got := sourceAvoiding("[2001:db8::26]:53", nil); got != nil {
		t.Fatal("nothing to avoid, nothing to choose")
	}
	if got := sourceAvoiding("not-an-address", []net.IP{net.ParseIP("2001:db8::166")}); got != nil {
		t.Fatal("an unparsable target is left to the kernel")
	}
}
