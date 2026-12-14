package dnsprobe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/x509"

	"github.com/quic-go/quic-go"
)

// These tests run a real QUIC server (quic-go, in-process, on loopback) with an
// isolated test PKI. Nothing here touches the system trust store, the network
// or any production endpoint. They exercise the probe's real handshake, ALPN,
// stream, framing and cleanup behaviour; they do not prove anything about
// AdGuard Home or a live deployment, which stay live-acceptance items.

type doqSeen struct {
	sni      string
	alpn     string
	version  uint16
	used0RTT bool
	gotQuery bool
	qid      uint16
	qname    []byte
	fin      bool
}

type doqHandler func(c *quic.Conn, s *quic.Stream, q []byte)

type doqServer struct {
	t      *testing.T
	ln     *quic.Listener
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	mu     sync.Mutex
	seen   []doqSeen
	conns  []*quic.Conn
}

func (s *doqServer) addr() string { return s.ln.Addr().String() }

func (s *doqServer) records() []doqSeen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]doqSeen(nil), s.seen...)
}

func (s *doqServer) waitSeen(n int) []doqSeen {
	s.t.Helper()
	for i := 0; i < 300; i++ {
		if r := s.records(); len(r) >= n {
			return r
		}
		time.Sleep(10 * time.Millisecond)
	}
	return s.records()
}

func startDoQ(t *testing.T, laddr string, cfg *tls.Config, h doqHandler) *doqServer {
	t.Helper()
	ln, err := quic.ListenAddr(laddr, cfg.Clone(), &quic.Config{MaxIdleTimeout: 5 * time.Second, Allow0RTT: true})
	if err != nil {
		t.Skipf("cannot listen on %s: %v", laddr, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &doqServer{t: t, ln: ln, ctx: ctx, cancel: cancel}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept(ctx)
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns = append(s.conns, c)
			s.mu.Unlock()
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.serve(c, h)
			}()
		}
	}()
	t.Cleanup(s.stop)
	return s
}

func (s *doqServer) stop() {
	s.cancel()
	s.ln.Close()
	s.mu.Lock()
	for _, c := range s.conns {
		c.CloseWithError(0, "test over")
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *doqServer) serve(c *quic.Conn, h doqHandler) {
	st := c.ConnectionState()
	rec := doqSeen{sni: st.TLS.ServerName, alpn: st.TLS.NegotiatedProtocol, version: st.TLS.Version, used0RTT: st.Used0RTT}
	stream, err := c.AcceptStream(s.ctx)
	if err != nil {
		s.mu.Lock()
		s.seen = append(s.seen, rec)
		s.mu.Unlock()
		return
	}
	stream.SetDeadline(time.Now().Add(3 * time.Second))
	var lb [2]byte
	var q []byte
	if _, err := io.ReadFull(stream, lb[:]); err == nil {
		q = make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(stream, q); err == nil && len(q) >= 12 {
			rec.gotQuery = true
			rec.qid = binary.BigEndian.Uint16(q)
			rec.qname = q[12:]
			rest, rerr := io.ReadAll(stream)
			rec.fin = rerr == nil && len(rest) == 0
		}
	}
	s.mu.Lock()
	s.seen = append(s.seen, rec)
	s.mu.Unlock()
	if rec.gotQuery && h != nil {
		h(c, stream, q)
	}
}

func doqFrame(b []byte) []byte {
	return append([]byte{byte(len(b) >> 8), byte(len(b))}, b...)
}

// doqAnswer builds a response to q: QR set, ID and question copied, no answers.
func doqAnswer(q []byte, mut func([]byte)) []byte {
	r := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(r[2:], binary.BigEndian.Uint16(r[2:])|0x8000)
	if mut != nil {
		mut(r)
	}
	return r
}

var goodDoQ doqHandler = func(c *quic.Conn, s *quic.Stream, q []byte) {
	s.Write(doqFrame(doqAnswer(q, nil)))
	s.Close()
}

func doqCfg(t *testing.T) (*tls.Config, *x509.CertPool) {
	cfg, pool := okCfg(t)
	cfg.NextProtos = []string{ALPNDoQ}
	return cfg, pool
}

func doqProbe(addr, name string, d time.Duration, pool *x509.CertPool) error {
	return probeDoQ(addr, name, "example.com.", d, nil, doqOptions{roots: pool})
}

// ---- success paths ---------------------------------------------------------

func TestDoQSucceedsOverIPv4AndTheWireIsDoQ(t *testing.T) {
	cfg, pool := doqCfg(t)
	s := startDoQ(t, "127.0.0.1:0", cfg, goodDoQ)
	if err := doqProbe(s.addr(), testName, 3*time.Second, pool); err != nil {
		t.Fatal(err)
	}
	r := s.waitSeen(1)
	if len(r) != 1 {
		t.Fatalf("server saw %d connections, want 1", len(r))
	}
	got := r[0]
	if got.sni != testName {
		t.Errorf("SNI = %q, want the configured name %q although the probe dialled an IP", got.sni, testName)
	}
	if got.alpn != ALPNDoQ {
		t.Errorf("ALPN = %q, want %q", got.alpn, ALPNDoQ)
	}
	if got.version != tls.VersionTLS13 {
		t.Errorf("TLS version = %#04x, want 1.3", got.version)
	}
	if got.used0RTT {
		t.Error("the probe must never use 0-RTT")
	}
	if !got.gotQuery || got.qid != 0 {
		t.Errorf("query ID on the wire = %d (query seen: %v), RFC 9250 requires 0", got.qid, got.gotQuery)
	}
	if !got.fin {
		t.Error("the probe did not finish its stream after the query (RFC 9250 requires FIN)")
	}
	if !bytes.EqualFold(got.qname, Query(0, "example.com.")[12:]) {
		t.Errorf("unexpected question %q", got.qname)
	}
}

func TestDoQSucceedsOverIPv6(t *testing.T) {
	cfg, pool := doqCfg(t)
	s := startDoQ(t, "[::1]:0", cfg, goodDoQ)
	if err := doqProbe(s.addr(), testName, 3*time.Second, pool); err != nil {
		t.Fatal(err)
	}
}

func TestDoQResponseCodePolicyMatchesTheOtherProbes(t *testing.T) {
	for _, rcode := range []byte{2, 3, 5} { // SERVFAIL, NXDOMAIN, REFUSED
		cfg, pool := doqCfg(t)
		rc := rcode
		s := startDoQ(t, "127.0.0.1:0", cfg, func(c *quic.Conn, st *quic.Stream, q []byte) {
			st.Write(doqFrame(doqAnswer(q, func(r []byte) { r[3] = r[3]&0xf0 | rc })))
			st.Close()
		})
		if err := doqProbe(s.addr(), testName, 3*time.Second, pool); err != nil {
			t.Errorf("rcode %d: %v (a valid response of any code proves the transport)", rcode, err)
		}
	}
}

func TestDoQFragmentedFramesAndTrickle(t *testing.T) {
	cfg, pool := doqCfg(t)
	s := startDoQ(t, "127.0.0.1:0", cfg, func(c *quic.Conn, st *quic.Stream, q []byte) {
		f := doqFrame(doqAnswer(q, nil))
		st.Write(f[:1]) // half of the length prefix
		time.Sleep(40 * time.Millisecond)
		st.Write(f[1:5])
		time.Sleep(40 * time.Millisecond)
		st.Write(f[5:])
		st.Close()
	})
	if err := doqProbe(s.addr(), testName, 3*time.Second, pool); err != nil {
		t.Fatal(err)
	}
}

func TestDoQConcurrentProbesAreIndependent(t *testing.T) {
	cfg, pool := doqCfg(t)
	s := startDoQ(t, "127.0.0.1:0", cfg, goodDoQ)
	const n = 8
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() { errs <- doqProbe(s.addr(), testName, 5*time.Second, pool) }()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if got := len(s.waitSeen(n)); got != n {
		t.Fatalf("server saw %d connections, want %d (one per probe, nothing shared or resumed)", got, n)
	}
}

// ---- TLS and certificate verification --------------------------------------

func TestDoQCertificateFailures(t *testing.T) {
	now := time.Now()
	root := newCA(t, "test root")
	other := newCA(t, "someone else")
	inter, _ := root.issue(t, leafOpts{isCA: true})

	mk := func(signer *testCA, o leafOpts, chain ...[]byte) tls.Certificate {
		leaf, _ := signer.issue(t, o)
		return serverCert(leaf, chain...)
	}
	cases := []struct {
		name string
		cert tls.Certificate
		sni  string
		want string
	}{
		{"wrong hostname in the certificate", mk(root, leafOpts{names: []string{"other.example.test"}}), testName, "other.example.test"},
		{"probe configured with the wrong name", mk(root, leafOpts{names: []string{testName}}), "wrong.example.test", "wrong.example.test"},
		{"expired", mk(root, leafOpts{names: []string{testName}, notBefore: now.Add(-48 * time.Hour), notAfter: now.Add(-time.Hour)}), testName, "expired"},
		{"untrusted authority", mk(other, leafOpts{names: []string{testName}}), testName, "unknown authority"},
		{"chain missing its intermediate", mk(inter, leafOpts{names: []string{testName}}), testName, "unknown authority"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := startDoQ(t, "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{c.cert}, NextProtos: []string{ALPNDoQ}}, goodDoQ)
			err := doqProbe(s.addr(), c.sni, 3*time.Second, root.pool)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, c.want)
			}
			time.Sleep(100 * time.Millisecond)
			for _, r := range s.records() {
				if r.gotQuery {
					t.Fatal("a query reached the server although the client had to refuse its certificate")
				}
			}
		})
	}
}

func TestDoQValidChainThroughAnIntermediate(t *testing.T) {
	root := newCA(t, "test root")
	inter, _ := root.issue(t, leafOpts{isCA: true})
	leaf, _ := inter.issue(t, leafOpts{names: []string{testName}})
	cfg := &tls.Config{Certificates: []tls.Certificate{serverCert(leaf, inter.der)}, NextProtos: []string{ALPNDoQ}}
	s := startDoQ(t, "127.0.0.1:0", cfg, goodDoQ)
	if err := doqProbe(s.addr(), testName, 3*time.Second, root.pool); err != nil {
		t.Fatal(err)
	}
}

func TestDoQDefaultTrustStoreRejectsATestCA(t *testing.T) {
	cfg, _ := doqCfg(t)
	s := startDoQ(t, "127.0.0.1:0", cfg, goodDoQ)
	err := probeDoQ(s.addr(), testName, "", 3*time.Second, nil, doqOptions{}) // nil roots: the system store
	if err == nil {
		t.Fatal("a certificate from a private test CA must not verify against the system trust store")
	}
}

func TestDoQIsRefusedWhenServerNegotiatesAnotherALPNOrNone(t *testing.T) {
	for _, protos := range [][]string{{"h3"}, {"dot"}, nil} {
		cfg, pool := okCfg(t)
		cfg.NextProtos = protos
		s := startDoQ(t, "127.0.0.1:0", cfg, goodDoQ)
		err := doqProbe(s.addr(), testName, 3*time.Second, pool)
		if err == nil {
			t.Errorf("server ALPN %v: the probe must refuse a server that does not select %q", protos, ALPNDoQ)
		}
		time.Sleep(50 * time.Millisecond)
		for _, r := range s.records() {
			if r.gotQuery {
				t.Errorf("server ALPN %v: a DNS query was sent over a non-DoQ session", protos)
			}
		}
	}
}

// ---- response validation ---------------------------------------------------

func TestDoQResponseValidation(t *testing.T) {
	short := func(q []byte) []byte { return doqFrame(q[:8]) }
	cases := []struct {
		name string
		h    doqHandler
		want string
	}{
		{"non-zero message ID", func(c *quic.Conn, s *quic.Stream, q []byte) {
			s.Write(doqFrame(doqAnswer(q, func(r []byte) { r[1] = 7 })))
			s.Close()
		}, "transaction ID"},
		{"not a response (QR clear)", func(c *quic.Conn, s *quic.Stream, q []byte) {
			s.Write(doqFrame(append([]byte(nil), q...)))
			s.Close()
		}, "QR bit"},
		{"shorter than a DNS header", func(c *quic.Conn, s *quic.Stream, q []byte) {
			s.Write(short(q))
			s.Close()
		}, "shorter than a DNS header"},
		{"question does not match", func(c *quic.Conn, s *quic.Stream, q []byte) {
			s.Write(doqFrame(doqAnswer(q, func(r []byte) { r[13] ^= 0x1f })))
			s.Close()
		}, "question does not match"},
		{"truncated: the length promises more than arrives", func(c *quic.Conn, s *quic.Stream, q []byte) {
			r := doqAnswer(q, nil)
			f := doqFrame(r)
			s.Write(f[:len(f)-5])
			s.Close()
		}, "truncated"},
		{"oversized length with almost no data", func(c *quic.Conn, s *quic.Stream, q []byte) {
			s.Write([]byte{0xff, 0xff, 1, 2, 3})
			s.Close()
		}, "truncated"},
		{"zero length", func(c *quic.Conn, s *quic.Stream, q []byte) {
			s.Write([]byte{0, 0})
			s.Close()
		}, "zero length"},
		{"stream closed with no response", func(c *quic.Conn, s *quic.Stream, q []byte) {
			s.Close()
		}, "without sending a response"},
		{"data after the response", func(c *quic.Conn, s *quic.Stream, q []byte) {
			s.Write(append(doqFrame(doqAnswer(q, nil)), 0xde, 0xad))
			s.Close()
		}, "after the response"},
		{"response not followed by FIN", func(c *quic.Conn, s *quic.Stream, q []byte) {
			s.Write(doqFrame(doqAnswer(q, nil)))
			<-c.Context().Done()
		}, "finish the stream"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, pool := doqCfg(t)
			s := startDoQ(t, "127.0.0.1:0", cfg, c.h)
			start := time.Now()
			err := doqProbe(s.addr(), testName, 1500*time.Millisecond, pool)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, c.want)
			}
			if time.Since(start) > 4*time.Second {
				t.Fatalf("probe took %v, the timeout must bound it", time.Since(start))
			}
		})
	}
}

func TestDoQStreamAndConnectionFailures(t *testing.T) {
	cases := []struct {
		name string
		h    doqHandler
		want string
	}{
		{"stream reset by the server", func(c *quic.Conn, s *quic.Stream, q []byte) { s.CancelWrite(0x2) }, "reset"},
		{"connection closed by the server before answering", func(c *quic.Conn, s *quic.Stream, q []byte) {
			c.CloseWithError(0x5, "go away")
		}, "closed the connection"},
		{"server never answers", func(c *quic.Conn, s *quic.Stream, q []byte) { <-c.Context().Done() }, "timed out"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, pool := doqCfg(t)
			s := startDoQ(t, "127.0.0.1:0", cfg, c.h)
			start := time.Now()
			err := doqProbe(s.addr(), testName, 1500*time.Millisecond, pool)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want one mentioning %q", err, c.want)
			}
			if time.Since(start) > 4*time.Second {
				t.Fatalf("probe took %v, the timeout must bound it", time.Since(start))
			}
		})
	}
}

// ---- not-a-QUIC-server cases: a bound UDP socket is not readiness -----------

func TestDoQSilentUDPSocketTimesOutAndIsNotReadiness(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	start := time.Now()
	err = doqProbe(pc.LocalAddr().String(), testName, time.Second, nil)
	if err == nil {
		t.Fatal("a socket that merely exists must not pass")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %v for a 1s timeout", d)
	}
}

func TestDoQPlainDNSOverUDPIsNotAnAnswerAndThereIsNoFallback(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	var mu sync.Mutex
	got := 0
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			got++
			mu.Unlock()
			if n >= 12 { // answer whatever arrives as if it were a plain DNS query
				pc.WriteTo(doqAnswer(buf[:n], nil), from)
			}
		}
	}()
	if err := doqProbe(pc.LocalAddr().String(), testName, time.Second, nil); err == nil {
		t.Fatal("a plain DNS responder on the port must not satisfy the DoQ probe")
	}
	mu.Lock()
	defer mu.Unlock()
	if got == 0 {
		t.Fatal("the probe never reached the socket: the test proves nothing")
	}
}

// ---- argument handling, cleanup and source selection -----------------------

func TestDoQNeedsAnIPAddressAndAValidName(t *testing.T) {
	for _, addr := range []string{"localhost:853", "dns.example.test:853", "127.0.0.1", ":853", "[::1]"} {
		if err := probeDoQ(addr, testName, "", time.Second, nil, doqOptions{}); err == nil || !strings.Contains(err.Error(), "IP address") {
			t.Errorf("%q must be refused as not an IP address and port, got %v", addr, err)
		}
	}
	for _, name := range []string{"", "1.2.3.4", "bad name", "*.example.test"} {
		if err := probeDoQ("127.0.0.1:853", name, "", time.Second, nil, doqOptions{}); err == nil {
			t.Errorf("TLS name %q must be refused", name)
		}
	}
	if err := probeDoQ("127.0.0.1:853", testName, "", 0, nil, doqOptions{}); err == nil {
		t.Error("a zero timeout must be refused")
	}
}

func TestDoQUsesSourceAvoidanceLikeTheOtherProbes(t *testing.T) {
	cfg, pool := doqCfg(t)
	s := startDoQ(t, "127.0.0.1:0", cfg, goodDoQ)
	if err := probeDoQ(s.addr(), testName, "", 3*time.Second, []net.IP{net.ParseIP("2001:db8::166")}, doqOptions{roots: pool}); err != nil {
		t.Fatal(err)
	}
	cfg6, pool6 := doqCfg(t)
	s6 := startDoQ(t, "[::1]:0", cfg6, goodDoQ)
	if err := probeDoQ(s6.addr(), testName, "", 3*time.Second, []net.IP{net.ParseIP("2001:db8::166")}, doqOptions{roots: pool6}); err != nil {
		t.Fatal(err)
	}
}

func TestDoQReleasesGoroutinesOnEveryPath(t *testing.T) {
	settle := func(max int) int {
		n := runtime.NumGoroutine()
		for i := 0; i < 100 && n > max; i++ {
			time.Sleep(50 * time.Millisecond)
			n = runtime.NumGoroutine()
		}
		return n
	}
	base := runtime.NumGoroutine()
	cfg, pool := doqCfg(t)
	handlers := []doqHandler{goodDoQ,
		func(c *quic.Conn, s *quic.Stream, q []byte) { s.Write([]byte{0xff, 0xff, 1}); s.Close() },
		func(c *quic.Conn, s *quic.Stream, q []byte) { s.CancelWrite(1) },
		func(c *quic.Conn, s *quic.Stream, q []byte) { c.CloseWithError(3, "x") },
	}
	for _, h := range handlers {
		s := startDoQ(t, "127.0.0.1:0", cfg, h)
		for i := 0; i < 3; i++ {
			doqProbe(s.addr(), testName, time.Second, pool)
		}
		s.stop()
	}
	for i := 0; i < 3; i++ { // and a handshake that never completes
		pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Skip(err)
		}
		doqProbe(pc.LocalAddr().String(), testName, 300*time.Millisecond, nil)
		pc.Close()
	}
	if n := settle(base + 4); n > base+4 {
		buf := make([]byte, 1<<16)
		t.Fatalf("goroutines: %d before, %d after the probes: something was not released\n%s", base, n, buf[:runtime.Stack(buf, true)])
	}
}

func TestDoQProtoIsDispatchedSeparatelyAndNeverFallsBack(t *testing.T) {
	if DoQ != "doq" || ALPNDoQ != "doq" {
		t.Fatal("DoQ constants changed")
	}
	if _, err := ParseProto("doq"); err == nil {
		t.Fatal("ParseProto must keep refusing doq: it needs a TLS name and has its own probe")
	}
}
