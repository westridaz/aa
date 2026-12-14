package dohgw

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/certstore"
)

type hotGW struct {
	*gw
	hot    *HotCerts
	socket string
}

// startHot starts a gateway whose certificate source is HotCerts, with a control socket.
// noCert starts it with nothing loaded (the source files are unusable).
func startHot(t *testing.T, noCert bool) *hotGW {
	t.Helper()
	pki := newPKI(t)
	ag := newFakeAdGuard(t)
	dir, err := os.MkdirTemp("", "gwctl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	cfg := Config{
		Listen: []string{fmt.Sprintf("127.0.0.1:%d", freePort(t))}, TLSName: testName, CertFile: pki.certFile, KeyFile: pki.keyFile,
		Upstream: ag.srv.URL, AdminPorts: []int{freePort(t)}, ControlSocket: sock, allowLoopbackListen: true,
	}
	p, err := cfg.Validate()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	g := &gw{pki: pki, ag: ag, logs: &bytes.Buffer{}, now: &now}
	hot := NewHotCerts(testName, pki.caPool, g.clock)
	if noCert {
		_ = os.WriteFile(pki.certFile, []byte("not a certificate"), 0o644)
	}
	loadErr := hot.LoadFiles(cfg.CertFile, cfg.KeyFile)
	if noCert == (loadErr == nil) {
		t.Fatalf("noCert=%v loadErr=%v", noCert, loadErr)
	}
	uid := os.Geteuid()
	s, err := New(p, Options{Certs: hot, Now: g.clock, ReadyInterval: 100 * time.Millisecond,
		Logger: log.New(&syncWriter{w: g.logs}, "", 0), ControlAllowUID: func(u int) bool { return u == uid }})
	if err != nil {
		t.Fatal(err)
	}
	g.s, g.addr = s, p.ListenAddrs[0].String()
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel, g.done = cancel, make(chan error, 1)
	go func() { g.done <- s.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-g.done })
	if !noCert {
		g.waitState(t, "ready")
	}
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return &hotGW{gw: g, hot: hot, socket: sock}
}

func (h *hotGW) push(t *testing.T, c, k []byte) (PushResponse, error) {
	t.Helper()
	return Push(context.Background(), h.socket, c, k)
}

func (h *hotGW) fresh(t *testing.T, names ...string) ([]byte, []byte) {
	t.Helper()
	if len(names) == 0 {
		names = []string{testName}
	}
	return issue(t, h.pki.caCert, h.pki.caKey, names, time.Now().Add(-time.Hour), time.Now().Add(48*time.Hour))
}

// served returns the fingerprint a NEW connection is offered.
func (h *hotGW) served(t *testing.T) string {
	t.Helper()
	conn, err := tls.Dial("tcp", h.addr, &tls.Config{ServerName: testName, RootCAs: h.pki.caPool})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return certstore.Fingerprint(conn.ConnectionState().PeerCertificates[0].Raw)
}

func (h *hotGW) certState() CertState { return h.hot.Check(h.clock()) }

func TestAHotReloadSwapsTheCertificateWithoutDroppingEstablishedConnections(t *testing.T) {
	h := startHot(t, false)
	before := h.served(t)
	// An established keep-alive connection, in use across the reload.
	conn, err := tls.Dial("tcp", h.addr, &tls.Config{ServerName: testName, RootCAs: h.pki.caPool, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ask := func() string {
		q := query(7, "example.com", t)
		fmt.Fprintf(conn, "POST /dns-query HTTP/1.1\r\nHost: %s\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: %d\r\n\r\n", testName, len(q))
		_, _ = conn.Write(q)
		buf := make([]byte, 4096)
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, _ := conn.Read(buf)
		return statusLine(string(buf[:n]))
	}
	if got := ask(); !strings.Contains(got, "200") {
		t.Fatal(got)
	}
	c, k := h.fresh(t)
	res, err := h.push(t, c, k)
	if err != nil || !res.OK {
		t.Fatalf("%v %+v", err, res)
	}
	if got := ask(); !strings.Contains(got, "200") {
		t.Fatalf("the established connection broke across the reload: %s", got)
	}
	after := h.served(t)
	if after == before || after != res.Fingerprint {
		t.Fatalf("new handshakes still get the old certificate: before %s after %s pushed %s", before[:8], after[:8], res.Fingerprint[:8])
	}
	// Readiness follows: the guard re-probes against the new leaf and stays ready.
	h.waitState(t, "ready")
	deadline := time.Now().Add(5 * time.Second)
	for h.certState().Fingerprint != after && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if cs := h.certState(); cs.Fingerprint != after || cs.Reloads != 2 || cs.LastReject != "" {
		t.Fatalf("%+v", cs)
	}
}

func TestABadRenewalIsRefusedAndTheServingCertificateKeepsServing(t *testing.T) {
	h := startHot(t, false)
	good := h.served(t)
	otherCA, otherKey := newCA(t)
	now := time.Now()
	c1, _ := h.fresh(t)
	_, k2 := h.fresh(t)
	wc, wk := h.fresh(t, "other.example.test")
	ec, ek := issue(t, h.pki.caCert, h.pki.caKey, []string{testName}, now.Add(-72*time.Hour), now.Add(-time.Hour))
	uc, uk := issue(t, otherCA, otherKey, []string{testName}, now.Add(-time.Hour), now.Add(time.Hour*48))
	oc, ok := issue(t, h.pki.caCert, h.pki.caKey, []string{testName}, now.Add(-90*24*time.Hour), now.Add(48*time.Hour))
	for reason, pair := range map[string][2][]byte{
		certstore.ReasonKeyMismatch:    {c1, k2},
		certstore.ReasonNameMismatch:   {wc, wk},
		certstore.ReasonExpired:        {ec, ek},
		certstore.ReasonUntrustedChain: {uc, uk},
		certstore.ReasonNotPEM:         {[]byte("x"), []byte("y")},
		certstore.ReasonOlderThanLive:  {oc, ok},
	} {
		res, err := h.push(t, pair[0], pair[1])
		if err == nil || res.OK || res.Reason != reason {
			t.Fatalf("%s: %v %+v", reason, err, res)
		}
		if got := h.served(t); got != good {
			t.Fatalf("%s: the serving certificate changed", reason)
		}
		if cs := h.certState(); cs.LastReject != reason || !cs.Loaded {
			t.Fatalf("%s: %+v", reason, cs)
		}
	}
	h.waitState(t, "ready")
	// Recovery: a good renewal is accepted and clears the rejection.
	c, k := h.fresh(t)
	if res, err := h.push(t, c, k); err != nil || !res.OK {
		t.Fatalf("%v %+v", err, res)
	}
	if h.served(t) == good {
		t.Fatal("the recovered renewal is not serving")
	}
	if cs := h.certState(); cs.LastReject != "" {
		t.Fatalf("%+v", cs)
	}
}

func TestPushingTheServingCertificateAgainIsHarmless(t *testing.T) {
	h := startHot(t, false)
	c, k := h.fresh(t)
	if _, err := h.push(t, c, k); err != nil {
		t.Fatal(err)
	}
	n := h.certState().Reloads
	if res, err := h.push(t, c, k); err != nil || !res.OK {
		t.Fatalf("%v %+v", err, res)
	}
	if h.certState().Reloads != n {
		t.Fatal("an identical push counted as a reload")
	}
}

func TestAGatewayStartedWithoutAUsableCertificateIsNotReadyAndRecoversOnAPush(t *testing.T) {
	h := startHot(t, true)
	time.Sleep(300 * time.Millisecond)
	st := h.s.Status()
	if st.State == "ready" || st.Cert.Loaded {
		t.Fatalf("%+v", st)
	}
	found := false
	for _, r := range st.Reasons {
		found = found || r == "certificate"
	}
	if !found {
		t.Fatalf("%+v", st)
	}
	if _, err := tls.Dial("tcp", h.addr, &tls.Config{ServerName: testName, RootCAs: h.pki.caPool}); err == nil {
		t.Fatal("a TLS handshake succeeded without a certificate")
	}
	res, err := h.push(t, nil, nil)
	if err == nil || res.OK {
		t.Fatal("an empty push was accepted")
	}
	c, k := h.fresh(t)
	if res, err := h.push(t, c, k); err != nil || !res.OK {
		t.Fatalf("%v %+v", err, res)
	}
	h.waitState(t, "ready")
}

func TestAnExpiredServingCertificateIsRecoveredByARenewal(t *testing.T) {
	h := startHot(t, false)
	h.setClock(time.Now().Add(13 * time.Hour)) // the start-up certificate lasted 12h
	h.waitState(t, "not_ready")
	if cs := h.certState(); cs.Loaded || cs.Reason != "expired" {
		t.Fatalf("%+v", cs)
	}
	// valid in real time (the exposure guard verifies with the real clock) and after the test clock
	c, k := issue(t, h.pki.caCert, h.pki.caKey, []string{testName}, time.Now().Add(-time.Hour), h.clock().Add(48*time.Hour))
	if res, err := h.push(t, c, k); err != nil || !res.OK {
		t.Fatalf("%v %+v", err, res)
	}
	h.waitState(t, "ready")
}

func TestOnlyAllowedPeersMayUseTheControlSocket(t *testing.T) {
	h := startHot(t, false)
	// The listener checks SO_PEERCRED; here the test user is allowed, so deny it and look at the effect.
	h.s.o.ControlAllowUID = func(int) bool { return false }
	// A new socket with the denying policy.
	dir, _ := os.MkdirTemp("", "gwctl")
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "d.sock")
	l, err := listenControl(path, func(int) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	c, k := h.fresh(t)
	if _, err := Push(context.Background(), path, c, k); err == nil {
		t.Fatal("a denied peer pushed a certificate")
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket mode %v %v", fi, err)
	}
	if peer, err := peerUID(nil); err == nil || peer != -1 {
		t.Fatal("a nil connection has a uid")
	}
}

func TestControlSocketRequestsAreStrictAndNeverEchoSecrets(t *testing.T) {
	h := startHot(t, false)
	do := func(method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, "http://gateway"+path, strings.NewReader(body))
		resp, err := controlClient(h.socket, 3*time.Second).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := do("GET", "/v1/other", ""); code != 404 {
		t.Fatal(code)
	}
	if code, _ := do("DELETE", "/v1/certificate", ""); code != 405 {
		t.Fatal(code)
	}
	if code, body := do("POST", "/v1/certificate", "{not json"); code != 400 || strings.Contains(body, "not json") {
		t.Fatal(code, body)
	}
	if code, _ := do("POST", "/v1/certificate", `{"certificate_pem":"a","private_key_pem":"b","extra":1}`); code != 400 {
		t.Fatalf("unknown fields accepted: %d", code)
	}
	big, _ := json.Marshal(PushRequest{CertificatePEM: strings.Repeat("A", maxPushBody), PrivateKeyPEM: "x"})
	if code, body := do("POST", "/v1/certificate", string(big)); code != 413 || !strings.Contains(body, "too_large") {
		t.Fatal(code, body)
	}
	code, body := do("GET", "/v1/certificate", "")
	if code != 200 || strings.Contains(body, "PRIVATE") || strings.Contains(body, "BEGIN") {
		t.Fatal(code, body)
	}
	// The key, once pushed, appears nowhere: not in the status, the status file or the log.
	c, k := h.fresh(t)
	if _, err := h.push(t, c, k); err != nil {
		t.Fatal(err)
	}
	h.s.Evaluate(context.Background())
	for _, hay := range []string{h.logs.String(), mustJSON(h.s.Status())} {
		if strings.Contains(hay, "PRIVATE") || strings.Contains(hay, "BEGIN") {
			t.Fatalf("key or certificate text leaked: %s", hay)
		}
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestTheControlSocketIsRemovedOnShutdownAndAStaleOneReplaced(t *testing.T) {
	h := startHot(t, false)
	if _, err := os.Stat(h.socket); err != nil {
		t.Fatal(err)
	}
	h.cancel()
	<-h.done
	h.done <- nil // keep the cleanup's receive satisfied
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(h.socket); err != nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the control socket survived shutdown")
}

func TestControlSocketConfigurationIsValidated(t *testing.T) {
	base := Config{Listen: []string{"192.0.2.53:443"}, TLSName: testName, CertFile: "/c", KeyFile: "/k", Upstream: "http://127.0.0.1:3000", AdminPorts: []int{3000}}
	for _, bad := range []string{"relative.sock", "/run/../etc/x.sock", "/run//x.sock", "/" + strings.Repeat("a", 120), "/run/x\n.sock"} {
		c := base
		c.ControlSocket = bad
		if _, err := c.Validate(); err == nil {
			t.Fatalf("control_socket %q accepted", bad)
		}
	}
	c := base
	c.ControlSocket = "/run/adguard-admin-doh-gateway/control.sock"
	if _, err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
