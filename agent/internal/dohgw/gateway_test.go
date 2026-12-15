package dohgw

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func doPOST(t *testing.T, c *http.Client, msg []byte) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "https://"+testName+"/dns-query", bytes.NewReader(msg))
	req.Header.Set("Content-Type", dnsMessageType)
	req.Header.Set("Accept", dnsMessageType)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func doGET(t *testing.T, c *http.Client, msg []byte) *http.Response {
	t.Helper()
	u := "https://" + testName + "/dns-query?dns=" + base64.RawURLEncoding.EncodeToString(msg)
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestValidGETAndPOSTOverHTTP11AndHTTP2(t *testing.T) {
	g := startGateway(t)
	for name, c := range map[string]*http.Client{"http/1.1": g.client(false), "h2": g.h2client()} {
		for method, do := range map[string]func(*testing.T, *http.Client, []byte) *http.Response{"POST": doPOST, "GET": doGET} {
			t.Run(name+" "+method, func(t *testing.T) {
				q := query(0x1234, "example.test", t)
				resp := do(t, c, q)
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 {
					t.Fatalf("status %d body %q", resp.StatusCode, body)
				}
				if name == "h2" && resp.ProtoMajor != 2 || name == "http/1.1" && resp.ProtoMajor != 1 {
					t.Fatalf("negotiated HTTP/%d", resp.ProtoMajor)
				}
				if ct := resp.Header.Get("Content-Type"); ct != dnsMessageType {
					t.Fatalf("content type %q", ct)
				}
				if err := ValidateResponse(body, 0x1234); err != nil {
					t.Fatal(err)
				}
				if resp.Header.Get("Cache-Control") != "max-age=60" {
					t.Fatalf("cache control %q", resp.Header.Get("Cache-Control"))
				}
			})
		}
	}
}

func TestMalformedDNSMessagesAreRefusedAndNeverForwarded(t *testing.T) {
	g := startGateway(t)
	c := g.client(false)
	before := g.ag.requestCount() // the readiness self-check already used the upstream
	good := query(1, "example.test", t)
	bad := map[string][]byte{
		"empty":         {},
		"short":         good[:5],
		"response":      append([]byte{0, 1, 0x80, 0}, good[4:]...),
		"two questions": append(append([]byte{}, good[:4]...), append([]byte{0, 2}, good[6:]...)...),
		"trailing":      append(append([]byte{}, good...), 0xFF),
		"opcode":        append([]byte{0, 1, 0x28, 0}, good[4:]...),
		"answers in q":  append(append([]byte{}, good[:6]...), append([]byte{0, 1}, good[8:]...)...),
		"pointer":       append(append([]byte{}, good[:12]...), 0xC0, 0x0C, 0, 1, 0, 1),
		"long label":    append(append([]byte{}, good[:12]...), append([]byte{64}, append(bytes.Repeat([]byte("a"), 64), 0, 0, 1, 0, 1)...)...),
	}
	for name, msg := range bad {
		t.Run(name, func(t *testing.T) {
			resp := doPOST(t, c, msg)
			resp.Body.Close()
			if resp.StatusCode != 400 {
				t.Fatalf("status %d, want 400", resp.StatusCode)
			}
		})
	}
	if g.ag.requestCount() != before {
		t.Fatal("a malformed message reached AdGuard Home")
	}
	// GET specifics.
	for _, u := range []string{
		"?dns=", "?dns=AAAA==", "?dns=!!!!", "?dns=" + base64.RawURLEncoding.EncodeToString(good) + "=", "?other=1", "?dns=AAAA&dns=AAAA",
		"?dns=" + base64.RawURLEncoding.EncodeToString(good) + "&x=1", "?", "?DNS=" + base64.RawURLEncoding.EncodeToString(good),
	} {
		resp, err := c.Get("https://" + testName + "/dns-query" + u)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 400 {
			t.Fatalf("GET %q: status %d, want 400", u, resp.StatusCode)
		}
	}
	// A POST must not carry a query string.
	req, _ := http.NewRequest("POST", "https://"+testName+"/dns-query?dns=x", bytes.NewReader(good))
	req.Header.Set("Content-Type", dnsMessageType)
	if resp, err := c.Do(req); err != nil || resp.StatusCode != 400 {
		t.Fatalf("POST with a query: %v %v", resp, err)
	}
	if g.ag.requestCount() != before {
		t.Fatal("a refused request reached AdGuard Home")
	}
}

func TestMethodsHeadersAndContentNegotiation(t *testing.T) {
	g := startGateway(t)
	c := g.client(false)
	good := query(7, "example.test", t)
	for _, m := range []string{"PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT", "PROPFIND"} {
		req, _ := http.NewRequest(m, "https://"+testName+"/dns-query", nil)
		resp, err := c.Do(req)
		if err != nil {
			if m == "CONNECT" {
				continue
			}
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 405 || resp.Header.Get("Allow") != "GET, POST" {
			t.Fatalf("%s: %d allow=%q", m, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}
	post := func(h map[string]string, body []byte) int {
		req, _ := http.NewRequest("POST", "https://"+testName+"/dns-query", bytes.NewReader(body))
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if s := post(map[string]string{"Content-Type": "application/json"}, good); s != 415 {
		t.Fatalf("json: %d", s)
	}
	if s := post(map[string]string{}, good); s != 415 {
		t.Fatalf("no content type: %d", s)
	}
	if s := post(map[string]string{"Content-Type": "application/dns-message; charset=utf-8"}, good); s != 415 {
		t.Fatalf("content type parameters: %d", s)
	}
	if s := post(map[string]string{"Content-Type": dnsMessageType, "Content-Encoding": "gzip"}, good); s != 415 {
		t.Fatalf("content encoding: %d", s)
	}
	if s := post(map[string]string{"Content-Type": dnsMessageType, "Accept": "text/html"}, good); s != 406 {
		t.Fatalf("accept html: %d", s)
	}
	for _, accept := range []string{"", "*/*", "application/dns-message", "application/*", "text/html, application/dns-message;q=0.9"} {
		if s := post(map[string]string{"Content-Type": dnsMessageType, "Accept": accept}, good); s != 200 {
			t.Fatalf("accept %q: %d", accept, s)
		}
	}
	// Host must be the certificate's name.
	req, _ := http.NewRequest("POST", "https://"+testName+"/dns-query", bytes.NewReader(good))
	req.Host = "other.example.test"
	req.Header.Set("Content-Type", dnsMessageType)
	if resp, err := c.Do(req); err != nil || resp.StatusCode != 421 {
		t.Fatalf("foreign host: %v %v", resp, err)
	}
	// Error responses are plain and never DNS or HTML from upstream.
	resp := doPOST(t, c, good[:4])
	b, _ := io.ReadAll(resp.Body)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") || len(b) > 64 {
		t.Fatalf("error body %q %q", ct, b)
	}
}

func TestPathValidationRejectsEncodedAmbiguousTraversalAndAdminPaths(t *testing.T) {
	g := startGateway(t)
	before := g.ag.requestCount()
	for target, want := range map[string]int{
		"/":                                  404,
		"/control/status":                    404,
		"/login.html":                        404,
		"/install.html":                      404,
		"/dns-query/":                        404,
		"/DNS-QUERY":                         404,
		"/dns-query2":                        404,
		"/dns":                               404,
		"/dns-query%2f..%2fcontrol%2fstatus": 400,
		"/%2e%2e/control/status":             400,
		"/dns%2dquery":                       400,
		"/dns-query%00":                      400,
		"/dns-query/../control/status":       400,
		"/dns-query/./":                      400,
		"//control/status":                   400,
		"//dns-query":                        400,
		"/dns-query;x=1":                     400,
		"/dns-query\\..\\control":            400,
		"/dns-query#frag":                    400,
		"http://" + testName + "/dns-query":  400,
		"*":                                  400,
		testName + ":443":                    400,
		"/dns-query?dns=%41%41%41%41":        400,
		"/dns-query?dns=AAAA%26dns=AAAA":     400,
	} {
		resp := g.raw(t, "GET "+target+" HTTP/1.1\r\nHost: "+testName+"\r\nConnection: close\r\n\r\n")
		line := statusLine(resp)
		if !strings.Contains(line, fmt.Sprintf(" %d ", want)) && !(want == 400 && strings.Contains(line, " 400 ")) {
			t.Fatalf("GET %q: %q, want %d", target, line, want)
		}
		if strings.Contains(strings.ToLower(resp), "adguard") || strings.Contains(resp, "WWW-Authenticate") {
			t.Fatalf("GET %q: looks like the management interface", target)
		}
	}
	if g.ag.requestCount() != before {
		t.Fatalf("a refused path reached AdGuard Home (%d requests)", g.ag.requestCount()-before)
	}
	// The same over HTTP/2 (the :path pseudo-header).
	c := g.h2client()
	for _, p := range []string{"/control/status", "/dns-query/", "/"} {
		resp, err := c.Get("https://" + testName + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 || resp.ProtoMajor != 2 {
			t.Fatalf("h2 %s: %d HTTP/%d", p, resp.StatusCode, resp.ProtoMajor)
		}
	}
}

func TestClientIdentityIsTheRealPeerAndForgedHeadersNeverReachUpstream(t *testing.T) {
	g := startGateway(t)
	c := g.client(false)
	q := query(9, "example.test", t)
	req, _ := http.NewRequest("POST", "https://"+testName+"/dns-query", bytes.NewReader(q))
	req.Header.Set("Content-Type", dnsMessageType)
	for k, v := range map[string]string{
		"X-Forwarded-For": "203.0.113.99, 198.51.100.7", "X-Real-IP": "203.0.113.99", "Forwarded": "for=203.0.113.99",
		"X-Forwarded-Host": "evil.test", "X-Forwarded-Proto": "http", "Authorization": "Basic YWRtaW46c2VjcmV0",
		"Cookie": "session=abc", "Proxy-Authorization": "Basic eA==", "X-Custom": "1", "Via": "1.1 evil", "True-Client-IP": "203.0.113.99",
	} {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	resp.Body.Close()
	h := g.ag.lastHeaders()
	if got := h.Get("X-Forwarded-For"); got != "127.0.0.1" {
		t.Fatalf("X-Forwarded-For = %q, want the connection peer only (a single value)", got)
	}
	if h.Get("X-Real-IP") != "127.0.0.1" {
		t.Fatalf("X-Real-IP = %q", h.Get("X-Real-IP"))
	}
	for _, k := range []string{"Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto", "Authorization", "Cookie", "Proxy-Authorization", "X-Custom", "Via", "True-Client-Ip"} {
		if h.Get(k) != "" {
			t.Fatalf("%s reached AdGuard Home: %q", k, h.Get(k))
		}
	}
	if h.Get("Content-Type") != dnsMessageType || h.Get("User-Agent") != "adguard-admin-doh-gateway" {
		t.Fatalf("outbound headers: %v", h)
	}
	for _, p := range g.ag.paths {
		if p != "/dns-query" {
			t.Fatalf("AdGuard Home was asked for %q", p)
		}
	}
}

func TestClientAddrNormalisation(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.1:5": "192.0.2.1", "[2001:db8::1]:5": "2001:db8::1", "[::ffff:192.0.2.1]:5": "192.0.2.1"} {
		got, ok := clientAddr(in)
		if !ok || got != netip.MustParseAddr(want) {
			t.Fatalf("%s -> %v %v", in, got, ok)
		}
	}
	if _, ok := clientAddr("garbage"); ok {
		t.Fatal("garbage accepted")
	}
}

func TestBodyAndResourceLimits(t *testing.T) {
	g := startGateway(t, func(c *Config) {
		c.Limits = Limits{MaxHeaderBytes: 1024, MaxConnsPerIP: 2, MaxConns: 4, HeaderTimeoutS: 1, ReadTimeoutS: 2}
	})
	c := g.client(false)
	// Body over 65535 bytes: 413, never forwarded.
	before := g.ag.requestCount()
	big := make([]byte, MaxMessage+10)
	resp := doPOST(t, c, big)
	resp.Body.Close()
	if resp.StatusCode != 413 {
		t.Fatalf("oversized body: %d", resp.StatusCode)
	}
	// Chunked body over the limit.
	req, _ := http.NewRequest("POST", "https://"+testName+"/dns-query", io.MultiReader(bytes.NewReader(big)))
	req.ContentLength = -1
	req.Header.Set("Content-Type", dnsMessageType)
	// The server answers 413 and closes while the client is still sending the rest of the body, so the
	// client sees either the 413 or a reset of the connection (CI run 49490325596 saw the reset). Both are
	// a refusal; what must never happen is a success, or the body reaching AdGuard Home (checked below).
	if resp, err := c.Do(req); err == nil {
		resp.Body.Close()
		if resp.StatusCode != 413 {
			t.Fatalf("chunked oversized: %d", resp.StatusCode)
		}
	}
	if g.ag.requestCount() != before {
		t.Fatal("an oversized body reached AdGuard Home")
	}
	// Oversized header.
	r := g.raw(t, "GET /dns-query HTTP/1.1\r\nHost: "+testName+"\r\nX-Pad: "+strings.Repeat("a", 4000)+"\r\nConnection: close\r\n\r\n")
	if !strings.Contains(statusLine(r), " 431 ") && !strings.Contains(statusLine(r), " 400 ") {
		t.Fatalf("oversized header: %q", statusLine(r))
	}
	// Slow headers are cut off by the header timeout.
	conn, err := tlsDial(g)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "GET /dns-query HTTP/1.1\r\nHost: ")
	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	start := time.Now()
	_, _ = io.ReadAll(conn)
	if time.Since(start) > 3500*time.Millisecond {
		t.Fatal("a stalled request was not cut off by the header timeout")
	}
	conn.Close()
	// Per-client connection limit: the third simultaneous connection from one address is closed.
	var open []net.Conn
	defer func() {
		for _, o := range open {
			o.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		cc, err := net.Dial("tcp", g.addr)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, cc)
	}
	time.Sleep(100 * time.Millisecond)
	extra, err := net.Dial("tcp", g.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	_ = extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("the connection over the per-client limit was kept open: %v", err)
	}
}

func TestConcurrencyLimitShedsLoadInsteadOfQueueing(t *testing.T) {
	g := startGateway(t, func(c *Config) { c.Limits = Limits{MaxInflight: 1, UpstreamTimeoutS: 5} })
	g.ag.setMode("slow")
	c := g.client(false)
	done := make(chan int, 1)
	go func() {
		resp := doPOST(t, c, query(1, "a.test", t))
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	time.Sleep(400 * time.Millisecond)
	resp := doPOST(t, g.client(false), query(2, "b.test", t))
	resp.Body.Close()
	if resp.StatusCode != 503 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("second request: %d", resp.StatusCode)
	}
	if s := <-done; s != 200 {
		t.Fatalf("the first request: %d", s)
	}
}

func tlsDial(g *gw) (net.Conn, error) {
	c, err := net.Dial("tcp", g.addr)
	return c, err
}

func TestUpstreamFailuresNeverRelayUpstreamContent(t *testing.T) {
	g := startGateway(t)
	c := g.client(false)
	q := query(5, "example.test", t)
	for _, mode := range []string{"error", "html", "badid"} {
		g.ag.setMode(mode)
		resp := doPOST(t, c, q)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 502 || strings.Contains(strings.ToLower(string(b)), "adguard") {
			t.Fatalf("%s: %d %q", mode, resp.StatusCode, b)
		}
	}
	g.ag.srv.Close()
	resp := doPOST(t, c, q)
	resp.Body.Close()
	if resp.StatusCode != 502 && resp.StatusCode != 503 {
		t.Fatalf("upstream down: %d", resp.StatusCode)
	}
}

func TestForwarderOnlyEverDialsTheFixedLoopbackAddress(t *testing.T) {
	g := startGateway(t)
	var dialed []string
	f := g.s.fwd
	tr := f.client.Transport.(*http.Transport)
	orig := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return orig(ctx, network, addr)
	}
	tr.CloseIdleConnections()
	resp := doPOST(t, g.client(false), query(3, "example.test", t))
	resp.Body.Close()
	if len(dialed) == 0 {
		t.Fatal("no dial observed")
	}
	if !strings.HasPrefix(f.url, "http://127.0.0.1:") || strings.Count(f.url, "/") != 3 || !strings.HasSuffix(f.url, "/dns-query") {
		t.Fatalf("forward url %q", f.url)
	}
}
