package dnsprobe

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// gatewayStub answers like a correct gateway unless told otherwise.
func gatewayStub(t *testing.T, h2 bool, mut func(w http.ResponseWriter, r *http.Request) bool) (*httptest.Server, *poolHolder) {
	t.Helper()
	cfg, pool := okCfg(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mut != nil && mut(w, r) {
			return
		}
		if r.URL.Path != "/dns-query" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		resp := append([]byte(nil), body...)
		resp[2] |= 0x80
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	cfg.NextProtos = []string{"http/1.1"}
	if h2 {
		cfg.NextProtos = []string{"h2", "http/1.1"}
		srv.EnableHTTP2 = true
	}
	srv.TLS = cfg
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &poolHolder{pool}
}

func doh(addr string, o dohOptions) error {
	return probeDoH(addr, testName, "example.com.", 3*time.Second, nil, o)
}

func TestDoHProbePassesAgainstACorrectGatewayOverHTTP1AndHTTP2(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		var proto atomic.Value
		srv, p := gatewayStub(t, h2, func(w http.ResponseWriter, r *http.Request) bool { proto.Store(r.Proto); return false })
		if err := doh(srv.Listener.Addr().String(), dohOptions{roots: p.pool}); err != nil {
			t.Fatalf("h2=%v: %v", h2, err)
		}
		if got := proto.Load().(string); h2 && got != "HTTP/2.0" || !h2 && got != "HTTP/1.1" {
			t.Fatalf("h2=%v negotiated %s", h2, got)
		}
	}
}

func TestDoHProbeFailures(t *testing.T) {
	type tc struct {
		name string
		mut  func(w http.ResponseWriter, r *http.Request) bool
		want string
	}
	for _, c := range []tc{
		{"non-200", func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/dns-query" {
				w.WriteHeader(503)
				return true
			}
			return false
		}, "HTTP 503"},
		{"wrong content type", func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/dns-query" {
				w.Header().Set("Content-Type", "text/html")
				_, _ = io.WriteString(w, "<html>")
				return true
			}
			return false
		}, "content type"},
		{"not a DNS message", func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/dns-query" {
				w.Header().Set("Content-Type", "application/dns-message")
				_, _ = io.WriteString(w, "not dns at all, really")
				return true
			}
			return false
		}, "invalid DNS response"},
		{"wrong id", func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/dns-query" {
				b, _ := io.ReadAll(r.Body)
				b[0] ^= 0xFF
				b[2] |= 0x80
				w.Header().Set("Content-Type", "application/dns-message")
				_, _ = w.Write(b)
				return true
			}
			return false
		}, "transaction ID"},
		{"management interface exposed (200)", func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/control/status" {
				_, _ = io.WriteString(w, "{}")
				return true
			}
			return false
		}, "management path"},
		{"management interface exposed (401)", func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/control/status" {
				w.Header().Set("WWW-Authenticate", "Basic")
				w.WriteHeader(404)
				return true
			}
			return false
		}, "exposed"},
		{"root served", func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/" {
				_, _ = io.WriteString(w, "AdGuard Home")
				return true
			}
			return false
		}, "management path"},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv, p := gatewayStub(t, false, c.mut)
			err := doh(srv.Listener.Addr().String(), dohOptions{roots: p.pool})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestDoHProbeValidatesTheCertificateAndTheName(t *testing.T) {
	srv, p := gatewayStub(t, false, nil)
	addr := srv.Listener.Addr().String()
	// Right name, untrusted chain: the system store does not know the test CA.
	if err := doh(addr, dohOptions{}); err == nil {
		t.Fatal("an untrusted chain passed")
	}
	// Trusted chain, wrong name.
	if err := probeDoH(addr, "other.example.test", "", 3*time.Second, nil, dohOptions{roots: p.pool}); err == nil {
		t.Fatal("a name mismatch passed")
	}
	// A name that is not valid never reaches the network.
	for _, bad := range []string{"", "192.0.2.1", "*.example.test", "x.test\n"} {
		if err := probeDoH(addr, bad, "", time.Second, nil, dohOptions{roots: p.pool}); err == nil {
			t.Fatalf("name %q accepted", bad)
		}
	}
	// A name instead of an IP address is refused: the probe never resolves.
	if err := probeDoH("localhost:443", testName, "", time.Second, nil, dohOptions{roots: p.pool}); err == nil || !strings.Contains(err.Error(), "IP address") {
		t.Fatalf("%v", err)
	}
	if err := probeDoH(addr, testName, "", 0, nil, dohOptions{roots: p.pool}); err == nil {
		t.Fatal("a zero timeout passed")
	}
}

func TestDoHProbeNeverFollowsRedirectsAndTimesOut(t *testing.T) {
	srv, p := gatewayStub(t, false, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/dns-query" {
			http.Redirect(w, r, "https://evil.example.test/dns-query", http.StatusFound)
			return true
		}
		return false
	})
	if err := doh(srv.Listener.Addr().String(), dohOptions{roots: p.pool}); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("%v", err)
	}
	slow, p2 := gatewayStub(t, false, func(w http.ResponseWriter, r *http.Request) bool {
		time.Sleep(2 * time.Second)
		return false
	})
	start := time.Now()
	if err := probeDoH(slow.Listener.Addr().String(), testName, "", 500*time.Millisecond, nil, dohOptions{roots: p2.pool}); err == nil || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("the probe is not bounded by its timeout: %v after %s", err, time.Since(start))
	}
}

func TestDoHIsNotAccessibleThroughThePlainProbeSelectors(t *testing.T) {
	for _, in := range []string{"doh", "DoH", "https"} {
		if _, err := ParseProto(in); err == nil {
			t.Fatalf("ParseProto accepted %q: the plain probes must never reach the DoH probe", in)
		}
	}
	_ = tls.VersionTLS12
}

type poolHolder struct{ pool *x509.CertPool }
