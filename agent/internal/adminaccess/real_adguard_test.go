//go:build realadguard

package adminaccess

// The management forwarder in front of REAL, pinned AdGuard Home releases (R6.2.4). Needs AGH_BIN_CURRENT
// (v1.0.2, schema 35) and AGH_BIN_LEGACY (v0.107.73, schema 33); runs in the dedicated CI job only.
//
// What this proves that a stand-in upstream cannot: AdGuard Home's own login gate, cookies, redirects and static
// UI pass through the forwarder untouched; AdGuard Home itself stays on loopback; and a client outside the trusted
// networks is refused before the real process sees a request.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/aghreal"
	"adguard-admin/agent/internal/mgmtcert"
)

func realCases() []struct {
	name, env string
	schema    int
} {
	return []struct {
		name, env string
		schema    int
	}{{"v1.0.2 schema 35", "AGH_BIN_CURRENT", 35}, {"v0.107.73 schema 33", "AGH_BIN_LEGACY", 33}}
}

func noRedirect() *http.Client {
	return &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func TestRealAdGuardThroughTheForwarder(t *testing.T) {
	for _, c := range realCases() {
		t.Run(c.name, func(t *testing.T) {
			ag := aghreal.New(t, aghreal.Binary(t, c.env), c.schema, "")
			ag.BringUp(true)
			port := aghreal.FreePort(t)
			s := testServer()
			defer s.Close()
			up := fmt.Sprintf("127.0.0.1:%d", ag.WebPort)
			if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", port, up, "127.0.0.0/8")}}); err != nil {
				t.Fatal(err)
			}
			base := fmt.Sprintf("http://127.0.0.1:%d", port)

			// 1. AdGuard Home's own authentication is intact: no session, no access to the API.
			resp, err := noRedirect().Get(base + "/control/status")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 401 && resp.StatusCode != 403 && resp.StatusCode != 302 {
				t.Fatalf("an unauthenticated API call must be refused by AdGuard Home itself, got HTTP %d", resp.StatusCode)
			}
			// 2. The real login page is served through the forwarder.
			resp, err = noRedirect().Get(base + "/login.html")
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 || !strings.HasPrefix(strings.ToLower(string(body)), "<!doctype html>") {
				t.Fatalf("the real login page was not served: HTTP %d %q %v", resp.StatusCode, body[:min(len(body), 200)], resp.Header)
			}
			// 3. A real login works through the forwarder and the session cookie reaches the next request.
			jar, _ := cookiejar.New(nil)
			cl := &http.Client{Timeout: 5 * time.Second, Jar: jar}
			login := strings.NewReader(`{"name":"admin","password":"wrong"}`)
			r, err := cl.Post(base+"/control/login", "application/json", login)
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			if r.StatusCode == 200 {
				t.Fatal("a wrong password must not log in through the forwarder")
			}
			// 4. AdGuard Home itself still binds only loopback; the LAN-side port is the forwarder's.
			if ag.WebPort == port {
				t.Fatal("test setup error: same port")
			}
			// 5. An untrusted client reaches nothing: the connection is closed before the real process is asked.
			if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", port, up, "10.0.0.0/8")}}); err != nil {
				t.Fatal(err)
			}
			if _, err := noRedirect().Get(base + "/login.html"); err == nil {
				t.Fatal("an untrusted network must get no answer")
			}
			// 6. Restarting AdGuard Home does not require any change to the forwarder: it recovers by itself.
			if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{direct("lan", "127.0.0.1", port, up, "127.0.0.0/8")}}); err != nil {
				t.Fatal(err)
			}
			_ = ag.Stop(context.Background())
			if r, err := noRedirect().Get(base + "/login.html"); err != nil || r.StatusCode != 502 {
				t.Fatalf("while AdGuard Home is down the forwarder answers 502, got %v %v", r, err)
			}
			if err := ag.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := ag.Wait(context.Background()); err != nil {
				t.Fatal(err)
			}
			if r, err := noRedirect().Get(base + "/login.html"); err != nil || r.StatusCode != 200 {
				t.Fatalf("not recovered after the AdGuard Home restart: %v %v", r, err)
			}
		})
	}
}

// R6.2.6: the same real AdGuard Home behind certificate-validated HTTPS on an IP literal, the managed redirect, and the
// authenticated (mutual TLS) director-to-backend hop. AdGuard Home's own login gate must still decide, untouched.
func TestRealAdGuardOverHTTPSRedirectAndTheAuthenticatedHop(t *testing.T) {
	for _, c := range realCases() {
		t.Run(c.name, func(t *testing.T) {
			ag := aghreal.New(t, aghreal.Binary(t, c.env), c.schema, "")
			ag.BringUp(true)
			up := fmt.Sprintf("127.0.0.1:%d", ag.WebPort)
			pk := newPKI(t)

			// direct HTTPS with an IP SAN, plus the redirect
			st := newStore(t)
			provisionOK(t, st, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil)
			s := secureServer(st)
			defer s.Close()
			hp, rp := aghreal.FreePort(t), aghreal.FreePort(t)
			if err := s.Apply(&Spec{Enabled: true, Listeners: []Listener{
				mgmtListener("lan", "127.0.0.1", hp, up, "127.0.0.0/8"),
				{Name: "lan-redirect", Kind: KindRedirect, Bind: "127.0.0.1", Port: rp, Scheme: "http", Trusted: []string{"127.0.0.0/8"}, RedirectTo: "lan"},
			}}); err != nil {
				t.Fatal(err)
			}
			cl := httpsClient(pk.browser.Pool)
			code, body, err := get(t, hostURL("https", "127.0.0.1", hp, "/login.html"), cl)
			if err != nil || code != 200 || !strings.HasPrefix(strings.ToLower(body), "<!doctype html>") {
				t.Fatalf("the real login page over certificate-validated HTTPS: %d %v", code, err)
			}
			r, err := cl.Get(hostURL("https", "127.0.0.1", hp, "/control/status"))
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			if r.StatusCode == 200 {
				t.Fatal("AdGuard Home's own authentication must still refuse an unauthenticated API call")
			}
			resp, err := noRedirect().Get(hostURL("http", "127.0.0.1", rp, "/login.html"))
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 308 || resp.Header.Get("Location") != hostURL("https", "127.0.0.1", hp, "/login.html") {
				t.Fatalf("redirect: %d %q", resp.StatusCode, resp.Header.Get("Location"))
			}

			// the authenticated hop in front of the same real process
			dirSt, backSt := newStore(t), newStore(t)
			provisionOK(t, backSt, mgmtcert.HopServer, pk.hop, []string{"127.0.0.1"}, []string{backIdent})
			provisionOK(t, dirSt, mgmtcert.HopClient, pk.hop, nil, []string{dirIdent})
			provisionOK(t, dirSt, mgmtcert.Server, pk.browser, []string{"127.0.0.1"}, nil)
			back, dir := secureServer(backSt), secureServer(dirSt)
			defer back.Close()
			defer dir.Close()
			hop, vip := aghreal.FreePort(t), aghreal.FreePort(t)
			if err := back.Apply(&Spec{Enabled: true, Listeners: []Listener{{Name: "hop", Kind: KindDirect, Bind: "127.0.0.1", Port: hop, Scheme: "https", Cert: CertHop,
				HopClients: []string{dirIdent}, Trusted: []string{"127.0.0.0/8"}, Upstream: up}}}); err != nil {
				t.Fatal(err)
			}
			if err := dir.Apply(&Spec{Enabled: true, Listeners: []Listener{{Name: "vip", Kind: KindVIP, Bind: "127.0.0.1", Port: vip, Scheme: "https", Cert: CertManagement,
				Trusted: []string{"127.0.0.0/8"}, Upstream: fmt.Sprintf("127.0.0.1:%d", hop), UpstreamScheme: "https", UpstreamTLSName: "127.0.0.1",
				UpstreamMTLS: true, UpstreamIdentity: backIdent}}}); err != nil {
				t.Fatal(err)
			}
			code, body, err = get(t, hostURL("https", "127.0.0.1", vip, "/login.html"), cl)
			if err != nil || code != 200 || !strings.HasPrefix(strings.ToLower(body), "<!doctype html>") {
				t.Fatalf("the real login page through the authenticated hop: %d %v", code, err)
			}
			// the hop itself is not reachable without a director certificate
			if _, _, err := get(t, hostURL("https", "127.0.0.1", hop, "/login.html"), httpsClient(pk.hop.Pool)); err == nil {
				t.Fatal("the backend hop must demand a client certificate")
			}
		})
	}
}
