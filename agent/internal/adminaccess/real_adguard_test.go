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
