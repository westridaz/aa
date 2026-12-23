package server

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/aghtrust"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/roles/unbounddot"
)

// R6.4.4: the door. What happens behind it is tested in dotident, aghtrust and unbounddot, and with the real programs.
func TestTheDoTIdentityAndTrustEndpointsAreGatedAndNeverShowAKey(t *testing.T) {
	f := newFixture(t, nil)
	call := func(c *http.Client, method, path, body string) (int, string) {
		req, _ := http.NewRequest(method, f.srv.URL+path, bytes.NewBufferString(body))
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	good := f.good(t)
	routes := map[string]string{"/v1/unbound-dot/csr": "POST", "/v1/unbound-dot/identity": "PUT", "/v1/unbound-dot/trust": "GET",
		"/v1/unbound-dot/trust/preview": "POST", "/v1/unbound-dot/trust/apply": "POST"}
	for p, m := range routes {
		if code, _ := call(f.client(t, "someone-else", nil), m, p, "{}"); code != 403 {
			t.Fatalf("%s for another certificate name: %d", p, code)
		}
	}
	for _, p := range []string{"/v1/unbound-dot/trust", "/v1/unbound-dot/trust/preview", "/v1/unbound-dot/trust/apply"} {
		if code, _ := call(good, routes[p], p, "{}"); code != 404 {
			t.Fatalf("%s on a build without it: %d", p, code)
		}
	}
	f.server.Manager = roles.NewManager(f.dirs, log.New(io.Discard, "", 0), unbounddot.New(unbounddot.Env{Run: f.server.Host.R}, f.dirs, filepath.Join(f.dirs.State, "unbound-dot")))
	grants := &activation.Store{Path: filepath.Join(t.TempDir(), "a.json")}
	activation.Install(grants)
	t.Cleanup(func() { activation.Install(&activation.Store{Path: filepath.Join(t.TempDir(), "x")}) })
	const name = `{"name":"dns1-7.unbound.fournine.ltd"}`
	if code, body := call(good, "POST", "/v1/unbound-dot/csr", name); code != 409 {
		t.Fatalf("a key was made without the grant: %d %s", code, body)
	}
	if code, _ := call(good, "PUT", "/v1/unbound-dot/identity", `{"cert_pem":"x","ca_pem":"y"}`); code != 409 {
		t.Fatalf("a certificate was taken without the grant: %d", code)
	}
	if err := grants.Replace([]activation.Grant{{Kind: "dot", Scope: activation.ScopeTest, ID: "T", Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	code, body := call(good, "POST", "/v1/unbound-dot/csr", name)
	if code != 200 || !strings.Contains(body, "CERTIFICATE REQUEST") || strings.Contains(body, "PRIVATE") {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := call(good, "POST", "/v1/unbound-dot/csr", `{"name":"*.fournine.ltd"}`); code != 422 {
		t.Fatalf("a wildcard was requested: %d", code)
	}
	if code, body := call(good, "PUT", "/v1/unbound-dot/identity", `{"cert_pem":"SECRETBYTES","ca_pem":"y"}`); code != 422 || strings.Contains(body, "SECRETBYTES") {
		t.Fatalf("%d %s", code, body)
	}
	f.server.DotTrust = &aghtrust.Env{Run: f.server.Host.R, Unit: "AdGuardHome", StatePath: filepath.Join(t.TempDir(), "t.json"), Root: t.TempDir(),
		Native: func() (bool, string) { return false, "runs in a container" }, PlainDNS: func(context.Context) (bool, error) { return false, nil }}
	if code, body := call(good, "GET", "/v1/unbound-dot/trust", ""); code != 200 || !strings.Contains(body, `"supported":false`) || !strings.Contains(body, "container") {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := call(good, "POST", "/v1/unbound-dot/trust/apply", `{"action":"install"}`); code != 400 {
		t.Fatalf("applied without an approval: %d", code)
	}
}
