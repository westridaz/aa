package server

import (
	"net/http"
	"strings"
	"testing"

	"adguard-admin/agent/internal/unboundlife"
)

// R6.3 C7: the lifecycle routes. The engine is tested in unboundlife; these tests prove the HTTP contract.

func lifeFixture(t *testing.T) *fixture {
	f := newFixture(t, nil)
	f.server.UnboundLife = &unboundlife.Env{Root: t.TempDir(), R: f.fake, StateDir: t.TempDir(), SpecEnabled: func() bool { return false }}
	return f
}

func TestLifecycleRoutesAreStrictAndForTheManagerOnly(t *testing.T) {
	f := lifeFixture(t)
	for _, p := range []string{"/v1/unbound/lifecycle/check-updates", "/v1/unbound/lifecycle/preview", "/v1/unbound/lifecycle/apply"} {
		if anon, err := (&http.Client{}).Post(f.srv.URL+p, "application/json", strings.NewReader("{}")); err == nil && anon.StatusCode == 200 {
			t.Fatalf("%s answered an anonymous client", p)
		}
		for _, body := range []string{`{"path":"/etc/shadow"}`, `{"command":"id"}`, `{"package":"openssh-server"}`} {
			if c, _ := post(t, f, p, body); c != http.StatusBadRequest {
				t.Fatalf("%s accepted %s: %d", p, body, c)
			}
		}
		if c, _ := post(t, f, p+"?x=1", "{}"); c != http.StatusBadRequest {
			t.Fatalf("%s accepted a query string", p)
		}
	}
	if c, _ := get(t, f, "/v1/unbound/lifecycle?x=1"); c != http.StatusBadRequest {
		t.Fatal(c)
	}
	if c, _ := get(t, f, "/v1/unbound/lifecycle/operations/not an id"); c != http.StatusNotFound {
		t.Fatal(c)
	}
}

func TestLifecycleOnAnUnmanagedHostRefusesEverythingAndRunsNoPackageCommand(t *testing.T) {
	f := lifeFixture(t)
	if c, doc := get(t, f, "/v1/unbound/lifecycle"); c != 200 || doc["facts"] == nil {
		t.Fatalf("%d %v", c, doc)
	}
	for _, k := range []string{"update", "release", "remove_config", "uninstall"} {
		c, pv := post(t, f, "/v1/unbound/lifecycle/preview", `{"kind":"`+k+`"}`)
		if c != 200 || pv["allowed"] != false {
			t.Fatalf("%s: %d %v", k, c, pv)
		}
		c, _ = post(t, f, "/v1/unbound/lifecycle/apply", `{"operation_id":"op-route-`+k[:3]+`1","kind":"`+k+`","preview_hash":"`+pv["hash"].(string)+`","approved_by":"admin","confirm":"uninstall unbound"}`)
		if c != http.StatusUnprocessableEntity {
			t.Fatalf("%s: apply on an unmanaged host: %d", k, c)
		}
	}
	if c, _ := post(t, f, "/v1/unbound/lifecycle/preview", `{"kind":"upgrade"}`); c != http.StatusUnprocessableEntity {
		t.Fatalf("an unknown kind: %d", c)
	}
	for _, call := range f.fake.Calls {
		j := call.Joined()
		if strings.Contains(j, "apt-get") && (strings.Contains(j, " install ") || strings.Contains(j, " remove ") || strings.Contains(j, "upgrade")) {
			t.Fatalf("a package command ran: %s", j)
		}
	}
}

func TestLifecycleSharesTheOneAtATimeLock(t *testing.T) {
	f := lifeFixture(t)
	if !f.server.LockForTest() {
		t.Fatal("could not take the lock")
	}
	defer f.server.UnlockForTest()
	for _, p := range []string{"/v1/unbound/lifecycle/check-updates", "/v1/unbound/lifecycle/preview", "/v1/unbound/lifecycle/apply"} {
		if c, _ := post(t, f, p, `{}`); c != http.StatusTooManyRequests {
			t.Fatalf("%s ran beside another action: %d", p, c)
		}
	}
	if c, _ := get(t, f, "/v1/unbound/lifecycle"); c != 200 {
		t.Fatalf("the read-only document must still answer: %d", c)
	}
}
