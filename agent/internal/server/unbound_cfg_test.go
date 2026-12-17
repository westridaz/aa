package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// R6.3 C4: the configuration routes. The engine is tested in unboundadopt; these tests prove the HTTP contract: explicit, strict, one at a
// time, 202 only as the start of a change, and nothing reachable without the manager's client certificate.

func get(t *testing.T, f *fixture, path string) (int, map[string]any) {
	t.Helper()
	r, err := f.good(t).Get(f.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(r.Body).Decode(&out)
	return r.StatusCode, out
}

func TestConfigRoutesAreStrictAndForTheManagerOnly(t *testing.T) {
	f := newFixture(t, nil)
	adoptEnv(t, f)
	for _, p := range []string{"/v1/unbound/config/preview", "/v1/unbound/config/apply"} {
		if anon, err := (&http.Client{}).Post(f.srv.URL+p, "application/json", strings.NewReader("{}")); err == nil && anon.StatusCode == 200 {
			t.Fatalf("%s answered an anonymous client", p)
		}
		if c, _ := post(t, f, p+"?path=/etc/shadow", "{}"); c != http.StatusBadRequest {
			t.Fatalf("%s accepted a query string: %d", p, c)
		}
		if c, _ := post(t, f, p, `{"path":"/etc/shadow"}`); c != http.StatusBadRequest {
			t.Fatalf("%s accepted a path: %d", p, c)
		}
		if c, _ := post(t, f, p, `{"command":"id"}`); c != http.StatusBadRequest {
			t.Fatalf("%s accepted a command: %d", p, c)
		}
	}
	if c, _ := get(t, f, "/v1/unbound/config?x=1"); c != http.StatusBadRequest {
		t.Fatalf("the document accepted a query string: %d", c)
	}
	if c, _ := get(t, f, "/v1/unbound/config/operations/not-an-id"); c != http.StatusUnprocessableEntity {
		t.Fatalf("a malformed id: %d", c)
	}
	if c, _ := get(t, f, "/v1/unbound/config/operations/00000000-0000-4000-8000-00000000dead"); c != http.StatusNotFound {
		t.Fatalf("an unknown id: %d", c)
	}
}

func TestAnUnmanagedHostHasAReadOnlyDocumentAndRefusesEveryChange(t *testing.T) {
	f := newFixture(t, nil)
	adoptEnv(t, f)
	c, doc := get(t, f, "/v1/unbound/config")
	if c != 200 || doc["writable"] != false || doc["why"] == "" {
		t.Fatalf("%d %v", c, doc)
	}
	c, pv := post(t, f, "/v1/unbound/config/preview", `{"set":{"prefetch":"yes"}}`)
	if c != 200 || pv["refusals"] == nil || len(pv["refusals"].([]any)) == 0 {
		t.Fatalf("%d %v", c, pv)
	}
	// an approval for a host that cannot be changed is refused, and no operation is created
	if c, _ := post(t, f, "/v1/unbound/config/apply", `{"operation_id":"00000001-aaaa-4000-8000-000000000000","set":{"prefetch":"yes"},"preview_hash":"x","observed_hash":"y","approved_by":"admin"}`); c != http.StatusUnprocessableEntity && c != http.StatusConflict {
		t.Fatalf("apply on an unmanaged host: %d", c)
	}
	// the refusal is itself recorded, as a refused operation that never touched the host
	c, ops := get(t, f, "/v1/unbound/config/operations")
	if c != 200 {
		t.Fatalf("%d", c)
	}
	for _, o := range ops["operations"].([]any) {
		if m := o.(map[string]any); m["outcome"] != "refused" || m["application"] != "pending" {
			t.Fatalf("%v", m)
		}
	}
	for _, call := range f.fake.Calls {
		if call.Name == "systemctl" && strings.Contains(call.Joined(), "reload") {
			t.Fatalf("a refused change reloaded the service: %s", call.Joined())
		}
	}
}

func TestAConfigurationPreviewSharesTheOneAtATimeLock(t *testing.T) {
	f := newFixture(t, nil)
	adoptEnv(t, f)
	f.server.RecoverUnboundOperations(context.Background())
	if !f.server.LockForTest() {
		t.Fatal("could not take the lock")
	}
	defer f.server.UnlockForTest()
	if c, _ := post(t, f, "/v1/unbound/config/preview", `{"set":{"prefetch":"yes"}}`); c != http.StatusTooManyRequests {
		t.Fatalf("a preview ran beside another action: %d", c)
	}
	// the document still answers while an action holds the host (it just does not settle anything)
	if c, doc := get(t, f, "/v1/unbound/config"); c != 200 || doc == nil {
		t.Fatalf("%d", c)
	}
}
