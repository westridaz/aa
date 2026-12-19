package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/unboundadopt"
	"adguard-admin/agent/internal/unbounddisc"
)

func TestUnboundDiscoveryRouteIsReadOnlyAndForTheManagerOnly(t *testing.T) {
	f := newFixture(t, nil)
	f.server.UnboundDiscovery = func(context.Context) unbounddisc.Observation {
		return unbounddisc.Observation{SchemaVersion: unbounddisc.SchemaVersion, State: unbounddisc.StateDiscoveredUnmanaged}
	}
	resp, err := f.good(t).Get(f.srv.URL + "/v1/resolver/unbound")
	if err != nil {
		t.Fatal(err)
	}
	var o unbounddisc.Observation
	if err := json.NewDecoder(resp.Body).Decode(&o); err != nil || resp.StatusCode != 200 || o.State != unbounddisc.StateDiscoveredUnmanaged {
		t.Fatalf("%d %v %+v", resp.StatusCode, err, o)
	}
	resp.Body.Close()
	if anon, err := (&http.Client{}).Get(f.srv.URL + "/v1/resolver/unbound"); err == nil && anon.StatusCode == 200 {
		t.Fatal("an anonymous client was answered")
	}
	// nothing but GET exists on the route, and nothing in the request chooses what is run
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req, _ := http.NewRequest(m, f.srv.URL+"/v1/resolver/unbound", strings.NewReader("{}"))
		r, err := f.good(t).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusMethodNotAllowed && r.StatusCode != http.StatusNotFound {
			t.Fatalf("%s answered %d", m, r.StatusCode)
		}
	}
	r, err := f.good(t).Get(f.srv.URL + "/v1/resolver/unbound?path=/etc/shadow&cmd=id")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("a query string was accepted: %d", r.StatusCode)
	}
}

func TestUnboundDiscoveryRefusesToPileUp(t *testing.T) {
	f := newFixture(t, nil)
	started, release := make(chan struct{}), make(chan struct{})
	f.server.UnboundDiscovery = func(context.Context) unbounddisc.Observation {
		close(started)
		<-release
		return unbounddisc.Observation{}
	}
	done := make(chan int, 1)
	go func() {
		r, err := f.good(t).Get(f.srv.URL + "/v1/resolver/unbound")
		if err != nil {
			done <- -1
			return
		}
		r.Body.Close()
		done <- r.StatusCode
	}()
	<-started
	r, err := f.good(t).Get(f.srv.URL + "/v1/resolver/unbound")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second concurrent discovery got %d", r.StatusCode)
	}
	close(release)
	if c := <-done; c != 200 {
		t.Fatalf("first discovery got %d", c)
	}
}

// The real discovery on the host runner issues allow-listed commands only, whatever the host answers.
func TestRealDiscoveryThroughTheHostRunnerIssuesOnlyAllowListedCommands(t *testing.T) {
	f := newFixture(t, func(name string, args []string) execx.Result { return execx.Result{Err: context.DeadlineExceeded} })
	resp, err := f.good(t).Get(f.srv.URL + "/v1/resolver/unbound")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var o map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&o); err != nil || resp.StatusCode != 200 || o["schema_version"] == nil || o["discovery_hash"] == "" {
		t.Fatalf("%d %v %v", resp.StatusCode, err, o)
	}
	f.fake.Handler = nil
	for _, c := range f.fake.Calls {
		switch c.Name {
		case "dpkg-query", "dpkg", "systemctl", "ss", "unbound-checkconf", "unbound-control":
		default:
			t.Fatalf("unexpected command %s", c.Joined())
		}
		if c.Name == "dpkg-query" { // package names are arguments here ("unbound-anchor" is a name, not a command)
			continue
		}
		for _, w := range []string{"restart", "reload", "install", "enable", "stop", "start", "unbound-anchor"} {
			if strings.Contains(" "+c.Joined()+" ", " "+w+" ") {
				t.Fatalf("mutating command %s", c.Joined())
			}
		}
	}
}

// ---- adoption of an existing Unbound (R6.3 C3) ---------------------------------------------------------------------------- //

func adoptEnv(t *testing.T, f *fixture) {
	f.server.UnboundAdopt = &unboundadopt.Env{Root: t.TempDir(), R: f.fake, StateDir: t.TempDir(),
		Discover: func(context.Context) unbounddisc.Observation {
			return unbounddisc.Observation{State: unbounddisc.StateNotInstalled, StateReason: "no unbound", DiscoveryHash: "h1"}
		}}
}

func post(t *testing.T, f *fixture, path, body string) (int, map[string]any) {
	t.Helper()
	r, err := f.good(t).Post(f.srv.URL+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(r.Body).Decode(&out)
	return r.StatusCode, out
}

func TestAdoptRoutesAreExplicitAndForTheManagerOnly(t *testing.T) {
	f := newFixture(t, nil)
	adoptEnv(t, f)
	for _, p := range []string{"/v1/unbound/adopt/preview", "/v1/unbound/adopt/apply", "/v1/unbound/adopt/rollback", "/v1/unbound/adopt/release"} {
		if anon, err := (&http.Client{}).Post(f.srv.URL+p, "application/json", strings.NewReader("{}")); err == nil && anon.StatusCode == 200 {
			t.Fatalf("%s answered an anonymous client", p)
		}
		if c, _ := post(t, f, p+"?path=/etc/shadow", "{}"); c != http.StatusBadRequest {
			t.Fatalf("%s accepted a query string: %d", p, c)
		}
		if c, _ := post(t, f, p, `{"command":"id"}`); c != http.StatusBadRequest {
			t.Fatalf("%s accepted an unknown field: %d", p, c)
		}
		// nothing but POST exists on an action
		req, _ := http.NewRequest(http.MethodPut, f.srv.URL+p, strings.NewReader("{}"))
		r, err := f.good(t).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusMethodNotAllowed && r.StatusCode != http.StatusNotFound {
			t.Fatalf("PUT %s answered %d", p, r.StatusCode)
		}
	}
	r, err := f.good(t).Get(f.srv.URL + "/v1/unbound/adopt?x=1")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("status accepted a query string: %d", r.StatusCode)
	}
}

func TestAdoptPreviewRefusesAnUnsuitableHostAndApplyNeedsAnApproval(t *testing.T) {
	f := newFixture(t, nil)
	adoptEnv(t, f)
	c, out := post(t, f, "/v1/unbound/adopt/preview", `{"level":"observe"}`)
	if c != 200 || out["refusals"] == nil || len(out["refusals"].([]any)) == 0 {
		t.Fatalf("%d %v", c, out)
	}
	if c, _ := post(t, f, "/v1/unbound/adopt/apply", `{"level":"observe"}`); c != http.StatusUnprocessableEntity {
		t.Fatalf("apply without an approval: %d", c)
	}
	if c, _ := post(t, f, "/v1/unbound/adopt/apply", `{"level":"observe","observed_hash":"old","preview_hash":"x","approved_by":"a"}`); c != http.StatusConflict {
		t.Fatalf("apply against a changed host: %d", c)
	}
	if c, _ := post(t, f, "/v1/unbound/adopt/release", `{}`); c != http.StatusUnprocessableEntity {
		t.Fatalf("release of nothing: %d", c)
	}
	r, err := f.good(t).Get(f.srv.URL + "/v1/unbound/adopt")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var st map[string]any
	if err := json.NewDecoder(r.Body).Decode(&st); err != nil || st["state"] != "none" {
		t.Fatalf("%v %v", err, st)
	}
}

func TestAdoptActionsShareTheOneAtATimeLockWithDiscovery(t *testing.T) {
	f := newFixture(t, nil)
	adoptEnv(t, f)
	started, release := make(chan struct{}), make(chan struct{})
	f.server.UnboundDiscovery = func(context.Context) unbounddisc.Observation {
		close(started)
		<-release
		return unbounddisc.Observation{}
	}
	done := make(chan struct{})
	go func() {
		if r, err := f.good(t).Get(f.srv.URL + "/v1/resolver/unbound"); err == nil {
			r.Body.Close()
		}
		close(done)
	}()
	<-started
	if c, _ := post(t, f, "/v1/unbound/adopt/preview", `{"level":"observe"}`); c != http.StatusTooManyRequests {
		t.Fatalf("an action ran beside a discovery: %d", c)
	}
	close(release)
	<-done
}

// ---- R6.3 C5-R1: the upstream proof -------------------------------------------------------------------------------------- //

func proofStatus(t *testing.T, f *fixture, path string) int {
	t.Helper()
	r, err := f.good(t).Get(f.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	return r.StatusCode
}

func TestUpstreamProofIsReadOnlyTakesNoInputAndNeedsAManagedUnbound(t *testing.T) {
	f := newFixture(t, nil)
	if c := proofStatus(t, f, "/v1/unbound/upstream-proof?path=/etc/shadow"); c != http.StatusBadRequest {
		t.Fatalf("a query string was accepted: %d", c)
	}
	if c := proofStatus(t, f, "/v1/unbound/upstream-proof"); c != http.StatusConflict {
		t.Fatalf("without a managed Unbound: %d", c)
	}
	if anon, err := (&http.Client{}).Get(f.srv.URL + "/v1/unbound/upstream-proof"); err == nil && anon.StatusCode == 200 {
		t.Fatal("an anonymous client was answered")
	}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req, _ := http.NewRequest(m, f.srv.URL+"/v1/unbound/upstream-proof", strings.NewReader("{}"))
		r, err := f.good(t).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusMethodNotAllowed && r.StatusCode != http.StatusNotFound {
			t.Fatalf("%s answered %d", m, r.StatusCode)
		}
	}
}

func TestUpstreamProofIsRefusedWhileAnotherUnboundActionRuns(t *testing.T) {
	f := newFixture(t, nil)
	f.server.unboundMu.Lock()
	defer f.server.unboundMu.Unlock()
	if c := proofStatus(t, f, "/v1/unbound/upstream-proof"); c != http.StatusTooManyRequests {
		t.Fatalf("%d", c)
	}
}
