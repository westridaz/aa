package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"adguard-admin/agent/internal/execx"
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
