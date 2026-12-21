package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles/adguard"
)

// R6.3 B5 finding: the agent's proxy answered 503 "adguard is not ready" for the length of every unchanged 30 second reconciliation pass on a host
// with the systemd-resolved stub, because the pass published "configuring" first. These tests use the real manager, the real adguard role and the
// real proxy route; the only fakes are the command runner and AdGuard Home's own HTTP API.

const stubSS = `udp UNCONN 0 0 127.0.0.54:53 0.0.0.0:* users:(("systemd-resolve",pid=471,fd=16))
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=471,fd=14))
tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=471,fd=15))
tcp LISTEN 0 4096 127.0.0.54:53 0.0.0.0:* users:(("systemd-resolve",pid=471,fd=17))
`

type stubHost struct {
	f        *fixture
	port     int
	yaml     string
	hash     string
	holdVerb string
	entered  chan struct{}
	release  chan struct{}
	mu       sync.Mutex
}

func (h *stubHost) setHold(verb string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.holdVerb, h.entered, h.release = verb, make(chan struct{}, 1), make(chan struct{})
}

func (h *stubHost) enteredCh() chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.entered
}

// newStubHost: a configured host-network AdGuard Home container beside the resolver stub; the yaml carries (or not) the planned binds.
func newStubHost(t *testing.T, plannedBinds bool) *stubHost {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/control/install/get_addresses":
			w.WriteHeader(404)
		case "/control/status":
			if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "s3cret" {
				w.WriteHeader(403)
				return
			}
			_, _ = w.Write([]byte(`{"version":"v1.0.3","running":true}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(ts.Close)
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))
	port, _ := strconv.Atoi(ps)
	h := &stubHost{port: port}
	confDir := t.TempDir()
	h.yaml = filepath.Join(confDir, "AdGuardHome.yaml")
	binds := "    - 10.0.1.200\n    - 127.0.0.1\n    - ::1\n"
	if !plannedBinds {
		binds = "    - 0.0.0.0\n"
	}
	if err := os.WriteFile(h.yaml, []byte("http:\n  address: 127.0.0.1:"+strconv.Itoa(port)+"\ndns:\n  bind_hosts:\n"+binds+"  port: 53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.f = newFixture(t, func(name string, args []string) execx.Result {
		h.mu.Lock()
		verb, entered, release := h.holdVerb, h.entered, h.release
		hash := h.hash
		h.mu.Unlock()
		if verb != "" && ((name == "docker" && len(args) > 0 && args[0] == verb) || (name == verb)) {
			h.mu.Lock()
			h.holdVerb = "" // only the first call of a held pass blocks
			h.mu.Unlock()
			entered <- struct{}{}
			<-release
		}
		switch {
		case name == "ss":
			return execx.Result{Stdout: stubSS}
		case name == "docker" && args[0] == "version":
			return execx.Result{Stdout: "29.0.0"}
		case name == "docker" && args[0] == "inspect":
			return execx.Result{Stdout: `[{"Image":"sha256:abc","State":{"Running":true,"Status":"running"},"Config":{"Image":"adguard/adguardhome:latest","Labels":{"adguard-admin.spec-hash":"` + hash + `"}}}]`}
		case name == "docker" && args[0] == "volume":
			return execx.Result{Stdout: confDir + "\n"}
		}
		return execx.Result{}
	})
	role, _ := h.f.manager.Role("adguard")
	ar := role.(*adguard.Role)
	ar.WizardBase = ts.URL
	ar.HostAddrs = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("10.0.1.200"), netip.MustParseAddr("::1")}, nil
	}
	spec := map[string]any{"enabled": true, "install_method": "docker", "network": "host", "web_bind": "127.0.0.1", "web_port": port,
		"dns_bind": []string{"0.0.0.0"}, "dns_port": 53, "admin_username": "admin", "admin_password": "s3cret"}
	raw, _ := json.Marshal(spec)
	req, _ := http.NewRequest(http.MethodPut, h.f.srv.URL+"/v1/adguard", bytes.NewReader(raw))
	resp, err := h.f.good(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var acc struct {
		Hash string `json:"hash"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&acc)
	if resp.StatusCode != 202 || acc.Hash == "" {
		t.Fatalf("PUT: %d", resp.StatusCode)
	}
	h.mu.Lock()
	h.hash = acc.Hash // the container carries the label of the desired state: nothing to recreate
	h.mu.Unlock()
	return h
}

func (h *stubHost) proxy(t *testing.T, c *http.Client) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, h.f.srv.URL+"/v1/adguard/api/control/status", nil)
	req.SetBasicAuth("admin", "s3cret")
	resp, err := c.Do(req)
	if err != nil {
		t.Errorf("proxy request: %v", err) // callable from goroutines
		return -1
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func (h *stubHost) state() string { return h.f.manager.Common("adguard").State }

// During an unchanged pass the proxy answers: concurrent requests, every one of them, while a pass is held open in the middle of its work.
func TestProxyAnswersDuringAnUnchangedReconciliationPass(t *testing.T) {
	h := newStubHost(t, true)
	h.f.manager.ConvergeNow(context.Background(), "adguard")
	if h.state() != "ready" {
		t.Fatalf("the first pass must end ready: %s %q", h.state(), h.f.manager.Common("adguard").Message)
	}
	client := h.f.good(t)
	if c := h.proxy(t, client); c != 200 {
		t.Fatalf("ready: proxy %d", c)
	}
	for pass := 1; pass <= 3; pass++ {
		h.setHold("volume") // the pass is open: it has planned the binds and is about to read AdGuardHome.yaml
		done := make(chan struct{})
		go func() { h.f.manager.ConvergeNow(context.Background(), "adguard"); close(done) }()
		select {
		case <-h.enteredCh():
		case <-time.After(10 * time.Second):
			t.Fatal("the pass never reached the held step")
		}
		var wg sync.WaitGroup
		codes := make(chan int, 40)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 5; j++ {
					codes <- h.proxy(t, client)
				}
			}()
		}
		wg.Wait()
		close(codes)
		bad := 0
		for c := range codes {
			if c != 200 {
				bad++
			}
		}
		st := h.state()
		h.mu.Lock()
		rel := h.release
		h.mu.Unlock()
		close(rel)
		<-done
		if bad != 0 || st != "ready" {
			t.Fatalf("pass %d changed nothing, yet while it ran the role state was %q (message %q) and %d of 40 concurrent proxy requests were refused: the agent must stay ready during an unchanged reconciliation pass",
				pass, st, h.f.manager.Common("adguard").Message, bad)
		}
		if h.state() != "ready" {
			t.Fatalf("pass %d must end ready: %s", pass, h.state())
		}
	}
}

// A pass that really changes something stays visible: the role is not ready while it applies the listen addresses, and the proxy says so.
func TestProxyRefusesWhileAPassReallyChangesTheListenAddresses(t *testing.T) {
	h := newStubHost(t, false) // the yaml carries the wildcard: the pass must correct it
	h.setHold("stop")          // the container is stopped to rewrite the file
	done := make(chan struct{})
	go func() { h.f.manager.ConvergeNow(context.Background(), "adguard"); close(done) }()
	select {
	case <-h.enteredCh():
	case <-time.After(10 * time.Second):
		t.Fatal("the pass never reached the change")
	}
	st, msg := h.state(), h.f.manager.Common("adguard").Message
	code := h.proxy(t, h.f.good(t))
	h.mu.Lock()
	rel := h.release
	h.mu.Unlock()
	close(rel)
	<-done
	if st != "configuring" || !strings.Contains(msg, "applying listen addresses") || code != 503 {
		t.Fatalf("a real change must be published and must keep the proxy closed: state %q message %q proxy %d", st, msg, code)
	}
	if h.state() != "ready" || h.proxy(t, h.f.good(t)) != 200 {
		t.Fatalf("after the change the role is ready again: %s", h.state())
	}
}

// A failed pass and a stopped role keep the proxy closed.
func TestProxyStaysClosedForAnErrorAndForAStoppedRole(t *testing.T) {
	h := newStubHost(t, true)
	h.f.manager.ConvergeNow(context.Background(), "adguard")
	// the login stops working: an error outcome
	role, _ := h.f.manager.Role("adguard")
	_ = role
	raw, _ := json.Marshal(map[string]any{"enabled": true, "install_method": "docker", "network": "host", "web_bind": "127.0.0.1", "web_port": h.port,
		"dns_bind": []string{"0.0.0.0"}, "dns_port": 53, "admin_username": "admin", "admin_password": "wrong"})
	req, _ := http.NewRequest(http.MethodPut, h.f.srv.URL+"/v1/adguard", bytes.NewReader(raw))
	resp, err := h.f.good(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var acc struct {
		Hash string `json:"hash"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&acc)
	h.mu.Lock()
	h.hash = acc.Hash
	h.mu.Unlock()
	h.f.manager.ConvergeNow(context.Background(), "adguard")
	if h.state() != "error" || h.proxy(t, h.f.good(t)) != 503 {
		t.Fatalf("a rejected login is an error and the proxy stays closed: state %s", h.state())
	}
	raw, _ = json.Marshal(map[string]any{"enabled": false, "install_method": "docker", "network": "host", "web_bind": "127.0.0.1", "web_port": h.port,
		"dns_bind": []string{"0.0.0.0"}, "dns_port": 53, "admin_username": "admin", "admin_password": "s3cret"})
	req, _ = http.NewRequest(http.MethodPut, h.f.srv.URL+"/v1/adguard", bytes.NewReader(raw))
	resp, err = h.f.good(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = json.NewDecoder(resp.Body).Decode(&acc)
	h.mu.Lock()
	h.hash = acc.Hash
	h.mu.Unlock()
	h.f.manager.ConvergeNow(context.Background(), "adguard")
	if h.state() != "stopped" || h.proxy(t, h.f.good(t)) != 503 {
		t.Fatalf("a stopped role keeps the proxy closed: state %s", h.state())
	}
}
