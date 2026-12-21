package adguard

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"adguard-admin/agent/internal/aghyaml"
	"adguard-admin/agent/internal/execx"
)

// R6.3 B5 finding (run 50815843563): on a host with the systemd-resolved stub, every 30 second pass published "configuring" at its start
// and "ready" only at its end, so the agent's proxy answered 503 for the length of every pass even though nothing changed. These tests drive
// the real role (the real Converge, the real bind planning, the real yaml editing) and record every state it publishes.

type published struct{ list []string }

func (p *published) report(state, message string) { p.list = append(p.list, state+": "+message) }

// configuredAGH is an AdGuard Home that was configured earlier: no first-run wizard, a login that answers.
func configuredAGH(t *testing.T) (*httptest.Server, int) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/control/install/get_addresses":
			w.WriteHeader(404)
		case "/control/status":
			if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "pw" {
				w.WriteHeader(403)
				return
			}
			_, _ = w.Write([]byte(`{"version":"v1.0.3"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(ts.Close)
	_, ps, _ := net.SplitHostPort(strings.TrimPrefix(ts.URL, "http://"))
	port, _ := strconv.Atoi(ps)
	return ts, port
}

const explicitStockBinds = "    - 10.0.1.200\n    - 127.0.0.1\n    - 2a02:a469:614a:1001::200\n    - ::1\n"

func writeYAML(t *testing.T, path string, port int, binds string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("http:\n  address: 127.0.0.1:"+strconv.Itoa(port)+"\ndns:\n  bind_hosts:\n"+binds+"  port: 53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// stubDockerHost is an installed, configured host-network container beside the resolver stub whose yaml already carries the planned binds.
func stubDockerHost(t *testing.T) (*Role, *Spec, *execx.Fake, string) {
	t.Helper()
	ts, port := configuredAGH(t)
	confDir := t.TempDir()
	yamlPath := filepath.Join(confDir, "AdGuardHome.yaml")
	writeYAML(t, yamlPath, port, explicitStockBinds)
	fake, created := hostFake(confDir)
	*created = true
	inner := fake.Handler
	fake.Handler = func(name string, args []string) execx.Result {
		if name == "ss" {
			return execx.Result{Stdout: stubOnly}
		}
		return inner(name, args)
	}
	r := quietRole(fake)
	r.WizardBase = ts.URL
	r.HostAddrs = addrs(t, stockHost...)
	s := &Spec{Enabled: true, InstallMethod: "docker", Image: DefaultImage, WebBind: "127.0.0.1", WebPort: port,
		DNSBind: []string{"0.0.0.0"}, DNSPort: 53, AdminUsername: "admin", AdminPassword: "pw", Network: "host"}
	return r, s, fake, yamlPath
}

func TestAnUnchangedPassBesideTheResolverStubPublishesNoTransientState(t *testing.T) {
	r, s, _, _ := stubDockerHost(t)
	for i := 1; i <= 3; i++ {
		var p published
		out, err := r.Converge(context.Background(), s, "h1", p.report)
		if err != nil || !out.Enabled || out.Version != "v1.0.3" {
			t.Fatalf("pass %d: %+v %v", i, out, err)
		}
		if len(p.list) != 0 {
			t.Fatalf("pass %d changed nothing (same spec, same binds, running container) but published %q; the role would be non-ready, and the agent's proxy would answer 503, for the whole pass", i, p.list)
		}
	}
}

func TestAPassThatReallyChangesBindsStillPublishesItAndExplainsTheStubPlan(t *testing.T) {
	r, s, fake, yamlPath := stubDockerHost(t)
	writeYAML(t, yamlPath, s.WebPort, "    - 0.0.0.0\n") // drifted: the wildcard cannot share port 53 with the stub
	var p published
	if _, err := r.Converge(context.Background(), s, "h1", p.report); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(p.list, " | ")
	if !strings.Contains(joined, "configuring: ") || !strings.Contains(joined, "applying listen addresses") {
		t.Fatalf("a real change of the listen addresses must be published: %q", p.list)
	}
	if !strings.Contains(joined, "bound to explicit addresses") {
		t.Fatalf("the published change must still say why the addresses are explicit: %q", p.list)
	}
	raw, _ := os.ReadFile(yamlPath)
	have, err := aghyaml.Read(raw)
	if err != nil || strings.Join(have.DNSBindHosts, ",") != "10.0.1.200,127.0.0.1,2a02:a469:614a:1001::200,::1" {
		t.Fatalf("the drifted binds must be corrected: %+v %v", have, err)
	}
	stopped := false
	for _, c := range fake.Calls {
		stopped = stopped || c.Joined() == "docker stop adguardhome"
	}
	if !stopped {
		t.Fatal("the container is restarted for a real change")
	}
	// and the next pass, nothing left to change, is quiet again
	var q published
	if _, err := r.Converge(context.Background(), s, "h1", q.report); err != nil || len(q.list) != 0 {
		t.Fatalf("after the correction the pass is unchanged and must be quiet: %v %q", err, q.list)
	}
}

func TestAContainerThatIsNotRunningStillPublishesStartingIt(t *testing.T) {
	r, s, fake, _ := stubDockerHost(t)
	inner := fake.Handler
	fake.Handler = func(name string, args []string) execx.Result {
		if name == "docker" && len(args) > 0 && args[0] == "inspect" {
			return execx.Result{Stdout: `[{"Image":"sha256:x","State":{"Running":false,"Status":"exited"},"Config":{"Image":"` + DefaultImage + `","Labels":{"adguard-admin.spec-hash":"h1"}}}]`}
		}
		return inner(name, args)
	}
	var p published
	if _, err := r.Converge(context.Background(), s, "h1", p.report); err != nil {
		t.Fatal(err)
	}
	if len(p.list) == 0 {
		t.Fatal("starting a stopped container is a real change and must be published (the proxy must not be ready while it starts)")
	}
}

func TestAChangedSpecStillPublishesRecreatingTheContainer(t *testing.T) {
	r, s, _, _ := stubDockerHost(t)
	var p published
	if _, err := r.Converge(context.Background(), s, "h2", p.report); err != nil { // the container carries the label of hash h1
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(p.list, "|"), "installing: recreating the AdGuard Home container") {
		t.Fatalf("a new desired state must be published as it is applied: %q", p.list)
	}
}

func TestADisabledRoleStillEndsStopped(t *testing.T) {
	r, s, _, _ := stubDockerHost(t)
	s.Enabled = false
	out, err := r.Converge(context.Background(), s, "h1", func(string, string) {})
	if err != nil || out.Enabled {
		t.Fatalf("a disabled role reports Enabled=false so the manager publishes stopped: %+v %v", out, err)
	}
}

func TestAnUnchangedPassOfTheNativeInstallBesideTheStubPublishesNoTransientState(t *testing.T) {
	ts, port := configuredAGH(t)
	_ = ts
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "AdGuardHome"), []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeYAML(t, filepath.Join(dir, "AdGuardHome.yaml"), port, explicitStockBinds)
	fake := &execx.Fake{Handler: func(name string, args []string) execx.Result {
		if name == "ss" {
			return execx.Result{Stdout: stubOnly}
		}
		return execx.Result{}
	}}
	r := quietRole(fake)
	r.BareDir = dir
	r.DropInDir = filepath.Join(t.TempDir(), "AdGuardHome.service.d")
	r.HostAddrs = addrs(t, stockHost...)
	if !r.Host.HasSystemd() {
		t.Skip("the native path needs systemd on the host running the test; the container variant above covers the same code")
	}
	s := &Spec{Enabled: true, InstallMethod: "bare_metal", WebBind: "127.0.0.1", WebPort: port, DNSBind: []string{"0.0.0.0"}, DNSPort: 53, AdminUsername: "admin", AdminPassword: "pw"}
	var first published
	if _, err := r.Converge(context.Background(), s, "h1", first.report); err != nil {
		t.Fatal(err)
	}
	for i := 2; i <= 4; i++ {
		var p published
		if _, err := r.Converge(context.Background(), s, "h1", p.report); err != nil {
			t.Fatal(err)
		}
		if len(p.list) != 0 {
			t.Fatalf("native pass %d changed nothing but published %q", i, p.list)
		}
	}
}
