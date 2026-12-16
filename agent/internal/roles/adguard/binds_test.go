package adguard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"adguard-admin/agent/internal/aghyaml"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
)

// What `ss -H -lntup` prints on a stock Ubuntu Server: only the systemd-resolved stub holds port 53.
const stubOnly = `udp UNCONN 0 0 127.0.0.54:53 0.0.0.0:* users:(("systemd-resolve",pid=471,fd=16))
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=471,fd=14))
tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=471,fd=15))
tcp LISTEN 0 4096 127.0.0.54:53 0.0.0.0:* users:(("systemd-resolve",pid=471,fd=17))
tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=800,fd=3))
`

func addrs(t *testing.T, list ...string) func() ([]netip.Addr, error) {
	t.Helper()
	var out []netip.Addr
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return func() ([]netip.Addr, error) { return out, nil }
}

// ssRole answers `ss` with the given output and everything else with success.
func ssRole(t *testing.T, ss string, host ...string) (*Role, *execx.Fake) {
	t.Helper()
	fake := &execx.Fake{}
	fake.Handler = func(name string, args []string) execx.Result {
		if name == "ss" {
			return execx.Result{Stdout: ss}
		}
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return execx.Result{Err: errors.New("inactive")} // nothing is running on the host under test
		}
		return execx.Result{}
	}
	r := quietRole(fake)
	r.BareDir = t.TempDir()
	r.HostAddrs = addrs(t, host...)
	return r, fake
}

var stockHost = []string{"127.0.0.1", "10.0.1.200", "::1", "2a02:a469:614a:1001::200", "fe80::1"}

func standalone() *Spec {
	return &Spec{Enabled: true, InstallMethod: "bare_metal", WebBind: "127.0.0.1", WebPort: 3000,
		DNSBind: []string{"0.0.0.0"}, DNSPort: 53, AdminUsername: "admin", AdminPassword: "pw"}
}

func TestStockUbuntuStubGetsExplicitDualStackBinds(t *testing.T) {
	r, _ := ssRole(t, stubOnly, stockHost...)
	p, err := r.planDNSBinds(context.Background(), standalone())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.1.200", "127.0.0.1", "2a02:a469:614a:1001::200", "::1"}
	if !p.Explicit || strings.Join(p.Binds, ",") != strings.Join(want, ",") {
		t.Fatalf("binds %v explicit=%v, want %v", p.Binds, p.Explicit, want)
	}
	if !strings.Contains(p.Note, "127.0.0.53") || !strings.Contains(p.Note, "unchanged") {
		t.Fatalf("the report must say what was decided: %q", p.Note)
	}
}

func TestIPVSBackendKeepsTheVIPsHeldOnLoopback(t *testing.T) {
	r, _ := ssRole(t, stubOnly, "127.0.0.1", "10.0.1.200", "10.0.1.53", "::1", "2a02:a469:614a:1001::200", "2a02:a469:614a:1001::53")
	p, err := r.planDNSBinds(context.Background(), standalone())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"10.0.1.53", "2a02:a469:614a:1001::53"} {
		if !bindsAddr(p.Binds, v) {
			t.Fatalf("the VIP %s must be bound explicitly, binds %v", v, p.Binds)
		}
	}
}

func TestNothingElseOnThePortKeepsTheWildcard(t *testing.T) {
	for name, ss := range map[string]string{
		"no listener at all":           "",
		"unrelated ports only":         "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=8,fd=3))\n",
		"AdGuard Home already on 53":   "tcp LISTEN 0 4096 *:53 *:* users:((\"AdGuardHome\",pid=9,fd=7))\nudp UNCONN 0 0 *:53 *:* users:((\"AdGuardHome\",pid=9,fd=8))\n",
		"AdGuard Home beside the stub": "tcp LISTEN 0 4096 10.0.1.200:53 0.0.0.0:* users:((\"AdGuardHome\",pid=9,fd=7))\n",
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := ssRole(t, ss, stockHost...)
			p, err := r.planDNSBinds(context.Background(), standalone())
			if err != nil || p.Explicit || len(p.Binds) != 1 || p.Binds[0] != "0.0.0.0" {
				t.Fatalf("a host without a resolver stub must keep the wildcard: %+v %v", p, err)
			}
		})
	}
}

func TestExplicitSpecBindsAreNeverRewritten(t *testing.T) {
	r, _ := ssRole(t, stubOnly, stockHost...)
	s := standalone()
	s.DNSBind, s.DNSPort = []string{"127.0.0.1"}, 5335 // a colocated balancer: AdGuard Home on loopback:5335
	p, err := r.planDNSBinds(context.Background(), s)
	if err != nil || p.Explicit || p.Binds[0] != "127.0.0.1" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestGenuinePortConflictsAreRefusedWithAnActionableError(t *testing.T) {
	for name, ss := range map[string]string{
		"a wildcard dnsmasq":            "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsmasq\",pid=812,fd=4))\n",
		"a dual-stack bind9":            "tcp LISTEN 0 10 *:53 *:* users:((\"named\",pid=9,fd=21))\n",
		"dnsmasq on the host address":   stubOnly + "udp UNCONN 0 0 10.0.1.200:53 0.0.0.0:* users:((\"dnsmasq\",pid=812,fd=4))\n",
		"a program on 127.0.0.1":        stubOnly + "tcp LISTEN 0 10 127.0.0.1:53 0.0.0.0:* users:((\"pihole-FTL\",pid=77,fd=5))\n",
		"a program on the IPv6 address": stubOnly + "tcp LISTEN 0 10 [2a02:a469:614a:1001::200]:53 [::]:* users:((\"knotd\",pid=5,fd=5))\n",
	} {
		t.Run(name, func(t *testing.T) {
			r, fake := ssRole(t, ss, stockHost...)
			_, err := r.Converge(context.Background(), standalone(), "h", func(string, string) {})
			if err == nil || !strings.Contains(err.Error(), "already in use") || !strings.Contains(err.Error(), "AdGuard Home was not changed") {
				t.Fatalf("expected the conflict to be named, got %v", err)
			}
			if _, held := roles.AsDeterministic(err); !held {
				t.Fatal("a port conflict must be a held failure, not retried against the service every 30 seconds")
			}
			// ...and it is tried again as soon as who holds the port changes
			before := r.Fingerprint(context.Background(), standalone())
			ssChanged := strings.Replace(ss, "dnsmasq", "other", 1)
			r2, _ := ssRole(t, ssChanged+"\n", stockHost...)
			if ssChanged != ss && r2.Fingerprint(context.Background(), standalone()) == before {
				t.Fatal("the fingerprint must change when the port holder changes")
			}
			for _, c := range fake.Calls {
				if (c.Name == "systemctl" || c.Name == "docker") && !strings.Contains(c.Joined(), "is-active") && !strings.Contains(c.Joined(), "inspect") {
					t.Fatalf("a conflict must change nothing, but ran %s", c.Joined())
				}
			}
		})
	}
}

func TestSystemdResolvedIsNeverTouched(t *testing.T) {
	ts, port, bodies := dnsStrictWizard(t, nil)
	confDir := t.TempDir()
	yamlPath := filepath.Join(confDir, "AdGuardHome.yaml")
	fake, _ := hostFake(confDir)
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
	dnsStrictWizardWrites = func(ip string, p int) {
		_ = os.WriteFile(yamlPath, []byte("http:\n  address: 0.0.0.0:"+strconv.Itoa(p)+"\ndns:\n  bind_hosts:\n    - "+ip+"\n  port: 53\n"), 0o600)
	}
	t.Cleanup(func() { dnsStrictWizardWrites = nil })
	s := &Spec{Enabled: true, InstallMethod: "docker", Image: DefaultImage, WebBind: "127.0.0.1", WebPort: port,
		DNSBind: []string{"0.0.0.0"}, DNSPort: 53, AdminUsername: "admin", AdminPassword: "pw", Network: "host"}
	if _, err := r.Converge(context.Background(), s, "h1", func(string, string) {}); err != nil {
		t.Fatalf("fresh provisioning beside the resolver stub must succeed: %v", err)
	}
	if len(*bodies) != 1 {
		t.Fatalf("wizard ran %d times", len(*bodies))
	}
	var cfg struct {
		DNS struct {
			IP   string `json:"ip"`
			Port int    `json:"port"`
		} `json:"dns"`
	}
	_ = json.Unmarshal((*bodies)[0], &cfg)
	if cfg.DNS.IP != "10.0.1.200" || cfg.DNS.Port != 53 {
		t.Fatalf("the wizard must be given an address that can be bound, got %+v", cfg.DNS)
	}
	raw, _ := os.ReadFile(yamlPath)
	have, err := aghyaml.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(have.DNSBindHosts, ",") != "10.0.1.200,127.0.0.1,2a02:a469:614a:1001::200,::1" {
		t.Fatalf("all explicit addresses must be applied after the wizard: %v", have.DNSBindHosts)
	}
	for _, c := range fake.Calls {
		j := c.Joined()
		if strings.Contains(j, "resolved") || strings.Contains(j, "resolv.conf") || c.Name == "resolvectl" {
			t.Fatalf("the host resolver must not be touched: %s", j)
		}
	}
}

// dnsStrictWizardWrites lets a test write the yaml the real wizard would write.
var dnsStrictWizardWrites func(ip string, port int)

// dnsStrictWizard imitates AdGuard Home's first-run check on a host with the resolver stub: it refuses a wildcard DNS
// address with the kernel's message (a wildcard cannot share port 53 with 127.0.0.53) and accepts a specific address.
func dnsStrictWizard(t *testing.T, onConfigure func()) (*httptest.Server, int, *[][]byte) {
	t.Helper()
	configured := false
	var bodies [][]byte
	var port int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, rq *http.Request) {
		switch rq.URL.Path {
		case "/control/install/get_addresses":
			if configured {
				w.WriteHeader(404)
				return
			}
			w.WriteHeader(200)
		case "/control/install/configure":
			body, _ := io.ReadAll(rq.Body)
			var cfg struct {
				Web struct {
					IP   string `json:"ip"`
					Port int    `json:"port"`
				} `json:"web"`
				DNS struct {
					IP   string `json:"ip"`
					Port int    `json:"port"`
				} `json:"dns"`
			}
			_ = json.Unmarshal(body, &cfg)
			if cfg.DNS.IP == "0.0.0.0" || cfg.DNS.IP == "::" {
				w.WriteHeader(400)
				_, _ = w.Write([]byte("listen udp " + cfg.DNS.IP + ":53: bind: address already in use"))
				return
			}
			bodies = append(bodies, body)
			configured = true
			if dnsStrictWizardWrites != nil {
				dnsStrictWizardWrites(cfg.DNS.IP, cfg.Web.Port)
			}
			if onConfigure != nil {
				onConfigure()
			}
			w.WriteHeader(200)
		case "/control/status":
			if !configured {
				http.Redirect(w, rq, "/install.html", http.StatusFound)
				return
			}
			if u, p, ok := rq.BasicAuth(); !ok || u != "admin" || p != "pw" {
				w.WriteHeader(403)
				return
			}
			_, _ = w.Write([]byte(`{"version":"v1.0.2"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(ts.Close)
	_, ps, _ := strings.Cut(strings.TrimPrefix(ts.URL, "http://"), ":")
	port, _ = strconv.Atoi(ps)
	return ts, port, &bodies
}

// The state TEST-UNBOUND was left in: unconfigured, the setup page answering, every attempt refused.
func TestAFailedFirstRunClosesTheSetupPageAndTheNextAttemptRecovers(t *testing.T) {
	ts, port, bodies := dnsStrictWizard(t, nil)
	confDir := t.TempDir()
	yamlPath := filepath.Join(confDir, "AdGuardHome.yaml")
	dnsStrictWizardWrites = func(ip string, p int) {
		_ = os.WriteFile(yamlPath, []byte("http:\n  address: 0.0.0.0:"+strconv.Itoa(p)+"\ndns:\n  bind_hosts:\n    - "+ip+"\n  port: 53\n"), 0o600)
	}
	t.Cleanup(func() { dnsStrictWizardWrites = nil })
	fake, _ := hostFake(confDir)
	inner := fake.Handler
	ss := "" // the agent cannot see the stub (an older ss, no permission): the wizard's own refusal must still be safe
	fake.Handler = func(name string, args []string) execx.Result {
		if name == "ss" {
			return execx.Result{Stdout: ss}
		}
		return inner(name, args)
	}
	r := quietRole(fake)
	r.WizardBase = ts.URL
	r.HostAddrs = addrs(t, stockHost...)
	s := &Spec{Enabled: true, InstallMethod: "docker", Image: DefaultImage, WebBind: "127.0.0.1", WebPort: port,
		DNSBind: []string{"0.0.0.0"}, DNSPort: 53, AdminUsername: "admin", AdminPassword: "pw", Network: "host"}

	_, err := r.Converge(context.Background(), s, "h1", func(string, string) {})
	if err == nil || !strings.Contains(err.Error(), "address already in use") || !strings.Contains(err.Error(), "setup page was closed") {
		t.Fatalf("the failure must be actionable and say the setup page was closed: %v", err)
	}
	if _, held := roles.AsDeterministic(err); !held {
		t.Fatal("a rejected first run must be held, so the setup page is not reopened every 30 seconds")
	}
	if !strings.Contains(strings.Join(dockerCalls(fake), "|"), "docker stop adguardhome") {
		t.Fatalf("the unconfigured instance must be stopped, calls: %v", dockerCalls(fake))
	}
	if len(*bodies) != 0 {
		t.Fatal("nothing may be configured by the failed attempt")
	}

	// The operator upgrades the agent (or the stub becomes visible); the very same instance recovers, no reinstall.
	ss = stubOnly
	if _, err := r.Converge(context.Background(), s, "h1", func(string, string) {}); err != nil {
		t.Fatalf("the next attempt must recover the partially provisioned host: %v", err)
	}
	if len(*bodies) != 1 {
		t.Fatalf("wizard bodies: %d", len(*bodies))
	}
	// A third pass is a no-op: no second wizard run.
	if _, err := r.Converge(context.Background(), s, "h1", func(string, string) {}); err != nil {
		t.Fatal(err)
	}
	if len(*bodies) != 1 {
		t.Fatal("a repeated reconcile must not run the wizard again")
	}
}

func TestIfInet6KeepsStableGlobalAndLoopbackOnly(t *testing.T) {
	// build well-formed 32-hex lines
	lines := []string{
		"00000000000000000000000000000001 01 80 10 80 lo",
		"2a02a469614a10010000000000000200 02 40 00 80 eth0",
		"2a02a469614a10010000000000000053 01 80 00 80 lo",
		"2a02a469614a1001aaaaaaaaaaaaaaaa 02 40 00 01 eth0",
		"2a02a469614a1001bbbbbbbbbbbbbbbb 02 40 00 20 eth0",
		"2a02a469614a1001cccccccccccccccc 02 40 00 40 eth0",
		"fe80000000000000021a2bfffe3c4d5e 02 40 20 80 eth0",
	}
	got := parseIfInet6(strings.Join(lines, "\n"))
	var s []string
	for _, a := range got {
		s = append(s, a.String())
	}
	want := "::1,2a02:a469:614a:1001::200,2a02:a469:614a:1001::53"
	if strings.Join(s, ",") != want {
		t.Fatalf("got %v want %s (temporary, deprecated, tentative and link-local addresses must be left out; a VIP on lo is kept)", s, want)
	}
}

func TestNetworkOrderingDropInIsWrittenOnceAndReloaded(t *testing.T) {
	fake := &execx.Fake{}
	r := quietRole(fake)
	r.DropInDir = filepath.Join(t.TempDir(), "AdGuardHome.service.d")
	for i := 0; i < 3; i++ {
		if err := r.ensureNetworkOrdering(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(r.DropInDir, "10-adguard-admin-network.conf"))
	if err != nil || !strings.Contains(string(raw), "After=network-online.target") || !strings.Contains(string(raw), "RestartSec=5") {
		t.Fatalf("%v %q", err, raw)
	}
	reloads := 0
	for _, c := range fake.Calls {
		if c.Joined() == "systemctl daemon-reload" {
			reloads++
		}
	}
	if reloads != 1 {
		t.Fatalf("a repeated reconcile must not reload systemd again: %d reloads", reloads)
	}
}

func TestInstallDirectoryBecomesPrivate(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	r := quietRole(&execx.Fake{})
	r.BareDir = dir
	r.securePermissions()
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestContainerBridgesAreNotBindAddresses(t *testing.T) {
	for name, want := range map[string]bool{"docker0": true, "br-1a2b3c": true, "veth9f": true, "virbr0": true, "cni0": true, "eth0": false, "ens160": false,
		"bond0": false, "bond0.100": false, "wg0": false, "lo": false, "enp3s0": false, "brd0": false} {
		if got := containerBridge(name); got != want {
			t.Errorf("%s: %v want %v", name, got, want)
		}
	}
	// the IPv6 table lists the interface too: a container bridge's address is dropped, a physical one kept
	got := parseIfInet6("2a02a469614a10010000000000000200 02 40 00 80 eth0\n2a02a469614a10020000000000000001 05 40 00 80 docker0\n")
	if len(got) != 1 || got[0].String() != "2a02:a469:614a:1001::200" {
		t.Fatalf("%v", got)
	}
}

func TestConflictStopsAnUnconfiguredInstanceButNeverAConfiguredOne(t *testing.T) {
	dir := t.TempDir()
	for _, configured := range []bool{false, true} {
		fake := &execx.Fake{}
		fake.Handler = func(name string, args []string) execx.Result {
			if name == "ss" {
				return execx.Result{Stdout: "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsmasq\",pid=812,fd=4))\n"}
			}
			return execx.Result{}
		}
		r := quietRole(fake)
		r.BareDir = dir
		r.HostAddrs = addrs(t, stockHost...)
		yaml := filepath.Join(dir, "AdGuardHome.yaml")
		_ = os.Remove(yaml)
		if configured {
			_ = os.WriteFile(yaml, []byte("http:\n  address: 127.0.0.1:3000\n"), 0o600)
		}
		if r.Host.HasSystemd() { // only where systemd exists; the logic is the same, the check is the host's
			r.closeUnconfiguredSetup(context.Background(), standalone())
			stopped := false
			for _, c := range fake.Calls {
				stopped = stopped || c.Joined() == "systemctl stop AdGuardHome"
			}
			if stopped == configured {
				t.Fatalf("configured=%v stopped=%v", configured, stopped)
			}
		}
	}
}
