package keepalived

// Golden-file regression tests for everything an existing zone depends on: the
// rendered keepalived.conf, the ipvsadm commands behind drains, and the status
// the agent reports (owner, drained backend, standby).
//
// The golden files under testdata/golden were recorded from the code as it
// stood at the start of the encrypted-DNS work (see
// docs/design/encrypted-dns-phase1-baseline.md). They are the contract that a
// legacy specification (no `services`) keeps producing the same bytes. They
// also record today's known quirks on purpose (a TCP service checked with a
// UDP probe, unicast_src_ip without peers, a global first IPv6 VIP): a change
// to any of them is a deliberate, separately approved checkpoint, and it
// regenerates the affected files in the same commit:
//
//	UPDATE_GOLDEN=1 go test ./internal/roles/keepalived -run Golden
//
// Never regenerate to make an unexpected diff go away.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/canon"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/services"
)

// checkGolden compares got with testdata/golden/<name> byte for byte.
func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden file %s (record it with UPDATE_GOLDEN=1 only in an approved checkpoint): %v", path, err)
	}
	if string(want) != got {
		t.Fatalf("output differs from %s.\n--- want ---\n%s\n--- got ---\n%s", path, want, got)
	}
}

// Documentation addresses only: RFC 5737 (IPv4) and RFC 3849 (IPv6).
const (
	gv4VIP   = "192.0.2.53"
	gv6VIP   = "2001:db8:0:1::53"
	gv4A     = "192.0.2.11"
	gv4B     = "192.0.2.12"
	gv6A     = "2001:db8:0:1::11"
	gv6B     = "2001:db8:0:1::12"
	gAuth    = "8charsMx"
	gRouter  = 53
	gIface   = "eth0"
	gIPVS4   = `"ipvs":{"enabled":true,"vip":"` + gv4VIP + `","ports":[53],"protocols":["udp","tcp"],"algo":"wlc",`
	gBackend = `"backends":[{"name":"dns-a-1","address":"` + gv4A + `","port":53,"weight":1},{"name":"dns-b-2","address":"` + gv4B + `","port":53,"weight":2}],`
	gCheck   = `"check":{"interval_s":2,"timeout_s":2,"retry":2}}`
)

var goldenSpecs = []struct{ name, spec string }{
	{"ipv4-only-single-lb", `{"enabled":true,"vip":"192.0.2.53/24","router_id":53,"priority":100,"auth_pass":"` + gAuth + `","peers":[],"src_ip":"192.0.2.10","check_dns":"",` +
		gIPVS4 + gBackend + gCheck + `}`},
	{"ipv4-only-two-lb", `{"enabled":true,"vip":"192.0.2.53/24","router_id":53,"priority":150,"auth_pass":"` + gAuth + `","peers":["192.0.2.20"],"src_ip":"192.0.2.10","check_dns":"",` +
		gIPVS4 + gBackend + gCheck + `}`},
	{"ipv6-only", `{"enabled":true,"vip6":"2001:db8:0:1::53/64","router_id":53,"priority":100,"auth_pass":"` + gAuth + `","peers":[],"src_ip":"192.0.2.10","check_dns":"",` +
		`"ipvs":{"enabled":true,"vip6":"` + gv6VIP + `","ports":[53],"protocols":["udp","tcp"],"algo":"wlc",` +
		`"backends":[{"name":"dns-a-1","address6":"` + gv6A + `","port":53,"weight":1},{"name":"dns-b-2","address6":"` + gv6B + `","port":53,"weight":2}],` + gCheck + `}`},
	{"dual-stack", goldenDualSpec(`"address":"`+gv4A+`","address6":"`+gv6A+`"`, `"address":"`+gv4B+`","address6":"`+gv6B+`"`)},
	{"dual-stack-backend-without-ipv6", goldenDualSpec(`"address":"`+gv4A+`","address6":"`+gv6A+`"`, `"address":"`+gv4B+`"`)},
	{"vrrp-only-with-track-script", `{"enabled":true,"vip":"192.0.2.53/24","vip6":"2001:db8:0:1::53/64","router_id":53,"priority":120,"auth_pass":"` + gAuth +
		`","peers":["192.0.2.20"],"src_ip":"192.0.2.10","check_dns":"127.0.0.1:53"}`},
}

func goldenDualSpec(a, b string) string {
	return `{"enabled":true,"vip":"192.0.2.53/24","vip6":"2001:db8:0:1::53/64","router_id":53,"priority":100,"auth_pass":"` + gAuth + `","peers":[],"src_ip":"192.0.2.10","check_dns":"",` +
		`"ipvs":{"enabled":true,"vip":"` + gv4VIP + `","vip6":"` + gv6VIP + `","ports":[53],"protocols":["udp","tcp"],"algo":"wlc",` +
		`"backends":[{"name":"dns-a-1",` + a + `,"port":53,"weight":1},{"name":"dns-b-2",` + b + `,"port":53,"weight":2}],` + gCheck + `}`
}

func decodeGolden(t *testing.T, raw string) *Spec {
	t.Helper()
	spec, err := New(services.Host{R: &execx.Fake{}}).Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return spec.(*Spec)
}

func TestGoldenRender(t *testing.T) {
	for _, c := range goldenSpecs {
		t.Run(c.name, func(t *testing.T) {
			checkGolden(t, "render-"+c.name+".conf", Render(decodeGolden(t, c.spec), gIface))
		})
	}
}

// A rendered file must not depend on map order or the clock: render twice.
func TestGoldenRenderIsDeterministic(t *testing.T) {
	for _, c := range goldenSpecs {
		s := decodeGolden(t, c.spec)
		first := Render(s, gIface)
		for i := 0; i < 20; i++ {
			if Render(s, gIface) != first {
				t.Fatalf("%s: render is not deterministic", c.name)
			}
		}
	}
}

// ipvsListing builds `ipvsadm -Ln [--stats|--rate] --exact` text for the
// dual-stack zone. weights[name] is the destination weight (0 when drained or
// failed); counters scale with the position of the service.
func ipvsListing(kind string, weights map[string]int) string {
	type svc struct{ proto, vip, a, b string }
	svcs := []svc{
		{"UDP", gv4VIP, gv4A, gv4B}, {"TCP", gv4VIP, gv4A, gv4B},
		{"UDP", "[" + gv6VIP + "]", "[" + gv6A + "]", "[" + gv6B + "]"}, {"TCP", "[" + gv6VIP + "]", "[" + gv6A + "]", "[" + gv6B + "]"},
	}
	var b strings.Builder
	b.WriteString("IP Virtual Server version 1.2.1 (size=4096)\n")
	switch kind {
	case "plain":
		b.WriteString("Prot LocalAddress:Port Scheduler Flags\n  -> RemoteAddress:Port           Forward Weight ActiveConn InActConn\n")
	case "stats":
		b.WriteString("Prot LocalAddress:Port               Conns   InPkts  OutPkts  InBytes OutBytes\n  -> RemoteAddress:Port\n")
	default:
		b.WriteString("Prot LocalAddress:Port                 CPS    InPPS   OutPPS    InBPS   OutBPS\n  -> RemoteAddress:Port\n")
	}
	for i, s := range svcs {
		n := i + 1
		switch kind {
		case "plain":
			fmt.Fprintf(&b, "%s  %s:53 wlc\n", s.proto, s.vip)
			fmt.Fprintf(&b, "  -> %s:53                 Route   %d      %d          %d\n", s.a, weights["dns-a-1"], n, 10*n)
			fmt.Fprintf(&b, "  -> %s:53                 Route   %d      %d          %d\n", s.b, weights["dns-b-2"], 2*n, 20*n)
		case "stats":
			fmt.Fprintf(&b, "%s  %s:53 %d %d 0 %d 0\n", s.proto, s.vip, 300*n, 300*n, 24000*n)
			fmt.Fprintf(&b, "  -> %s:53 %d %d 0 %d 0\n", s.a, 100*n, 100*n, 8000*n)
			fmt.Fprintf(&b, "  -> %s:53 %d %d 0 %d 0\n", s.b, 200*n, 200*n, 16000*n)
		default:
			fmt.Fprintf(&b, "%s  %s:53 %d %d 0 %d 0\n", s.proto, s.vip, 3*n, 3*n, 240*n)
			fmt.Fprintf(&b, "  -> %s:53 %d %d 0 %d 0\n", s.a, n, n, 80*n)
			fmt.Fprintf(&b, "  -> %s:53 %d %d 0 %d 0\n", s.b, 2*n, 2*n, 160*n)
		}
	}
	return b.String()
}

// goldenHost fakes ipvsadm for the dual-stack zone. daemon is the output of
// `ipvsadm -Ln --daemon` ("" for none).
func goldenHost(weights map[string]int, daemon string) *execx.Fake {
	return &execx.Fake{Programs: map[string]bool{"ipvsadm": true, "systemctl": true, "journalctl": true}, Handler: func(name string, args []string) execx.Result {
		joined := strings.Join(args, " ")
		switch {
		case name == "systemctl" && len(args) > 0 && args[0] == "show":
			return execx.Result{Stdout: "LoadState=loaded\nActiveState=active\n"}
		case name != "ipvsadm":
			return execx.Result{}
		case strings.Contains(joined, "--daemon"):
			return execx.Result{Stdout: daemon}
		case strings.Contains(joined, "--stats"):
			return execx.Result{Stdout: ipvsListing("stats", weights)}
		case strings.Contains(joined, "--rate"):
			return execx.Result{Stdout: ipvsListing("rate", weights)}
		case joined == "-Ln":
			return execx.Result{Stdout: ipvsListing("plain", weights)}
		}
		return execx.Result{}
	}}
}

func goldenRole(t *testing.T, fake *execx.Fake, backupOnly bool, owner bool) *Role {
	t.Helper()
	dir := t.TempDir()
	r := NewWithDirs(services.Host{R: fake}, config.Dirs{State: dir})
	r.ProcRoot = filepath.Join(dir, "proc")
	r.ConfPath = filepath.Join(dir, "keepalived.conf")
	r.DockerEnvPath = filepath.Join(dir, "dockerenv-absent")
	r.Now = func() time.Time { return time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC) }
	vs := filepath.Join(r.ProcRoot, "sys", "net", "ipv4", "vs")
	if err := os.MkdirAll(vs, 0o755); err != nil {
		t.Fatal(err)
	}
	val := "0\n"
	if backupOnly {
		val = "1\n"
	}
	if err := os.WriteFile(filepath.Join(vs, "backup_only"), []byte(val), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(r.ProcRoot, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.ProcRoot, "net", "ip_vs"), []byte("IP Virtual Server version 1.2.1 (size=4096)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.Interfaces = fakeInterfaces
	r.Addrs = fakeAddrs(owner)
	return r
}

func statusJSON(t *testing.T, r *Role, s *Spec) string {
	t.Helper()
	out, err := r.Status(context.Background(), s, roles.Common{State: "ready", DesiredHash: "d", AppliedHash: "d", Version: "2.2.8", LastChange: "2026-12-13T11:00:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(out, "", "  ") // maps marshal with sorted keys
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n"
}

func TestGoldenStatusOwner(t *testing.T) {
	s := decodeGolden(t, goldenDualSpec(`"address":"`+gv4A+`","address6":"`+gv6A+`"`, `"address":"`+gv4B+`","address6":"`+gv6B+`"`))
	r := goldenRole(t, goldenHost(map[string]int{"dns-a-1": 1, "dns-b-2": 2}, "master sync daemon (mcast=eth0, syncid=53, maxlen=1472)\n"), false, true)
	checkGolden(t, "status-owner-dual-stack.json", statusJSON(t, r, s))
}

func TestGoldenStatusStandby(t *testing.T) {
	s := decodeGolden(t, goldenDualSpec(`"address":"`+gv4A+`","address6":"`+gv6A+`"`, `"address":"`+gv4B+`","address6":"`+gv6B+`"`))
	r := goldenRole(t, goldenHost(map[string]int{"dns-a-1": 1, "dns-b-2": 2}, "backup sync daemon (mcast=eth0, syncid=53, maxlen=1472)\n"), true, false)
	checkGolden(t, "status-standby-dual-stack.json", statusJSON(t, r, s))
}

// A drained backend: its destinations carry weight 0 in the kernel table, the
// drain survives in drained.json, and the status reports it.
func TestGoldenDrainedBackend(t *testing.T) {
	s := decodeGolden(t, goldenDualSpec(`"address":"`+gv4A+`","address6":"`+gv6A+`"`, `"address":"`+gv4B+`","address6":"`+gv6B+`"`))
	fake := goldenHost(map[string]int{"dns-a-1": 0, "dns-b-2": 2}, "master sync daemon (mcast=eth0, syncid=53, maxlen=1472)\n")
	r := goldenRole(t, fake, false, true)
	ctx := context.Background()
	if err := r.SetDrained(ctx, s, "dns-a-1", true); err != nil {
		t.Fatal(err)
	}
	var cmds []string
	record := func() {
		for _, c := range fake.Calls {
			if c.Name == "ipvsadm" && len(c.Args) > 0 && c.Args[0] == "-e" {
				cmds = append(cmds, c.Joined())
			}
		}
		fake.Calls = nil
	}
	record()
	cmds = append(cmds, "# re-applied after a reconcile")
	if err := r.reapplyDrains(ctx, s); err != nil {
		t.Fatal(err)
	}
	record()
	persisted, err := os.ReadFile(r.drainedPath())
	if err != nil {
		t.Fatal(err)
	}
	cmds = append(cmds, "# drained.json: "+strings.TrimSpace(string(persisted)))
	cmds = append(cmds, "# undrain")
	if err := r.SetDrained(ctx, s, "dns-a-1", false); err != nil {
		t.Fatal(err)
	}
	record()
	checkGolden(t, "drain-commands-dual-stack.txt", strings.Join(cmds, "\n")+"\n")

	// Status while drained.
	if err := r.SetDrained(ctx, s, "dns-a-1", true); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "status-drained-dual-stack.json", statusJSON(t, r, s))
}

func fakeInterfaces() ([]net.Interface, error) {
	return []net.Interface{{Name: "lo", Flags: net.FlagLoopback}, {Name: "eth0"}}, nil
}

// fakeAddrs: the VIP owner holds both VIPs on eth0; a standby holds neither.
func fakeAddrs(owner bool) func(net.Interface) ([]net.Addr, error) {
	cidr := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			panic(err)
		}
		n.IP = ip
		return n
	}
	return func(i net.Interface) ([]net.Addr, error) {
		if i.Name == "lo" {
			return []net.Addr{cidr("127.0.0.1/8")}, nil
		}
		addrs := []net.Addr{cidr("192.0.2.10/24")}
		if owner {
			addrs = append(addrs, cidr("192.0.2.53/24"), cidr("2001:db8:0:1::53/64"))
		}
		return addrs, nil
	}
}

// Records today's compatibility behaviour, not a wish: Decode ignores fields it
// does not know, and the hash the agent reports back is the hash of the raw
// spec. A spec carrying a field this agent does not understand therefore
// renders exactly like one without it and still reports as converged. Phase 1
// pins that; the capability-negotiation checkpoint replaces it so an
// unsupported specification can never report false convergence.
func TestGoldenUnknownSpecFieldsAreIgnoredToday(t *testing.T) {
	plain := goldenSpecs[3].spec // dual-stack
	withUnknown := strings.Replace(plain, `"ipvs":{"enabled":true,`,
		`"future_top_level":true,"ipvs":{"future_field":{"x":1},"services":[{"id":"doh","kind":"doh","proto":"tcp","port":443}],"enabled":true,`, 1)
	if withUnknown == plain {
		t.Fatal("test spec was not modified")
	}
	if Render(decodeGolden(t, plain), gIface) != Render(decodeGolden(t, withUnknown), gIface) {
		t.Fatal("unknown fields changed the rendered config")
	}
	h1, err1 := canon.Hash([]byte(plain))
	h2, err2 := canon.Hash([]byte(withUnknown))
	if err1 != nil || err2 != nil || h1 == h2 {
		t.Fatalf("the raw-spec hash must differ (%v %v), which is what makes a false convergence possible", err1, err2)
	}
}
