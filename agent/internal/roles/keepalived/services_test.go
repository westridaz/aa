package keepalived

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"adguard-admin/agent/internal/canon"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/services"
)

// The five services of the encrypted-DNS design. Encrypted kinds are locked in
// production builds; tests unlock them to prove the model, never to ship it.
const fiveServices = `[` +
	`{"id":"dns-udp","kind":"dns","proto":"udp","port":53},` +
	`{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},` +
	`{"id":"doh","kind":"doh","proto":"tcp","port":443},` +
	`{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"},` +
	`{"id":"doq","kind":"doq","proto":"udp","port":853}]`

func unlockEncrypted(t *testing.T) {
	t.Helper()
	encryptedKindsAvailable = true
	t.Cleanup(func() { encryptedKindsAvailable = false })
}

// explicitSpec is the dual-stack golden zone with `services` in place of
// ports and protocols.
func explicitSpec(servicesJSON string) string {
	requires := `"ipvs.services.v1"`
	if strings.Contains(servicesJSON, `"kind":"dot"`) {
		requires += `,"ipvs.dot-probe.v1"`
	}
	// Each encrypted kind declares its own capability.
	if strings.Contains(servicesJSON, `"kind":"doh"`) {
		requires += `,"ipvs.doh.v1"`
	}
	if strings.Contains(servicesJSON, `"kind":"doq"`) {
		requires += `,"ipvs.doq.v1"`
	}
	return `{"enabled":true,"requires":[` + requires + `],"vip":"192.0.2.53/24","vip6":"2001:db8:0:1::53/64","router_id":53,"priority":100,"auth_pass":"` + gAuth + `","peers":[],"src_ip":"192.0.2.10","check_dns":"",` +
		`"ipvs":{"enabled":true,"vip":"` + gv4VIP + `","vip6":"` + gv6VIP + `","services":` + servicesJSON + `,"algo":"wlc",` +
		`"backends":[{"name":"dns-a-1","address":"` + gv4A + `","address6":"` + gv6A + `","port":53,"weight":1},{"name":"dns-b-2","address":"` + gv4B + `","address6":"` + gv6B + `","port":53,"weight":2}],` + gCheck + `}`
}

func decodeErr(t *testing.T, raw string) error {
	t.Helper()
	_, err := New(services.Host{R: &execx.Fake{}}).Decode([]byte(raw))
	return err
}

func countVirtual(conf string) int {
	return strings.Count(conf, "\nvirtual_server ") + btoi(strings.HasPrefix(conf, "virtual_server "))
}
func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---- the model -------------------------------------------------------------

func TestExplicitFiveServicesRenderTenVirtualServers(t *testing.T) {
	unlockEncrypted(t)
	s := decodeGolden(t, explicitSpec(fiveServices))
	conf := Render(s, gIface)
	if n := countVirtual(conf); n != 10 {
		t.Fatalf("virtual servers = %d, want 10 (5 services x IPv4 and IPv6)\n%s", n, conf)
	}
	for _, want := range []string{
		"virtual_server 192.0.2.53 53 {", "virtual_server 192.0.2.53 443 {", "virtual_server 192.0.2.53 853 {",
		"virtual_server 2001:db8:0:1::53 53 {", "virtual_server 2001:db8:0:1::53 443 {", "virtual_server 2001:db8:0:1::53 853 {",
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %q", want)
		}
	}
	// LVS-DR everywhere, and the real server port equals the virtual port.
	if strings.Count(conf, "lvs_method DR") != 10 || strings.Contains(conf, "lvs_method NAT") {
		t.Fatal("every virtual server must be direct routing")
	}
	for _, vs := range strings.Split(conf, "virtual_server ")[1:] {
		head := strings.Fields(vs)
		port := head[1]
		if !strings.Contains(vs, " "+port+" {\n    weight") {
			t.Fatalf("real servers of %s %s do not use the virtual port:\n%s", head[0], port, vs)
		}
	}
	// Scheduler and weights are the zone's, not the service's.
	if strings.Count(conf, "lvs_sched wlc") != 10 || strings.Count(conf, "    weight 1\n") != 10 || strings.Count(conf, "    weight 2\n") != 10 {
		t.Fatal("scheduler or weights changed")
	}
	// Plain DNS keeps its probes; dot has its own native probe; the plain DNS probe
	// is never aimed at an encrypted port, and doh and doq still fail closed.
	if strings.Count(conf, "probe-dns") != 12 { // (dns-udp + dns-tcp + dot) x 2 backends x 2 families
		t.Fatalf("probe-dns used %d times, want 12", strings.Count(conf, "probe-dns"))
	}
	if strings.Count(conf, "probe-dns --proto dot --tls-name dns-test.example.test ") != 4 {
		t.Fatal("dot must use the native DoT probe for every real server")
	}
	if strings.Count(conf, `misc_path "/bin/false"`) != 8 {
		t.Fatal("doh and doq must fail closed until they have a probe")
	}
	checkGolden(t, "render-explicit-five-services-dual-stack.conf", conf)
}

func TestExplicitDNSOnlyIsByteIdenticalToLegacy(t *testing.T) {
	legacy := Render(decodeGolden(t, goldenSpecs[3].spec), gIface)
	explicit := Render(decodeGolden(t, explicitSpec(`[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53}]`)), gIface)
	if legacy != explicit {
		t.Fatalf("explicit dns-udp + dns-tcp differs from the legacy render\n--- legacy ---\n%s\n--- explicit ---\n%s", legacy, explicit)
	}
	// And the legacy golden itself did not move.
	checkGolden(t, "render-dual-stack.conf", legacy)
}

func TestExplicitOrderDoesNotChangeTheOutput(t *testing.T) {
	unlockEncrypted(t)
	reversed := `[` +
		`{"id":"doq","kind":"doq","proto":"udp","port":853},{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"},` +
		`{"id":"doh","kind":"doh","proto":"tcp","port":443},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},` +
		`{"id":"dns-udp","kind":"dns","proto":"udp","port":53}]`
	a := Render(decodeGolden(t, explicitSpec(fiveServices)), gIface)
	for i := 0; i < 20; i++ {
		if b := Render(decodeGolden(t, explicitSpec(reversed)), gIface); a != b {
			t.Fatal("service order changed the rendered file")
		}
	}
}

func TestExplicitDisabledOrRemovedServiceLeavesNothingBehind(t *testing.T) {
	unlockEncrypted(t)
	full := Render(decodeGolden(t, explicitSpec(fiveServices)), gIface)
	disabled := strings.Replace(fiveServices, `"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"`, `"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test","enabled":false`, 1)
	removed := strings.Replace(fiveServices, `{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"},`, ``, 1)
	if removed == fiveServices {
		t.Fatal("test did not remove dot")
	}
	for name, raw := range map[string]string{"disabled": disabled, "removed": removed} {
		conf := Render(decodeGolden(t, explicitSpec(raw)), gIface)
		if countVirtual(conf) != 8 {
			t.Fatalf("%s: virtual servers = %d, want 8", name, countVirtual(conf))
		}
		if strings.Contains(conf, "protocol TCP\n  real_server 192.0.2.11 853") || strings.Contains(conf, "--proto dot") {
			t.Fatalf("%s: dot is still rendered", name)
		}
		if !strings.Contains(conf, "virtual_server 192.0.2.53 853 {") { // doq (UDP 853) stays
			t.Fatalf("%s: doq must be untouched", name)
		}
		if conf == full {
			t.Fatalf("%s: the file did not change", name)
		}
	}
	// The whole file is rewritten, so nothing from the previous spec survives a converge.
	if Render(decodeGolden(t, explicitSpec(disabled)), gIface) != Render(decodeGolden(t, explicitSpec(removed)), gIface) {
		t.Fatal("disabled and removed must render the same")
	}
}

// ---- absent, null, empty ---------------------------------------------------

func TestServicesAbsentNullAndEmpty(t *testing.T) {
	// absent: the legacy ports x protocols model.
	legacy := decodeGolden(t, goldenSpecs[3].spec)
	if legacy.IPVS.Explicit || countVirtual(Render(legacy, gIface)) != 4 {
		t.Fatal("absent services must keep the legacy model (2 protocols x 2 families)")
	}
	// null: refused, never guessed.
	err := decodeErr(t, explicitSpec(`null`))
	if err == nil || !strings.Contains(err.Error(), "null") {
		t.Fatalf("null must be rejected with a clear error, got %v", err)
	}
	// []: valid and means no virtual services, VIPs still managed.
	empty := decodeGolden(t, explicitSpec(`[]`))
	if !empty.IPVS.Explicit || len(empty.IPVS.ServiceIDs()) != 0 {
		t.Fatal("an empty list is an explicit, empty model")
	}
	conf := Render(empty, gIface)
	if countVirtual(conf) != 0 || !strings.Contains(conf, "virtual_ipaddress") {
		t.Fatalf("empty services: no virtual servers, VIPs kept\n%s", conf)
	}
}

func TestServicesAndLegacyFieldsAreExclusive(t *testing.T) {
	both := strings.Replace(explicitSpec(`[{"id":"dns-udp","kind":"dns","proto":"udp","port":53}]`), `"services":`, `"ports":[53],"services":`, 1)
	if err := decodeErr(t, both); err == nil || !strings.Contains(err.Error(), "one or the other") {
		t.Fatalf("ports with services must be rejected, got %v", err)
	}
	both = strings.Replace(explicitSpec(`[]`), `"services":`, `"protocols":["udp"],"services":`, 1)
	if err := decodeErr(t, both); err == nil {
		t.Fatal("protocols with services must be rejected")
	}
}

// ---- validation ------------------------------------------------------------

func TestServiceValidation(t *testing.T) {
	unlockEncrypted(t)
	cases := []struct{ name, services, want string }{
		{"unsupported kind", `[{"id":"x","kind":"dnscrypt","proto":"udp","port":443}]`, "unsupported service kind"},
		{"empty kind", `[{"id":"x","kind":"","proto":"udp","port":53}]`, "unsupported service kind"},
		{"port zero", `[{"id":"x","kind":"dot","proto":"tcp","port":0}]`, "not a port"},
		{"port too big", `[{"id":"x","kind":"dot","proto":"tcp","port":65536}]`, "not a port"},
		{"negative port", `[{"id":"x","kind":"dot","proto":"tcp","port":-1}]`, "not a port"},
		{"plain dns off 53", `[{"id":"x","kind":"dns","proto":"udp","port":5353}]`, "stays on port 53"},
		{"dot over udp", `[{"id":"x","kind":"dot","proto":"udp","port":853}]`, "runs over tcp"},
		{"doh over udp", `[{"id":"x","kind":"doh","proto":"udp","port":443}]`, "runs over tcp"},
		{"doq over tcp", `[{"id":"x","kind":"doq","proto":"tcp","port":853}]`, "runs over udp"},
		{"bad protocol", `[{"id":"x","kind":"dns","proto":"sctp","port":53}]`, "udp or tcp"},
		{"duplicate id", `[{"id":"a","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"},{"id":"a","kind":"doh","proto":"tcp","port":443}]`, "duplicated"},
		{"same protocol and port", `[{"id":"a","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"},{"id":"b","kind":"doh","proto":"tcp","port":853}]`, "already used"},
		{"same slot even if one is disabled", `[{"id":"a","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"},{"id":"b","kind":"doh","proto":"tcp","port":853,"enabled":false}]`, "already used"},
		{"bad id", `[{"id":"Bad Id","kind":"dot","proto":"tcp","port":853}]`, "id"},
		{"empty id", `[{"id":"","kind":"dot","proto":"tcp","port":853}]`, "id"},
		{"unknown field", `[{"id":"a","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test","bogus":"x"}]`, "unknown field"},
		{"dot without tls_name", `[{"id":"a","kind":"dot","proto":"tcp","port":853}]`, "tls_name"},
		{"dot with an empty tls_name", `[{"id":"a","kind":"dot","proto":"tcp","port":853,"tls_name":""}]`, "tls_name"},
		{"dot with an IP as tls_name", `[{"id":"a","kind":"dot","proto":"tcp","port":853,"tls_name":"192.0.2.1"}]`, "not an IP"},
		{"dot with a hostile tls_name", `[{"id":"a","kind":"dot","proto":"tcp","port":853,"tls_name":"x.test\" ; rm -rf / #"}]`, "tls_name"},
		{"dot with a newline in tls_name", `[{"id":"a","kind":"dot","proto":"tcp","port":853,"tls_name":"x.test\nvirtual_server 1.1.1.1 53 {"}]`, "tls_name"},
		{"tls_name on plain dns", `[{"id":"a","kind":"dns","proto":"udp","port":53,"tls_name":"x.test"}]`, "only applies to dot"},
		// R4 superseded the old "tls_name on doq" refusal: a named DoQ service is how it
		// gets its native probe (see r4_test.go). The refusal that remains is for kinds
		// that have no native probe at all.
		{"tls_name on plain dns, tcp", `[{"id":"a","kind":"dns","proto":"tcp","port":53,"tls_name":"x.test"}]`, "only applies to dot, doh and doq"},
		{"doh with a hostile tls_name", `[{"id":"a","kind":"doh","proto":"tcp","port":443,"tls_name":"x.test\" ; rm -rf / #"}]`, "tls_name"},
		{"not a list", `{"id":"a"}`, "list"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := decodeErr(t, explicitSpec(c.services))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error = %v, want it to mention %q", err, c.want)
			}
		})
	}
	// Different protocols on the same port are fine: DoT (TCP 853) and DoQ (UDP 853).
	if err := decodeErr(t, explicitSpec(`[{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"},{"id":"doq","kind":"doq","proto":"udp","port":853}]`)); err != nil {
		t.Fatalf("TCP and UDP on 853 must coexist: %v", err)
	}
	// Configurable ports for the encrypted kinds.
	if err := decodeErr(t, explicitSpec(`[{"id":"doh","kind":"doh","proto":"tcp","port":8443}]`)); err != nil {
		t.Fatalf("a DoH port is configurable: %v", err)
	}
}

// ---- encrypted services are not activatable --------------------------------

func TestEncryptedServicesAreRefusedByAProductionBuild(t *testing.T) {
	if encryptedKindsAvailable {
		t.Fatal("encrypted services must default to unavailable")
	}
	for _, kind := range []struct{ k, p string }{{"doh", "tcp"}, {"dot", "tcp"}, {"doq", "udp"}} {
		raw := explicitSpec(`[{"id":"x","kind":"` + kind.k + `","proto":"` + kind.p + `","port":853}]`)
		if err := decodeErr(t, raw); err == nil || !strings.Contains(err.Error(), "not available") {
			t.Fatalf("%s must be refused, got %v", kind.k, err)
		}
	}
	if err := decodeErr(t, explicitSpec(`[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53}]`)); err != nil {
		t.Fatalf("plain DNS in the explicit model must work: %v", err)
	}
}

// ---- drains cover every explicit service ------------------------------------

func TestDrainCoversEveryExplicitService(t *testing.T) {
	unlockEncrypted(t)
	s := decodeGolden(t, explicitSpec(fiveServices))
	fake := goldenHost(map[string]int{"dns-a-1": 0, "dns-b-2": 2}, "master sync daemon (mcast=eth0, syncid=53, maxlen=1472)\n")
	r := goldenRole(t, fake, false, true)
	ctx := context.Background()
	var cmds []string
	record := func() {
		for _, c := range fake.Calls {
			if c.Name == "ipvsadm" && len(c.Args) > 0 && c.Args[0] == "-e" {
				cmds = append(cmds, c.Joined())
			}
		}
		fake.Calls = nil
	}
	if err := r.SetDrained(ctx, s, "dns-a-1", true); err != nil {
		t.Fatal(err)
	}
	record()
	if len(cmds) != 10 {
		t.Fatalf("drain edited %d virtual services, want 10:\n%s", len(cmds), strings.Join(cmds, "\n"))
	}
	cmds = append(cmds, "# re-applied after a reconcile")
	if err := r.reapplyDrains(ctx, s); err != nil {
		t.Fatal(err)
	}
	record()
	if len(cmds) != 21 {
		t.Fatalf("reapply edited %d, want 10 more", len(cmds)-11)
	}
	cmds = append(cmds, "# undrain")
	if err := r.SetDrained(ctx, s, "dns-a-1", false); err != nil {
		t.Fatal(err)
	}
	record()
	for _, c := range cmds {
		if strings.HasPrefix(c, "ipvsadm") && strings.Contains(c, "-w 0") && strings.Contains(c, "192.0.2.12") {
			t.Fatalf("the other backend must not be drained: %s", c)
		}
		// The real server port always equals the virtual port.
		if strings.HasPrefix(c, "ipvsadm") {
			f := strings.Fields(c)
			vip, rs := f[3], f[5]
			if vip[strings.LastIndex(vip, ":"):] != rs[strings.LastIndex(rs, ":"):] {
				t.Fatalf("virtual and real ports differ: %s", c)
			}
		}
	}
	checkGolden(t, "drain-commands-explicit-five-services.txt", strings.Join(cmds, "\n")+"\n")
}

// The status of an explicit zone counts plain DNS only, so encrypted services
// cannot inflate the DNS query rate, and says which services were applied.
func TestExplicitStatusReportsAppliedServices(t *testing.T) {
	unlockEncrypted(t)
	s := decodeGolden(t, explicitSpec(fiveServices))
	fake := goldenHost(map[string]int{"dns-a-1": 1, "dns-b-2": 2}, "master sync daemon (mcast=eth0, syncid=53, maxlen=1472)\n")
	r := goldenRole(t, fake, false, true)
	out, err := r.Status(context.Background(), s, roles.Common{State: "ready"})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	if m["service_model"] != "explicit" {
		t.Fatalf("service_model = %v", m["service_model"])
	}
	if got := m["applied_services"].([]string); len(got) != 0 {
		t.Fatalf("nothing converged yet, applied = %v", got)
	}
	r.mu.Lock()
	r.appliedServices = s.IPVS.ServiceIDs()
	r.mu.Unlock()
	out, _ = r.Status(context.Background(), s, roles.Common{State: "ready"})
	raw, _ := json.Marshal(out.(map[string]any)["applied_services"])
	if string(raw) != `["dns-udp","dns-tcp","doh","dot","doq"]` {
		t.Fatalf("applied_services = %s", raw)
	}
	// A legacy spec reports neither key: its status is byte for byte what it was.
	legacy, _ := r.Status(context.Background(), decodeGolden(t, goldenSpecs[3].spec), roles.Common{State: "ready"})
	if _, ok := legacy.(map[string]any)["service_model"]; ok {
		t.Fatal("legacy status gained service_model")
	}
}

// ---- capability negotiation on the agent -----------------------------------

func TestSpecRequiringAnUnknownCapabilityIsRejected(t *testing.T) {
	plain := goldenSpecs[3].spec
	future := strings.Replace(plain, `{"enabled":true,`, `{"enabled":true,"requires":["ipvs.services.v9"],`, 1)
	err := decodeErr(t, future)
	if err == nil || !strings.Contains(err.Error(), "ipvs.services.v9") {
		t.Fatalf("an unknown requirement must be refused, got %v", err)
	}
	// A legacy spec with no requirement still decodes: old managers keep working.
	if err := decodeErr(t, plain); err != nil {
		t.Fatal(err)
	}
	// Known requirement without using it is fine.
	if err := decodeErr(t, strings.Replace(plain, `{"enabled":true,`, `{"enabled":true,"requires":["ipvs.services.v1"],`, 1)); err != nil {
		t.Fatal(err)
	}
}

func TestServicesWithoutDeclaringTheRequirementAreRejected(t *testing.T) {
	raw := strings.Replace(explicitSpec(`[]`), `"requires":["ipvs.services.v1"],`, ``, 1)
	if err := decodeErr(t, raw); err == nil || !strings.Contains(err.Error(), "requires") {
		t.Fatalf("services without requires must be refused, got %v", err)
	}
}

// Replaces the Phase 1 test that recorded false convergence. An agent used to
// ignore fields it did not know and report the new spec as converged. Now a
// spec it cannot apply is refused at Put, before it is stored, so the last
// working configuration stays desired and applied.
func TestRejectedSpecNeverReplacesTheLastWorkingConfig(t *testing.T) {
	dir := t.TempDir()
	dirs := config.Dirs{State: dir}
	role := NewWithDirs(services.Host{R: &execx.Fake{}}, dirs)
	m := roles.NewManager(dirs, log.New(os.Stderr, "", 0), role)
	good := goldenSpecs[3].spec
	h1, err := m.Put("keepalived", []byte(good))
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"unknown requirement":      strings.Replace(good, `{"enabled":true,`, `{"enabled":true,"requires":["ipvs.services.v9"],`, 1),
		"null services":            explicitSpec(`null`),
		"encrypted service":        explicitSpec(`[{"id":"doh","kind":"doh","proto":"tcp","port":443}]`),
		"duplicate service":        explicitSpec(`[{"id":"a","kind":"dns","proto":"udp","port":53},{"id":"a","kind":"dns","proto":"tcp","port":53}]`),
		"services and legacy mix":  strings.Replace(explicitSpec(`[]`), `"services":`, `"ports":[53],"services":`, 1),
		"services w/o requirement": strings.Replace(explicitSpec(`[]`), `"requires":["ipvs.services.v1"],`, ``, 1),
	} {
		if _, err := m.Put("keepalived", []byte(bad)); err == nil {
			t.Fatalf("%s: Put accepted a spec this agent cannot apply", name)
		}
		if got := m.DesiredHash("keepalived"); got == nil || *got != h1 {
			t.Fatalf("%s: the desired spec changed after a rejected Put", name)
		}
		if st := m.Common("keepalived"); st.DesiredHash != h1 {
			t.Fatalf("%s: common desired hash changed", name)
		}
	}
	// The spec on disk is still the good one, so a restart reloads it.
	raw, err := os.ReadFile(filepath.Join(dirs.Desired(), "keepalived.json"))
	if err != nil {
		t.Fatal(err)
	}
	if canonHash(t, raw) != h1 {
		t.Fatal("the spec file on disk was replaced")
	}
	// A valid explicit spec is accepted and gets its own hash.
	h2, err := m.Put("keepalived", []byte(explicitSpec(`[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53}]`)))
	if err != nil || h2 == h1 {
		t.Fatalf("valid explicit spec: %v %q", err, h2)
	}
}

func canonHash(t *testing.T, raw []byte) string {
	t.Helper()
	h, err := canon.Hash(raw)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
