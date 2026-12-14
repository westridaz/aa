package keepalived

// R2: native DNS-over-TLS through IPVS Direct Routing. DoT is implemented and
// tested here; it stays refused by every production build (dotAvailable is false)
// and DoH and DoQ stay refused even where DoT is available. These tests prove
// the agent's rendering and decisions, not live TLS or keepalived behaviour.

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"adguard-admin/agent/internal/capabilities"
)

func unlockDoT(t *testing.T) {
	t.Helper()
	dotAvailable = true
	t.Cleanup(func() { dotAvailable = false })
}

const dnsDoT = `[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},` +
	`{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"}]`

// ---- independent gates ------------------------------------------------------------

func TestDoTIsRefusedByAProductionBuild(t *testing.T) {
	if dotAvailable || encryptedKindsAvailable {
		t.Fatal("the production locks must be closed by default")
	}
	err := decodeErr(t, explicitSpec(dnsDoT))
	if err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("DoT must be refused by default, got %v", err)
	}
	if capabilitySupported(capabilities.IPVSDoTProbeV1) {
		t.Fatal("a production build lists the DoT capability")
	}
	if got := capabilities.Supported(); len(got) != 1 || got[0] != capabilities.IPVSServicesV1 {
		t.Fatalf("advertised capabilities = %v", got)
	}
}

func TestLiftingDoTDoesNotLiftDoHOrDoQ(t *testing.T) {
	unlockDoT(t)
	if err := decodeErr(t, explicitSpec(dnsDoT)); err != nil {
		t.Fatalf("DoT must decode once its own gate is open: %v", err)
	}
	for _, kind := range []struct{ k, p string }{{"doh", "tcp"}, {"doq", "udp"}} {
		port := "8443"
		if kind.k == "doq" { // R4: native DoQ is fixed to UDP 853, so the fixture uses it
			port = "853"
		}
		raw := explicitSpec(`[{"id":"x","kind":"` + kind.k + `","proto":"` + kind.p + `","port":` + port + `}]`)
		if err := decodeErr(t, raw); err == nil || !strings.Contains(err.Error(), "not available") {
			t.Fatalf("%s must stay refused while only DoT is lifted, got %v", kind.k, err)
		}
	}
	if !capabilitySupported(capabilities.IPVSDoTProbeV1) || capabilitySupported(capabilities.IPVSDoHV1) || capabilitySupported(capabilities.IPVSDoQV1) {
		t.Fatal("capabilities must follow each kind's own gate")
	}
	// DoT alongside a refused kind is refused as a whole.
	both := explicitSpec(`[{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"},{"id":"doq","kind":"doq","proto":"udp","port":853}]`)
	if err := decodeErr(t, both); err == nil {
		t.Fatal("a spec with DoQ was accepted while only DoT is lifted")
	}
}

func TestEachEncryptedKindNeedsItsOwnCapabilityDeclaration(t *testing.T) {
	unlockEncrypted(t)
	dot := `[{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"}]`
	for name, c := range map[string]struct{ services, requires, want string }{
		"dot declares only the model":        {dot, `"ipvs.services.v1"`, "ipvs.dot-probe.v1"},
		"dot declares only DoH":              {dot, `"ipvs.services.v1","ipvs.doh.v1"`, "ipvs.dot-probe.v1"},
		"doh declares only the DoT capacity": {`[{"id":"doh","kind":"doh","proto":"tcp","port":443}]`, `"ipvs.services.v1","ipvs.dot-probe.v1"`, "ipvs.doh.v1"},
		"doq declares only the DoT capacity": {`[{"id":"doq","kind":"doq","proto":"udp","port":853}]`, `"ipvs.services.v1","ipvs.dot-probe.v1"`, "ipvs.doq.v1"},
	} {
		t.Run(name, func(t *testing.T) {
			raw := regexp.MustCompile(`"requires":\[[^\]]*\]`).ReplaceAllString(explicitSpec(c.services), `"requires":[`+c.requires+`]`)
			err := decodeErr(t, raw)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want a refusal naming %s", err, c.want)
			}
		})
	}
}

func TestADoTAgentDoesNotSatisfyADoHOrDoQRequirement(t *testing.T) {
	unlockDoT(t)
	raw := strings.Replace(explicitSpec(dnsDoT), `"ipvs.dot-probe.v1"]`, `"ipvs.dot-probe.v1","ipvs.doh.v1"]`, 1)
	err := decodeErr(t, raw)
	if err == nil || !strings.Contains(err.Error(), "ipvs.doh.v1") {
		t.Fatalf("a spec also requiring DoH must be refused by a DoT-only agent: %v", err)
	}
}

func TestVerifyServicesTreatsEachKindIndependently(t *testing.T) {
	unlockDoT(t)
	conf := Render(decodeGolden(t, explicitSpec(dnsDoT)), gIface)
	if p := ServiceProblems(conf, listingFor(conf), capabilitySupported); len(p) != 0 {
		t.Fatalf("a complete DoT director failed: %v", p)
	}
	// A file that also requires DoH is not satisfied by a DoT-only binary.
	withDoH := strings.Replace(conf, requiresHeader+" ", requiresHeader+" ipvs.doh.v1 ", 1)
	if p := ServiceProblems(withDoH, listingFor(withDoH), capabilitySupported); len(p) != 1 || !strings.Contains(p[0], "ipvs.doh.v1") {
		t.Fatalf("DoT support must not imply DoH: %v", p)
	}
	// A downgraded binary (the lock closed again) fails the DoT file: it is kept out of MASTER.
	dotAvailable = false
	if p := ServiceProblems(conf, listingFor(conf), capabilitySupported); len(p) == 0 || !strings.Contains(strings.Join(p, " "), "ipvs.dot-probe.v1") {
		t.Fatalf("a build without DoT passed a DoT configuration: %v", p)
	}
}

// ---- validation -------------------------------------------------------------------

func TestDoTNameAndCombinationValidation(t *testing.T) {
	unlockDoT(t)
	dot := func(name string) string {
		return explicitSpec(`[{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"` + name + `"}]`)
	}
	for _, bad := range []string{"", "192.0.2.1", "2001:db8::1", "[2001:db8::1]", "*.example.test", "example.test.", "example.test:853", "exa mple.test", "-bad.test", "bad-.test", "bad_name.test", "x.test/path", "a..test", strings.Repeat("a", 64) + ".test", strings.Repeat("a.", 130) + "test", "bücher.test"} {
		if err := decodeErr(t, dot(bad)); err == nil {
			t.Fatalf("tls_name %q was accepted", bad)
		}
	}
	if err := decodeErr(t, dot("DNS-Test.Example.Test")); err != nil {
		t.Fatalf("a mixed-case name is normalised, not refused: %v", err)
	}
	s := decodeGolden(t, dot("DNS-Test.Example.Test"))
	if s.IPVS.Services[0].TLSName != "dns-test.example.test" {
		t.Fatalf("name not normalised: %q", s.IPVS.Services[0].TLSName)
	}
	// DoT cannot share TCP 53, and two services cannot share one slot.
	if err := decodeErr(t, explicitSpec(`[{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},{"id":"dot","kind":"dot","proto":"tcp","port":53,"tls_name":"dns-test.example.test"}]`)); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("DoT on TCP 53 must clash with plain DNS: %v", err)
	}
	// DoT is TCP only.
	if err := decodeErr(t, explicitSpec(`[{"id":"dot","kind":"dot","proto":"udp","port":853,"tls_name":"dns-test.example.test"}]`)); err == nil {
		t.Fatal("DoT over UDP was accepted")
	}
}

// ---- rendering --------------------------------------------------------------------

func renderDoT(t *testing.T, raw string) string {
	t.Helper()
	unlockDoT(t)
	return Render(decodeGolden(t, raw), gIface)
}

func TestDoTDualStackRenderGolden(t *testing.T) {
	conf := renderDoT(t, explicitSpec(dnsDoT))
	checkGolden(t, "render-explicit-dot-dual-stack.conf", conf)
}

func TestDoTIPv4OnlyRenderGolden(t *testing.T) {
	raw := strings.Replace(explicitSpec(dnsDoT), `"vip6":"2001:db8:0:1::53/64",`, "", 1)
	raw = strings.Replace(raw, `"vip6":"`+gv6VIP+`",`, "", 1)
	conf := renderDoT(t, raw)
	if strings.Contains(conf, "adguard_admin6") || strings.Contains(conf, "[") {
		t.Fatalf("an IPv4-only zone rendered IPv6:\n%s", conf)
	}
	checkGolden(t, "render-explicit-dot-ipv4-only.conf", conf)
}

func TestDoTBackendWithoutIPv6RenderGolden(t *testing.T) {
	raw := strings.Replace(explicitSpec(dnsDoT), `,"address6":"`+gv6B+`"`, "", 1)
	conf := renderDoT(t, raw)
	if strings.Contains(conf, gv6B) {
		t.Fatal("an IPv4-only backend leaked into the IPv6 services")
	}
	checkGolden(t, "render-explicit-dot-backend-without-ipv6.conf", conf)
}

var dotLine = regexp.MustCompile(`misc_path "/usr/local/bin/adguard-admin-agent probe-dns --proto dot --tls-name (\S+) (?:--avoid (\S+) )?(\S+)"`)

func TestDoTServiceShapeAndProbeTargets(t *testing.T) {
	conf := renderDoT(t, explicitSpec(dnsDoT))
	// TCP 853 only, both families, no UDP 853, and 53 untouched.
	for _, vs := range []string{"virtual_server 192.0.2.53 853 {", "virtual_server 2001:db8:0:1::53 853 {"} {
		i := strings.Index(conf, vs)
		if i < 0 {
			t.Fatalf("missing %s", vs)
		}
		blk := conf[i : i+strings.Index(conf[i:], "\n}\n")]
		if !strings.Contains(blk, "protocol TCP") || !strings.Contains(blk, "lvs_method DR") || strings.Contains(blk, "UDP") {
			t.Fatalf("not a TCP direct-routing service:\n%s", blk)
		}
	}
	if countVirtual(conf) != 6 {
		t.Fatalf("virtual servers = %d, want 6 (dns udp, dns tcp, dot x two families)", countVirtual(conf))
	}
	// The probe connects to each backend's own address on 853, never to a VIP, with the strict name.
	vips := map[string]bool{gv4VIP: true, gv6VIP: true}
	targets := map[string]bool{}
	for _, m := range dotLine.FindAllStringSubmatch(conf, -1) {
		if m[1] != "dns-test.example.test" {
			t.Fatalf("probe name %q", m[1])
		}
		host := strings.Trim(strings.SplitN(strings.TrimPrefix(m[3], "["), "]", 2)[0], "[]")
		if i := strings.LastIndex(m[3], ":"); !strings.Contains(m[3], "[") && i > 0 {
			host = m[3][:i]
		}
		if vips[host] {
			t.Fatalf("the probe targets a VIP: %s", m[3])
		}
		targets[m[3]] = true
		if strings.Contains(m[3], ":") && strings.HasPrefix(m[3], "[") && m[2] != gv6VIP {
			t.Fatalf("the IPv6 probe must avoid the VIP as its source: %q", m[2])
		}
		if !strings.HasPrefix(m[3], "[") && m[2] != "" {
			t.Fatalf("an IPv4 probe got IPv6 source avoidance: %q", m[2])
		}
	}
	for _, want := range []string{gv4A + ":853", gv4B + ":853", "[" + gv6A + "]:853", "[" + gv6B + "]:853"} {
		if !targets[want] {
			t.Fatalf("no DoT probe for %s in %v", want, targets)
		}
	}
	// A DoT real server is never checked with a plain DNS probe.
	if strings.Contains(conf, "probe-dns --proto tcp "+gv4A+":853") || strings.Contains(conf, "probe-dns "+gv4A+":853") {
		t.Fatal("a DoT real server fell back to a plain DNS probe")
	}
	// Every real server keeps the failure semantics: inhibit on failure, bounded probe, retried.
	if strings.Count(conf, "inhibit_on_failure") != strings.Count(conf, "real_server ") {
		t.Fatal("a real server lost inhibit_on_failure")
	}
}

func TestPort53ServicesAndSourceBehaviourAreUnchangedByDoT(t *testing.T) {
	plain := renderDoT(t, explicitSpec(`[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53}]`))
	withDoT := renderDoT(t, explicitSpec(dnsDoT))
	blocks := func(conf string) string {
		var out []string
		for _, b := range strings.Split(conf, "\nvirtual_server ") {
			if strings.HasPrefix(b, "192.0.2.53 53 {") || strings.HasPrefix(b, "2001:db8:0:1::53 53 {") {
				end := strings.Index(b, "\n}\n")
				if end < 0 {
					end = len(b)
				}
				out = append(out, strings.TrimRight(b[:end], "\n}"))
			}
		}
		return strings.Join(out, "\n")
	}
	if a, b := blocks(plain), blocks(withDoT); a == "" || a != b {
		t.Fatalf("the port 53 services changed when DoT was added:\n%s\n---\n%s", a, b)
	}
	// And the VRRP part (source address, peers, instances) is identical apart from the gate.
	strip := func(conf string) string {
		i := strings.Index(conf, "vrrp_instance")
		return conf[i:strings.Index(conf, "virtual_server ")]
	}
	a, b := strip(plain), strip(withDoT)
	b = strings.ReplaceAll(b, "  track_script {\n    chk_services\n  }\n", "")
	if a != b {
		t.Fatalf("VRRP/source configuration changed beyond the gate:\n%s\n---\n%s", a, b)
	}
}

func TestPlainDNSZonesStayByteIdenticalWhenDoTExistsInTheBuild(t *testing.T) {
	legacy := goldenSpecs[3].spec
	before := Render(decodeGolden(t, legacy), gIface)
	unlockDoT(t)
	if after := Render(decodeGolden(t, legacy), gIface); after != before {
		t.Fatal("the DoT gate changed a legacy configuration")
	}
}

// ---- drains, reloads, health, durable state, rollback, downgrade -------------------

func TestDrainCoversTheDoTVirtualServersInBothFamilies(t *testing.T) {
	unlockDoT(t)
	e := newTxnEnv(t)
	s := e.explicit(dnsDoT)
	e.must(s)
	if err := e.role.SetDrained(context.Background(), s, "dns-a-1", true); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		for _, c := range [][2]string{{"TCP 192.0.2.53:853", gv4A + ":853"}, {"TCP [2001:db8:0:1::53]:853", "[" + gv6A + "]:853"}, {"TCP 192.0.2.53:53", gv4A + ":53"}, {"UDP 192.0.2.53:53", gv4A + ":53"}} {
			if w := e.weight(c[0], c[1]); w != 0 {
				t.Fatalf("%s: %s -> %s has weight %d, want 0 (drained)", when, c[0], c[1], w)
			}
		}
		if w := e.weight("TCP 192.0.2.53:853", gv4B+":853"); w == 0 {
			t.Fatalf("%s: the other backend was drained", when)
		}
	}
	check("after the drain")
	// A reload (new scheduler) rebuilds the table from the file; the drain must be put back.
	e.must(e.explicit(dnsDoT)) // identical: nothing to do, still drained
	check("after an identical reconcile")
	raw := strings.Replace(explicitSpec(dnsDoT), `"algo":"wlc"`, `"algo":"rr"`, 1)
	e.must(decodeGolden(t, raw))
	check("after a reload")
	e.sys.reloadFails = 1
	if err := e.converge(e.explicit(dnsDoT)); err == nil {
		t.Fatal("expected a failed reload")
	}
	check("after a rollback")
}

func TestDoTAppliedStateIsDurableAndSurvivesRollback(t *testing.T) {
	unlockDoT(t)
	e := newTxnEnv(t)
	e.must(e.explicit(plainTwo))
	e.must(e.explicit(dnsDoT))
	got, v := appliedOf(t, e.role, e.explicit(dnsDoT))
	if strings.Join(got, ",") != "dns-udp,dns-tcp,dot" || v["state"] != "verified" {
		t.Fatalf("%v %v", got, v)
	}
	// A failed move of the DoT port rolls back to the verified DoT configuration, not to nothing.
	before := e.active()
	e.sys.reloadFails = 1
	if err := e.converge(e.explicit(strings.Replace(dnsDoT, `"port":853`, `"port":8853`, 1))); err == nil {
		t.Fatal("expected failure")
	}
	if e.active() != before {
		t.Fatal("rollback did not restore the DoT configuration")
	}
	e.role = e.newRole() // agent restart
	if got, _ := appliedOf(t, e.role, e.explicit(dnsDoT)); strings.Join(got, ",") != "dns-udp,dns-tcp,dot" {
		t.Fatalf("after restart: %v", got)
	}
}

func TestDoTNeverConvergesFalselyWhenTheKernelLacksItsService(t *testing.T) {
	unlockDoT(t)
	e := newTxnEnv(t)
	s := e.explicit(dnsDoT)
	e.must(s)
	// The DoT virtual servers disappear from the kernel (a reboot that restored only part of the table).
	e.sys.mu.Lock()
	for k := range e.sys.kernel {
		if strings.HasSuffix(k, ":853") || strings.HasSuffix(k, "]:853") {
			delete(e.sys.kernel, k)
		}
	}
	e.sys.kernelIgnores = true
	e.sys.mu.Unlock()
	e.role = e.newRole()
	if err := e.converge(s); err == nil {
		t.Fatal("an incomplete service set was reported converged")
	}
	if got, v := appliedOf(t, e.role, s); len(got) != 0 || v["state"] != "unverified" {
		t.Fatalf("%v %v", got, v)
	}
}

func TestADowngradedBuildRefusesTheStoredDoTSpecAndLeavesTheFileAlone(t *testing.T) {
	unlockDoT(t)
	e := newTxnEnv(t)
	e.must(e.explicit(dnsDoT))
	conf, lkg := e.active(), e.lkg()
	dotAvailable = false // the older binary
	e.role = e.newRole()
	if err := decodeErr(t, explicitSpec(dnsDoT)); err == nil {
		t.Fatal("a build without DoT decoded a DoT spec")
	}
	if e.active() != conf || e.lkg() != lkg {
		t.Fatal("refusing the spec changed the active or last known good file")
	}
	// The configured service is not removed: its file stays, and keepalived's own gate decides eligibility.
	if !strings.Contains(e.active(), "--proto dot") {
		t.Fatal("the configured DoT service was silently removed")
	}
	raw, _ := os.ReadFile(e.sys.confPath)
	if p := ServiceProblems(string(raw), listingFor(string(raw)), capabilitySupported); len(p) == 0 {
		t.Fatal("the downgraded build would still pass the VRRP gate")
	}
}
