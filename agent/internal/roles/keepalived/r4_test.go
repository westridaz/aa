package keepalived

// R4: the DoQ virtual service (RFC 9250, UDP 853). The renderer gives a named DoQ
// service the native DoQ probe, which targets each backend's own address and never a
// VIP; DoQ stays refused by every production build (doqAvailable is false) until its
// live qualification through IPVS is done. These tests prove the agent's decisions and
// rendering, not live QUIC, IPVS or keepalived behaviour, and they never claim any.

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"adguard-admin/agent/internal/capabilities"
)

func unlockDoQ(t *testing.T) {
	t.Helper()
	doqAvailable = true
	t.Cleanup(func() { doqAvailable = false })
}

const dnsDoQ = `[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},` +
	`{"id":"doq","kind":"doq","proto":"udp","port":853,"tls_name":"dns-test.example.test"}]`

const dnsDoTDoQ = `[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},` +
	`{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"},` +
	`{"id":"doq","kind":"doq","proto":"udp","port":853,"tls_name":"dns-test.example.test"}]`

func renderDoQ(t *testing.T, raw string) string {
	t.Helper()
	unlockDoQ(t)
	return Render(decodeGolden(t, raw), gIface)
}

// ---- the lock and independence -----------------------------------------------------

func TestDoQIsRefusedByAProductionBuild(t *testing.T) {
	if doqAvailable || dohAvailable || dotAvailable || encryptedKindsAvailable {
		t.Fatal("the production locks must be closed by default")
	}
	err := decodeErr(t, explicitSpec(dnsDoQ))
	if err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("DoQ must be refused by default, got %v", err)
	}
	if capabilitySupported(capabilities.IPVSDoQV1) {
		t.Fatal("a production build lists the DoQ capability")
	}
	if got := capabilities.Supported(); len(got) != 1 || got[0] != capabilities.IPVSServicesV1 {
		t.Fatalf("advertised capabilities = %v", got)
	}
}

func TestLiftingDoQDoesNotLiftDoTOrDoH(t *testing.T) {
	unlockDoQ(t)
	if err := decodeErr(t, explicitSpec(dnsDoQ)); err != nil {
		t.Fatalf("DoQ must decode once its own gate is open: %v", err)
	}
	for _, kind := range []struct{ k, p, port, extra string }{
		{"dot", "tcp", "853", `,"tls_name":"dns-test.example.test"`},
		{"doh", "tcp", "443", `,"tls_name":"dns-test.example.test"`},
	} {
		raw := explicitSpec(`[{"id":"x","kind":"` + kind.k + `","proto":"` + kind.p + `","port":` + kind.port + kind.extra + `}]`)
		if err := decodeErr(t, raw); err == nil || !strings.Contains(err.Error(), "not available") {
			t.Fatalf("%s must stay refused while only DoQ is lifted, got %v", kind.k, err)
		}
	}
	if !capabilitySupported(capabilities.IPVSDoQV1) || capabilitySupported(capabilities.IPVSDoTProbeV1) || capabilitySupported(capabilities.IPVSDoHV1) {
		t.Fatal("capabilities must follow each kind's own gate")
	}
	if err := decodeErr(t, explicitSpec(dnsDoTDoQ)); err == nil {
		t.Fatal("a spec with DoT was accepted while only DoQ is lifted")
	}
}

func TestLiftingDoTAndDoHDoesNotLiftDoQ(t *testing.T) {
	unlockDoT(t)
	unlockDoH(t)
	if err := decodeErr(t, explicitSpec(dnsDoQ)); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("DoQ must stay refused while DoT and DoH are lifted, got %v", err)
	}
	if capabilitySupported(capabilities.IPVSDoQV1) {
		t.Fatal("lifting DoT and DoH listed the DoQ capability")
	}
}

func TestADoQNameDoesNotMakeASpecRequireTheDoTCapability(t *testing.T) {
	unlockDoQ(t)
	raw := explicitSpec(dnsDoQ)
	if strings.Contains(raw, "ipvs.dot-probe.v1") || strings.Contains(raw, "ipvs.doh.v1") {
		t.Fatal("the fixture declares another kind's capability for a DoQ-only spec")
	}
	conf := Render(decodeGolden(t, raw), gIface)
	if !strings.Contains(conf, "ipvs.doq.v1") || strings.Contains(conf, "ipvs.dot-probe.v1") || strings.Contains(conf, "ipvs.doh.v1") {
		t.Fatalf("a DoQ-only file must declare the DoQ capability and nothing else encrypted:\n%s", conf)
	}
	if p := ServiceProblems(conf, listingFor(conf), capabilitySupported); len(p) != 0 {
		t.Fatalf("a complete DoQ director failed: %v", p)
	}
	// A downgraded binary keeps the director out of MASTER.
	doqAvailable = false
	if p := ServiceProblems(conf, listingFor(conf), capabilitySupported); len(p) == 0 || !strings.Contains(strings.Join(p, " "), "ipvs.doq.v1") {
		t.Fatalf("a build without DoQ passed a DoQ configuration: %v", p)
	}
}

func TestADoQSpecNeedsItsOwnCapabilityDeclaration(t *testing.T) {
	unlockEncrypted(t) // every kind supported, so the only thing missing is the declaration
	for name, requires := range map[string]string{
		"only the model":   `"ipvs.services.v1"`,
		"only DoT":         `"ipvs.services.v1","ipvs.dot-probe.v1"`,
		"only DoH and DoT": `"ipvs.services.v1","ipvs.doh.v1","ipvs.dot-probe.v1"`,
	} {
		raw := regexp.MustCompile(`"requires":\[[^\]]*\]`).ReplaceAllString(explicitSpec(dnsDoQ), `"requires":[`+requires+`]`)
		if err := decodeErr(t, raw); err == nil || !strings.Contains(err.Error(), "ipvs.doq.v1") {
			t.Fatalf("%s: got %v, want a refusal naming ipvs.doq.v1", name, err)
		}
	}
}

// ---- validation -------------------------------------------------------------------

func TestDoQNameAndCombinationValidation(t *testing.T) {
	unlockDoQ(t)
	doq := func(extra string) string {
		return explicitSpec(`[{"id":"doq","kind":"doq","proto":"udp","port":853` + extra + `}]`)
	}
	for _, bad := range []string{`x.test\" ; rm -rf / #`, `x.test\nvirtual_server 1.1.1.1 53 {`, `*.example.test`, `192.0.2.1`, `2001:db8::1`, `example.test.`, `example.test:853`, `bad_name.test`} {
		if err := decodeErr(t, doq(`,"tls_name":"`+bad+`"`)); err == nil || !strings.Contains(err.Error(), "tls_name") {
			t.Fatalf("tls_name %q accepted: %v", bad, err)
		}
	}
	if err := decodeErr(t, doq(`,"tls_name":"DNS-Test.Example.Test"`)); err != nil {
		t.Fatalf("a mixed-case name is normalised, not refused: %v", err)
	}
	if s := decodeGolden(t, doq(`,"tls_name":"DNS-Test.Example.Test"`)); s.IPVS.Services[0].TLSName != "dns-test.example.test" {
		t.Fatalf("name not normalised: %q", s.IPVS.Services[0].TLSName)
	}
	// Native DoQ is UDP 853 and nothing else.
	for name, c := range map[string]struct{ svc, want string }{
		"over tcp":                        {`[{"id":"q","kind":"doq","proto":"tcp","port":853}]`, "runs over udp"},
		"off port 853":                    {`[{"id":"q","kind":"doq","proto":"udp","port":8853}]`, "UDP port 853"},
		"on port 53":                      {`[{"id":"q","kind":"doq","proto":"udp","port":53}]`, "UDP port 853"},
		"two on one slot":                 {`[{"id":"a","kind":"doq","proto":"udp","port":853},{"id":"b","kind":"doq","proto":"udp","port":853}]`, "already used"},
		"clashing with a udp dns service": {`[{"id":"a","kind":"dns","proto":"udp","port":53},{"id":"b","kind":"doq","proto":"udp","port":853},{"id":"c","kind":"doq","proto":"udp","port":853,"enabled":false}]`, "already used"},
	} {
		if err := decodeErr(t, explicitSpec(c.svc)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: got %v, want %q", name, err, c.want)
		}
	}
	// DoT (TCP 853) and DoQ (UDP 853) are different slots: they coexist.
	unlockDoT(t)
	if err := decodeErr(t, explicitSpec(dnsDoTDoQ)); err != nil {
		t.Fatalf("DoT and DoQ must coexist on 853: %v", err)
	}
	// An unnamed DoQ service is valid (and fails closed, see below); a name on plain DNS is not.
	if err := decodeErr(t, doq(``)); err != nil {
		t.Fatalf("an unnamed DoQ service must be valid: %v", err)
	}
}

// ---- rendering --------------------------------------------------------------------

func TestDoQDualStackRenderGolden(t *testing.T) {
	checkGolden(t, "render-explicit-doq-dual-stack.conf", renderDoQ(t, explicitSpec(dnsDoQ)))
}

func TestDoQIPv4OnlyRenderGolden(t *testing.T) {
	raw := strings.Replace(explicitSpec(dnsDoQ), `"vip6":"2001:db8:0:1::53/64",`, "", 1)
	raw = strings.Replace(raw, `"vip6":"`+gv6VIP+`",`, "", 1)
	conf := renderDoQ(t, raw)
	if strings.Contains(conf, "adguard_admin6") || strings.Contains(conf, "[") {
		t.Fatalf("an IPv4-only zone rendered IPv6:\n%s", conf)
	}
	checkGolden(t, "render-explicit-doq-ipv4-only.conf", conf)
}

func TestDoTAndDoQCoexistOnPort853RenderGolden(t *testing.T) {
	unlockDoT(t)
	conf := renderDoQ(t, explicitSpec(dnsDoTDoQ))
	if countVirtual(conf) != 8 {
		t.Fatalf("virtual servers = %d, want 8 (dns udp, dns tcp, dot, doq x two families)", countVirtual(conf))
	}
	for _, want := range []string{"virtual_server 192.0.2.53 853 {", "virtual_server 2001:db8:0:1::53 853 {"} {
		if strings.Count(conf, want) != 2 {
			t.Fatalf("%q must appear twice (TCP for DoT, UDP for DoQ):\n%s", want, conf)
		}
	}
	if !strings.Contains(conf, "ipvs.doq.v1") || !strings.Contains(conf, "ipvs.dot-probe.v1") {
		t.Fatalf("a DoT+DoQ file must declare both capabilities:\n%s", conf)
	}
	checkGolden(t, "render-explicit-dot-doq-dual-stack.conf", conf)
}

var doqLine = regexp.MustCompile(`misc_path "/usr/local/bin/adguard-admin-agent probe-dns --proto doq --tls-name (\S+) (?:--avoid (\S+) )?(\S+)"`)

func TestDoQServiceShapeAndProbeTargets(t *testing.T) {
	conf := renderDoQ(t, explicitSpec(dnsDoQ))
	for _, vs := range []string{"virtual_server 192.0.2.53 853 {", "virtual_server 2001:db8:0:1::53 853 {"} {
		i := strings.Index(conf, vs)
		if i < 0 {
			t.Fatalf("missing %s", vs)
		}
		blk := conf[i : i+strings.Index(conf[i:], "\n}\n")]
		if !strings.Contains(blk, "protocol UDP") || !strings.Contains(blk, "lvs_method DR") || strings.Contains(blk, "TCP") {
			t.Fatalf("not a UDP direct-routing service:\n%s", blk)
		}
		// Nothing changes how IPVS tracks UDP flows for this service: no persistence,
		// no per-service or global timeout (the IPVS design is in docs/design/encrypted-dns-r4.md).
		for _, banned := range []string{"persistence", "lvs_timeouts", "timeout_udp", "ops", "sh-fallback"} {
			if strings.Contains(blk, banned) {
				t.Fatalf("DoQ service changes IPVS flow handling (%q):\n%s", banned, blk)
			}
		}
	}
	if strings.Contains(conf, "persistence") || strings.Contains(conf, "lvs_timeouts") {
		t.Fatal("a global IPVS timeout or persistence setting was rendered")
	}
	vips := map[string]bool{gv4VIP: true, gv6VIP: true}
	targets := map[string]bool{}
	for _, m := range doqLine.FindAllStringSubmatch(conf, -1) {
		if m[1] != "dns-test.example.test" {
			t.Fatalf("probe name %q", m[1])
		}
		host := strings.Trim(m[3][:strings.LastIndex(m[3], ":")], "[]")
		if vips[host] {
			t.Fatalf("the probe targets a VIP: %s", m[3])
		}
		targets[m[3]] = true
		if strings.HasPrefix(m[3], "[") && m[2] != gv6VIP {
			t.Fatalf("the IPv6 probe must avoid the VIP as its source: %q", m[2])
		}
		if !strings.HasPrefix(m[3], "[") && m[2] != "" {
			t.Fatalf("an IPv4 probe got IPv6 source avoidance: %q", m[2])
		}
	}
	for _, want := range []string{gv4A + ":853", gv4B + ":853", "[" + gv6A + "]:853", "[" + gv6B + "]:853"} {
		if !targets[want] {
			t.Fatalf("no DoQ probe for %s in %v", want, targets)
		}
	}
	if strings.Contains(conf, "/bin/false") {
		t.Fatal("a named DoQ service still fails closed")
	}
	if strings.Count(conf, "inhibit_on_failure") != strings.Count(conf, "real_server ") {
		t.Fatal("a real server lost inhibit_on_failure")
	}
}

func TestADoQServiceWithoutANameStillFailsClosed(t *testing.T) {
	conf := renderDoQ(t, explicitSpec(`[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"doq","kind":"doq","proto":"udp","port":853}]`))
	if !strings.Contains(conf, "# no health probe for doq yet: fails closed") || !strings.Contains(conf, `misc_path "/bin/false"`) {
		t.Fatalf("an unnamed DoQ service must fail closed:\n%s", conf)
	}
	if strings.Contains(conf, "--proto doq") {
		t.Fatal("an unnamed DoQ service got a probe")
	}
}

// ---- nothing else moves --------------------------------------------------------------

// blocksOf splits a rendered file into its virtual_server blocks, keyed by their header.
func blocksOf(conf string) map[string]string {
	out := map[string]string{}
	for _, b := range strings.Split(conf, "\nvirtual_server ")[1:] {
		end := strings.Index(b, "\n}\n")
		if end < 0 {
			end = len(b)
		}
		head := b[:strings.Index(b, "{")]
		proto := ""
		if i := strings.Index(b, "protocol "); i >= 0 {
			proto = strings.Fields(b[i:])[1]
		}
		out[head+proto] = strings.TrimRight(b[:end], "\n} ")
	}
	return out
}

func TestPlainDNSAndDoTAreByteIdenticalWhenDoQIsAdded(t *testing.T) {
	unlockDoT(t)
	before := blocksOf(Render(decodeGolden(t, explicitSpec(dnsDoT)), gIface))
	after := blocksOf(renderDoQ(t, explicitSpec(dnsDoTDoQ)))
	if len(before) != 6 || len(after) != 8 {
		t.Fatalf("virtual servers before/after = %d/%d, want 6/8", len(before), len(after))
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("the %q block changed when DoQ was added:\n%s\n---\n%s", k, v, after[k])
		}
	}
}

func TestPlainDNSZonesStayByteIdenticalWhenDoQExistsInTheBuild(t *testing.T) {
	legacy := goldenSpecs[3].spec
	before := Render(decodeGolden(t, legacy), gIface)
	unlockDoQ(t)
	if after := Render(decodeGolden(t, legacy), gIface); after != before {
		t.Fatal("the DoQ gate changed a legacy configuration")
	}
}

// ---- drains, reloads, health, durable state, rollback, downgrade ----------------------

func TestDrainCoversTheDoQVirtualServersInBothFamilies(t *testing.T) {
	unlockDoQ(t)
	e := newTxnEnv(t)
	s := e.explicit(dnsDoQ)
	e.must(s)
	if err := e.role.SetDrained(context.Background(), s, "dns-a-1", true); err != nil {
		t.Fatal(err)
	}
	check := func(when string) {
		t.Helper()
		for _, c := range [][2]string{{"UDP 192.0.2.53:853", gv4A + ":853"}, {"UDP [2001:db8:0:1::53]:853", "[" + gv6A + "]:853"}, {"TCP 192.0.2.53:53", gv4A + ":53"}, {"UDP 192.0.2.53:53", gv4A + ":53"}} {
			if w := e.weight(c[0], c[1]); w != 0 {
				t.Fatalf("%s: %s -> %s has weight %d, want 0 (drained)", when, c[0], c[1], w)
			}
		}
		if w := e.weight("UDP 192.0.2.53:853", gv4B+":853"); w == 0 {
			t.Fatalf("%s: the other backend was drained", when)
		}
	}
	check("after the drain")
	e.must(e.explicit(dnsDoQ))
	check("after an identical reconcile")
	e.must(decodeGolden(t, strings.Replace(explicitSpec(dnsDoQ), `"algo":"wlc"`, `"algo":"rr"`, 1)))
	check("after a reload")
	e.sys.reloadFails = 1
	if err := e.converge(e.explicit(dnsDoQ)); err == nil {
		t.Fatal("expected a failed reload")
	}
	check("after a rollback")
}

func TestDoQServiceChangesAreReloadsNotRestarts(t *testing.T) {
	// DoT keeps the services gate in place, so only the DoQ virtual server changes: a reload.
	unlockDoT(t)
	unlockDoQ(t)
	e := newTxnEnv(t)
	e.must(e.explicit(dnsDoTDoQ))
	// Changing the DoQ probe name touches only its virtual servers (the capability header is unchanged).
	renamed := strings.Replace(dnsDoTDoQ, `"id":"doq","kind":"doq","proto":"udp","port":853,"tls_name":"dns-test.example.test"`, `"id":"doq","kind":"doq","proto":"udp","port":853,"tls_name":"other.example.test"`, 1)
	e.sys.resetCalls()
	e.must(e.explicit(renamed))
	if e.sys.called("systemctl restart") != 0 || e.sys.called("systemctl reload") == 0 {
		t.Fatalf("a DoQ service change must stay a reload: %v", mutating(e.sys.Calls))
	}
	if !strings.Contains(e.active(), "--proto doq --tls-name other.example.test") || !strings.Contains(e.active(), "--proto dot --tls-name dns-test.example.test") {
		t.Fatal("the DoQ change did not reach the file, or it touched DoT")
	}
	e.sys.resetCalls()
	e.must(e.explicit(dnsDoTDoQ))
	if e.sys.called("systemctl restart") != 0 {
		t.Fatalf("restoring the DoQ name must stay a reload: %v", mutating(e.sys.Calls))
	}
	// Entering and leaving the gate through DoQ alone is a restart-class change, like any gated kind.
	e2 := newTxnEnv(t)
	e2.must(e2.explicit(plainTwo))
	e2.sys.resetCalls()
	e2.must(e2.explicit(dnsDoQ))
	if e2.sys.called("systemctl restart") == 0 {
		t.Fatalf("adding the first encrypted service (the gate) must be restart-class: %v", mutating(e2.sys.Calls))
	}
}

func TestDoQAppliedStateIsDurableAndSurvivesRollback(t *testing.T) {
	unlockDoQ(t)
	e := newTxnEnv(t)
	e.must(e.explicit(plainTwo))
	e.must(e.explicit(dnsDoQ))
	got, v := appliedOf(t, e.role, e.explicit(dnsDoQ))
	if strings.Join(got, ",") != "dns-udp,dns-tcp,doq" || v["state"] != "verified" {
		t.Fatalf("%v %v", got, v)
	}
	before := e.active()
	e.sys.reloadFails = 1
	// A failed edit of the DoQ service (a new name) rolls back to the verified DoQ configuration.
	if err := e.converge(e.explicit(strings.Replace(dnsDoQ, "dns-test.example.test", "other.example.test", 1))); err == nil {
		t.Fatal("expected failure")
	}
	if e.active() != before {
		t.Fatal("rollback did not restore the DoQ configuration")
	}
	e.role = e.newRole() // agent restart
	if got, _ := appliedOf(t, e.role, e.explicit(dnsDoQ)); strings.Join(got, ",") != "dns-udp,dns-tcp,doq" {
		t.Fatalf("after restart: %v", got)
	}
}

func TestDoQNeverConvergesFalselyWhenTheKernelLacksItsService(t *testing.T) {
	unlockDoQ(t)
	e := newTxnEnv(t)
	s := e.explicit(dnsDoQ)
	e.must(s)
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

func TestADowngradedBuildRefusesTheStoredDoQSpecAndLeavesTheFileAlone(t *testing.T) {
	unlockDoQ(t)
	e := newTxnEnv(t)
	e.must(e.explicit(dnsDoQ))
	conf, lkg := e.active(), e.lkg()
	doqAvailable = false // the older binary
	e.role = e.newRole()
	if err := decodeErr(t, explicitSpec(dnsDoQ)); err == nil {
		t.Fatal("a build without DoQ decoded a DoQ spec")
	}
	if e.active() != conf || e.lkg() != lkg {
		t.Fatal("refusing the spec changed the active or last known good file")
	}
	if !strings.Contains(e.active(), "--proto doq") {
		t.Fatal("the configured DoQ service was silently removed")
	}
	raw, _ := os.ReadFile(e.sys.confPath)
	if p := ServiceProblems(string(raw), listingFor(string(raw)), capabilitySupported); len(p) == 0 {
		t.Fatal("the downgraded build would still pass the VRRP gate")
	}
}

func TestDoQGateIsRenderedAndIsHardEligibilityLikeTheOtherKinds(t *testing.T) {
	conf := renderDoQ(t, explicitSpec(dnsDoQ))
	if !strings.Contains(conf, gateScript) && !strings.Contains(conf, "chk_services") {
		t.Fatalf("a DoQ zone has no services gate:\n%s", conf)
	}
	if strings.Count(conf, "track_script") < 2 {
		t.Fatalf("the gate must be tracked by both address families' instances:\n%s", conf)
	}
}
