package keepalived

// R3: the DoH virtual service. The renderer gives a named DoH service the native DoH
// probe (it targets each backend's own address, never a VIP); DoH stays refused by every
// production build (dohAvailable is false) until R5 delivers certificate hot reload,
// validation and last-known-good retention. These tests prove the agent's decisions and
// rendering, not live TLS, the gateway or keepalived behaviour.

import (
	"regexp"
	"strings"
	"testing"

	"adguard-admin/agent/internal/capabilities"
)

func unlockDoH(t *testing.T) {
	t.Helper()
	dohAvailable = true
	t.Cleanup(func() { dohAvailable = false })
}

const dnsDoH = `[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},` +
	`{"id":"doh","kind":"doh","proto":"tcp","port":443,"tls_name":"dns-test.example.test"}]`

const dnsDoTDoH = `[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},` +
	`{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"dns-test.example.test"},` +
	`{"id":"doh","kind":"doh","proto":"tcp","port":443,"tls_name":"dns-test.example.test"}]`

func renderDoH(t *testing.T, raw string) string {
	t.Helper()
	unlockDoH(t)
	return Render(decodeGolden(t, raw), gIface)
}

func TestDoHIsRefusedByAProductionBuild(t *testing.T) {
	if dohAvailable || dotAvailable || encryptedKindsAvailable {
		t.Fatal("the production locks must be closed by default")
	}
	err := decodeErr(t, explicitSpec(dnsDoH))
	if err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("DoH must be refused by default, got %v", err)
	}
	if capabilitySupported(capabilities.IPVSDoHV1) {
		t.Fatal("a production build lists the DoH capability")
	}
	if got := capabilities.Supported(); len(got) != 1 || got[0] != capabilities.IPVSServicesV1 {
		t.Fatalf("advertised capabilities = %v", got)
	}
}

func TestLiftingDoHDoesNotLiftDoTOrDoQ(t *testing.T) {
	unlockDoH(t)
	if err := decodeErr(t, explicitSpec(dnsDoH)); err != nil {
		t.Fatalf("DoH must decode once its own gate is open: %v", err)
	}
	for _, kind := range []struct{ k, p, extra string }{{"dot", "tcp", `,"tls_name":"dns-test.example.test"`}, {"doq", "udp", ""}} {
		port := "8443"
		if kind.k == "doq" { // R4: native DoQ is fixed to UDP 853, so the fixture uses it
			port = "853"
		}
		raw := explicitSpec(`[{"id":"x","kind":"` + kind.k + `","proto":"` + kind.p + `","port":` + port + kind.extra + `}]`)
		if err := decodeErr(t, raw); err == nil || !strings.Contains(err.Error(), "not available") {
			t.Fatalf("%s must stay refused while only DoH is lifted, got %v", kind.k, err)
		}
	}
	if !capabilitySupported(capabilities.IPVSDoHV1) || capabilitySupported(capabilities.IPVSDoTProbeV1) || capabilitySupported(capabilities.IPVSDoQV1) {
		t.Fatal("capabilities must follow each kind's own gate")
	}
	// DoH next to a refused kind is refused as a whole.
	if err := decodeErr(t, explicitSpec(dnsDoTDoH)); err == nil {
		t.Fatal("a spec with DoT was accepted while only DoH is lifted")
	}
}

func TestADoHNameDoesNotMakeASpecRequireTheDoTCapability(t *testing.T) {
	unlockDoH(t)
	// explicitSpec declares the DoH capability and (only for dot) the DoT one.
	raw := explicitSpec(dnsDoH)
	if strings.Contains(raw, "ipvs.dot-probe.v1") {
		t.Fatal("the test fixture declares the DoT capability for a DoH-only spec")
	}
	conf := Render(decodeGolden(t, raw), gIface)
	if !strings.Contains(conf, requiresHeader+" ipvs.doh.v1 ipvs.services.v1") && !strings.Contains(conf, "ipvs.doh.v1") {
		t.Fatalf("the rendered file does not declare the DoH capability:\n%s", conf)
	}
	if strings.Contains(conf, "ipvs.dot-probe.v1") {
		t.Fatal("a DoH-only file requires the DoT capability")
	}
	if p := ServiceProblems(conf, listingFor(conf), capabilitySupported); len(p) != 0 {
		t.Fatalf("a complete DoH director failed: %v", p)
	}
	// A downgraded binary keeps the director out of MASTER.
	dohAvailable = false
	if p := ServiceProblems(conf, listingFor(conf), capabilitySupported); len(p) == 0 || !strings.Contains(strings.Join(p, " "), "ipvs.doh.v1") {
		t.Fatalf("a build without DoH passed a DoH configuration: %v", p)
	}
}

func TestDoHDualStackRenderGolden(t *testing.T) {
	checkGolden(t, "render-explicit-doh-dual-stack.conf", renderDoH(t, explicitSpec(dnsDoH)))
}

func TestDoHIPv4OnlyRenderGolden(t *testing.T) {
	raw := strings.Replace(explicitSpec(dnsDoH), `"vip6":"2001:db8:0:1::53/64",`, "", 1)
	raw = strings.Replace(raw, `"vip6":"`+gv6VIP+`",`, "", 1)
	conf := renderDoH(t, raw)
	if strings.Contains(conf, "adguard_admin6") || strings.Contains(conf, "[") {
		t.Fatalf("an IPv4-only zone rendered IPv6:\n%s", conf)
	}
	checkGolden(t, "render-explicit-doh-ipv4-only.conf", conf)
}

func TestDoTAndDoHTogetherRenderGolden(t *testing.T) {
	dotAvailable = true
	t.Cleanup(func() { dotAvailable = false })
	conf := renderDoH(t, explicitSpec(dnsDoTDoH))
	if countVirtual(conf) != 8 {
		t.Fatalf("virtual servers = %d, want 8 (dns udp, dns tcp, dot, doh x two families)", countVirtual(conf))
	}
	if !strings.Contains(conf, "ipvs.doh.v1") || !strings.Contains(conf, "ipvs.dot-probe.v1") {
		t.Fatalf("a DoT+DoH file must declare both capabilities:\n%s", conf)
	}
	checkGolden(t, "render-explicit-dot-doh-dual-stack.conf", conf)
}

var dohLine = regexp.MustCompile(`misc_path "/usr/local/bin/adguard-admin-agent probe-dns --proto doh --tls-name (\S+) (?:--avoid (\S+) )?(\S+)"`)

func TestDoHServiceShapeAndProbeTargets(t *testing.T) {
	conf := renderDoH(t, explicitSpec(dnsDoH))
	for _, vs := range []string{"virtual_server 192.0.2.53 443 {", "virtual_server 2001:db8:0:1::53 443 {"} {
		i := strings.Index(conf, vs)
		if i < 0 {
			t.Fatalf("missing %s", vs)
		}
		blk := conf[i : i+strings.Index(conf[i:], "\n}\n")]
		if !strings.Contains(blk, "protocol TCP") || !strings.Contains(blk, "lvs_method DR") || strings.Contains(blk, "UDP") {
			t.Fatalf("not a TCP direct-routing service:\n%s", blk)
		}
	}
	vips := map[string]bool{gv4VIP: true, gv6VIP: true}
	targets := map[string]bool{}
	for _, m := range dohLine.FindAllStringSubmatch(conf, -1) {
		if m[1] != "dns-test.example.test" {
			t.Fatalf("probe name %q", m[1])
		}
		host := m[3][:strings.LastIndex(m[3], ":")]
		host = strings.Trim(host, "[]")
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
	for _, want := range []string{gv4A + ":443", gv4B + ":443", "[" + gv6A + "]:443", "[" + gv6B + "]:443"} {
		if !targets[want] {
			t.Fatalf("no DoH probe for %s in %v", want, targets)
		}
	}
	if strings.Contains(conf, "/bin/false") {
		t.Fatal("a named DoH service still fails closed")
	}
	if strings.Count(conf, "inhibit_on_failure") != strings.Count(conf, "real_server ") {
		t.Fatal("a real server lost inhibit_on_failure")
	}
}

func TestADoHServiceWithoutANameStillFailsClosed(t *testing.T) {
	conf := renderDoH(t, explicitSpec(`[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"doh","kind":"doh","proto":"tcp","port":443}]`))
	if !strings.Contains(conf, "# no health probe for doh yet: fails closed") || !strings.Contains(conf, `misc_path "/bin/false"`) {
		t.Fatalf("an unnamed DoH service must fail closed:\n%s", conf)
	}
	if strings.Contains(conf, "--proto doh") {
		t.Fatal("an unnamed DoH service got a probe")
	}
}

func TestDoHNameValidationAndPlainZonesStayByteIdentical(t *testing.T) {
	unlockDoH(t)
	for _, bad := range []string{`x.test\" ; rm -rf / #`, `x.test\nvirtual_server 1.1.1.1 53 {`, `*.example.test`, `192.0.2.1`} {
		raw := explicitSpec(`[{"id":"a","kind":"doh","proto":"tcp","port":443,"tls_name":"` + bad + `"}]`)
		if err := decodeErr(t, raw); err == nil || !strings.Contains(err.Error(), "tls_name") {
			t.Fatalf("tls_name %q accepted: %v", bad, err)
		}
	}
	legacy := goldenSpecs[3].spec
	before := Render(decodeGolden(t, legacy), gIface)
	dohAvailable = false
	if after := Render(decodeGolden(t, legacy), gIface); after != before {
		t.Fatal("a plain zone changed because DoH exists in the build")
	}
}
