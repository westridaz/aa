package keepalived

import (
	"regexp"
	"strings"
	"testing"
)

var probeLine = regexp.MustCompile(`misc_path "/usr/local/bin/adguard-admin-agent probe-dns (.*)"`)

type probeUse struct{ vip, proto, args string }

// probesOf lists every plain DNS health-check command with the virtual service
// (VIP and protocol) it belongs to.
func probesOf(t *testing.T, conf string) []probeUse {
	t.Helper()
	var out []probeUse
	var vip, proto string
	for _, line := range strings.Split(conf, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) >= 2 && f[0] == "virtual_server":
			vip = f[1]
		case len(f) == 2 && f[0] == "protocol":
			proto = f[1]
		}
		if m := probeLine.FindStringSubmatch(line); m != nil && vip != "" {
			out = append(out, probeUse{vip, proto, m[1]})
		}
	}
	return out
}

// The TCP virtual service is checked with a TCP probe and the UDP one with the
// UDP probe, over IPv4 and IPv6, in the legacy and the explicit model alike.
func TestProbeCommandMatchesTheServiceProtocol(t *testing.T) {
	explicitDNS := `[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53}]`
	cases := map[string]string{
		"legacy dual-stack":                   goldenSpecs[3].spec,
		"legacy ipv4-only":                    goldenSpecs[0].spec,
		"legacy ipv6-only":                    goldenSpecs[2].spec,
		"legacy backend without ipv6":         goldenSpecs[4].spec,
		"explicit dual-stack":                 explicitSpec(explicitDNS),
		"legacy tcp-only":                     strings.Replace(goldenSpecs[3].spec, `"protocols":["udp","tcp"]`, `"protocols":["tcp"]`, 1),
		"legacy udp-only":                     strings.Replace(goldenSpecs[3].spec, `"protocols":["udp","tcp"]`, `"protocols":["udp"]`, 1),
		"explicit tcp only":                   explicitSpec(`[{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53}]`),
		"explicit, services listed tcp first": explicitSpec(`[{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},{"id":"dns-udp","kind":"dns","proto":"udp","port":53}]`),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			probes := probesOf(t, Render(decodeGolden(t, raw), gIface))
			if len(probes) == 0 {
				t.Fatal("no probes rendered")
			}
			sawTCP, sawUDP := false, false
			for _, p := range probes {
				v6 := strings.Contains(p.vip, ":")
				switch p.proto {
				case "TCP":
					sawTCP = true
					if !strings.HasPrefix(p.args, "--proto tcp ") {
						t.Fatalf("TCP service %s checked without the TCP probe: %q", p.vip, p.args)
					}
					if strings.Contains(p.args, "--proto udp") {
						t.Fatalf("TCP service has a UDP flag: %q", p.args)
					}
				case "UDP":
					sawUDP = true
					if strings.Contains(p.args, "--proto") {
						t.Fatalf("UDP service %s must keep the original command, got %q", p.vip, p.args)
					}
				default:
					t.Fatalf("probe outside a protocol block: %+v", p)
				}
				if v6 {
					if !strings.Contains(p.args, "--avoid "+p.vip+" [") {
						t.Fatalf("IPv6 probe must avoid the VIP as its source: %q", p.args)
					}
				} else if strings.Contains(p.args, "--avoid") || strings.Contains(p.args, "[") {
					t.Fatalf("IPv4 probe got IPv6 arguments: %q", p.args)
				}
			}
			wantTCP := name != "legacy udp-only"
			if sawTCP != wantTCP {
				t.Fatalf("TCP probes present = %v, want %v", sawTCP, wantTCP)
			}
			if strings.Contains(name, "tcp-only") || strings.Contains(name, "tcp only") {
				if sawUDP {
					t.Fatal("a TCP-only zone must not get a UDP probe: that would be a silent fallback")
				}
			}
		})
	}
}

func TestProbeCommandsForExactForms(t *testing.T) {
	conf := Render(decodeGolden(t, goldenSpecs[3].spec), gIface)
	for _, want := range []string{
		`probe-dns 192.0.2.11:53"`,
		`probe-dns --proto tcp 192.0.2.11:53"`,
		`probe-dns --avoid 2001:db8:0:1::53 [2001:db8:0:1::11]:53"`,
		`probe-dns --proto tcp --avoid 2001:db8:0:1::53 [2001:db8:0:1::11]:53"`,
	} {
		if !strings.Contains(conf, want) {
			t.Fatalf("missing %s", want)
		}
	}
}

// The local VRRP track script (dnsdist mode) is not a virtual service and is unchanged.
func TestVRRPTrackScriptIsUnchanged(t *testing.T) {
	conf := Render(decodeGolden(t, goldenSpecs[5].spec), gIface)
	if !strings.Contains(conf, `script "/usr/local/bin/adguard-admin-agent probe-dns 127.0.0.1:53"`) {
		t.Fatal("the dnsdist track script changed")
	}
}

// Encrypted services still never get a DNS probe of either kind, and stay refused in production builds.
func TestEncryptedServicesStillGetNoDNSProbeAndStayRefused(t *testing.T) {
	if err := decodeErr(t, explicitSpec(`[{"id":"dot","kind":"dot","proto":"tcp","port":853}]`)); err == nil {
		t.Fatal("encrypted services must still be refused")
	}
	unlockEncrypted(t)
	conf := Render(decodeGolden(t, explicitSpec(fiveServices)), gIface)
	for _, pr := range probesOf(t, conf) {
		fields := strings.Fields(pr.args)
		last := fields[len(fields)-1]
		if strings.HasPrefix(pr.args, "--proto dot ") {
			if !strings.HasSuffix(last, ":853") || pr.proto != "TCP" {
				t.Fatalf("a DoT probe must target TCP 853: %+v", pr)
			}
			continue
		}
		if !strings.HasSuffix(last, ":53") {
			t.Fatalf("a plain DNS probe is aimed at a non-DNS port: %+v", pr)
		}
	}
	if strings.Count(conf, `misc_path "/bin/false"`) != 8 {
		t.Fatal("doh and doq must still fail closed")
	}
}

// ---- the DoT probe command ---------------------------------------------------

const dotName = "dns-test.example.test"

func dotOnlySpec(name string) string {
	return explicitSpec(`[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53},` +
		`{"id":"dot","kind":"dot","proto":"tcp","port":853,"tls_name":"` + name + `"}]`)
}

func TestDoTProbeCommandIsDeterministicForIPv4AndIPv6(t *testing.T) {
	unlockEncrypted(t)
	first := Render(decodeGolden(t, dotOnlySpec(dotName)), gIface)
	for i := 0; i < 20; i++ {
		if Render(decodeGolden(t, dotOnlySpec(dotName)), gIface) != first {
			t.Fatal("the DoT probe rendering is not deterministic")
		}
	}
	for _, want := range []string{
		`probe-dns --proto dot --tls-name dns-test.example.test 192.0.2.11:853"`,
		`probe-dns --proto dot --tls-name dns-test.example.test 192.0.2.12:853"`,
		`probe-dns --proto dot --tls-name dns-test.example.test --avoid 2001:db8:0:1::53 [2001:db8:0:1::11]:853"`,
		`probe-dns --proto dot --tls-name dns-test.example.test --avoid 2001:db8:0:1::53 [2001:db8:0:1::12]:853"`,
	} {
		if !strings.Contains(first, want) {
			t.Fatalf("missing %s", want)
		}
	}
	// The name is normalised before rendering, so case cannot change the file.
	if Render(decodeGolden(t, dotOnlySpec("DNS-Test.Example.TEST")), gIface) != first {
		t.Fatal("an upper-case tls_name rendered differently")
	}
}

// A failing DoT probe can only affect the DoT virtual servers: every block has
// its own check, and the dot probe appears in no other block.
func TestDoTProbeIsConfinedToTheDoTService(t *testing.T) {
	unlockEncrypted(t)
	conf := Render(decodeGolden(t, dotOnlySpec(dotName)), gIface)
	blocks := strings.Split(conf, "virtual_server ")[1:]
	if len(blocks) != 6 {
		t.Fatalf("%d virtual servers, want 6 (dns-udp, dns-tcp, dot x IPv4 and IPv6)", len(blocks))
	}
	for _, b := range blocks {
		port := strings.Fields(b)[1]
		isDoT := strings.Contains(b, "--proto dot")
		if isDoT != (port == "853") {
			t.Fatalf("the DoT probe and port 853 must coincide:\n%s", b)
		}
		if port == "53" && strings.Contains(b, "--tls-name") {
			t.Fatalf("a plain DNS service got a TLS probe:\n%s", b)
		}
	}
	// UDP and TCP checks are exactly what Phase 3A rendered.
	plain := Render(decodeGolden(t, explicitSpec(`[{"id":"dns-udp","kind":"dns","proto":"udp","port":53},{"id":"dns-tcp","kind":"dns","proto":"tcp","port":53}]`)), gIface)
	for _, line := range strings.Split(plain, "\n") {
		if strings.Contains(line, "probe-dns") && !strings.Contains(conf, line) {
			t.Fatalf("a plain DNS check changed when dot was added: %s", line)
		}
	}
}

// Nothing a spec can put in tls_name reaches keepalived.conf unless it is a plain DNS name.
func TestHostileTLSNamesNeverReachTheConfig(t *testing.T) {
	unlockEncrypted(t)
	for _, name := range []string{
		`x.test" ; touch /tmp/pwn #`, "x.test\nvirtual_server 192.0.2.1 53 {", "x.test`id`", "x.test$(id)", "x.test;id", "x.test|id",
		"x.test&id", "x test", "x.test\t", "../x", "x.test\\", "-x.test", "*.x.test", "192.0.2.1", "[::1]", "x.test:853", "",
	} {
		raw := dotOnlySpec(strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\t", `\t`).Replace(name))
		if err := decodeErr(t, raw); err == nil {
			t.Fatalf("tls_name %q was accepted", name)
		}
	}
}

func TestDoTNeedsItsCapabilityAndStaysLockedInProduction(t *testing.T) {
	unlockEncrypted(t)
	noDeclaration := strings.Replace(dotOnlySpec(dotName), `"requires":["ipvs.services.v1","ipvs.dot-probe.v1"]`, `"requires":["ipvs.services.v1"]`, 1)
	if err := decodeErr(t, noDeclaration); err == nil || !strings.Contains(err.Error(), "ipvs.dot-probe.v1") {
		t.Fatalf("tls_name without the declared capability must be refused, got %v", err)
	}
	encryptedKindsAvailable = false // production build
	err := decodeErr(t, dotOnlySpec(dotName))
	if err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("production must refuse dot, got %v", err)
	}
	// A spec that merely requires the capability is refused too: no agent lists it.
	req := strings.Replace(goldenSpecs[3].spec, `{"enabled":true,`, `{"enabled":true,"requires":["ipvs.dot-probe.v1"],`, 1)
	if err := decodeErr(t, req); err == nil || !strings.Contains(err.Error(), "does not support") {
		t.Fatalf("production must not claim the DoT capability, got %v", err)
	}
}
