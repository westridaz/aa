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
	for _, p := range probesOf(t, conf) {
		if !strings.HasSuffix(strings.Fields(p.args)[len(strings.Fields(p.args))-1], ":53") {
			t.Fatalf("a DNS probe is aimed at a non-DNS port: %+v", p)
		}
	}
	if strings.Count(conf, `misc_path "/bin/false"`) != 12 {
		t.Fatal("encrypted services must still fail closed")
	}
}
