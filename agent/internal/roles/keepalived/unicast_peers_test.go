package keepalived

import (
	"strings"
	"testing"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/services"
)

// Phase 4A.1: keepalived 2.3.x exits 5 on `unicast_src_ip` without any
// `unicast_peer` ("unicast keyword specified without any unicast peers"). A
// single director therefore renders neither; a director with peers renders both.
func TestUnicastKeywordsOnlyWithPeers(t *testing.T) {
	const (
		v4   = `"vip":"10.0.0.53/24"`
		v6   = `"vip6":"2001:db8::53/64"`
		base = `"enabled":true,"router_id":53,"priority":150,"auth_pass":"8charsMx","src_ip":"10.0.0.11","check_dns":"127.0.0.1:53"`
	)
	cases := []struct {
		name  string
		spec  string
		peers []string // expected unicast peers (nil: none, and no unicast keyword at all)
		v6    bool
	}{
		{"single IPv4-only", `{` + base + `,` + v4 + `}`, nil, false},
		{"single IPv6-only", `{` + base + `,` + v6 + `}`, nil, true},
		{"single dual-stack", `{` + base + `,` + v4 + `,` + v6 + `}`, nil, true},
		{"empty peers list, dual-stack", `{` + base + `,` + v4 + `,` + v6 + `,"peers":[]}`, nil, true},
		{"multi IPv4-only", `{` + base + `,` + v4 + `,"peers":["10.0.0.12"]}`, []string{"10.0.0.12"}, false},
		{"multi IPv6-only", `{` + base + `,` + v6 + `,"peers":["10.0.0.12"]}`, nil, true}, // no IPv4 instance: nothing to peer
		{"multi dual-stack", `{` + base + `,` + v4 + `,` + v6 + `,"peers":["10.0.0.12","10.0.0.13"]}`, []string{"10.0.0.12", "10.0.0.13"}, true},
	}
	r := New(services.Host{R: &execx.Fake{}})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spec, err := r.Decode([]byte(c.spec))
			if err != nil {
				t.Fatal(err)
			}
			conf := Render(spec.(*Spec), "eth0")
			if c.peers == nil {
				for _, bad := range []string{"unicast_src_ip", "unicast_peer"} {
					if strings.Contains(conf, bad) {
						t.Errorf("no peers: config must not contain %q\n%s", bad, conf)
					}
				}
			} else {
				want := "  unicast_src_ip 10.0.0.11\n  unicast_peer {\n    " + strings.Join(c.peers, "\n    ") + "\n  }\n"
				if !strings.Contains(conf, want) {
					t.Errorf("config lacks %q\n%s", want, conf)
				}
			}
			// Everything else the failure was not about stays in place.
			for _, keep := range []string{"enable_script_security\n  script_user root", "auth_pass 8charsMx", `vrrp_script chk_dns`} {
				if !strings.Contains(conf, keep) && !(strings.HasPrefix(keep, "auth_pass") && c.v6 && !strings.Contains(c.spec, `"vip"`)) {
					t.Errorf("config lost %q\n%s", keep, conf)
				}
			}
			if c.v6 != strings.Contains(conf, "adguard_admin6_53") {
				t.Errorf("IPv6 instance presence = %v, want %v", !c.v6, c.v6)
			}
		})
	}
}

// An already-running single director has the old text (unicast_src_ip, no
// peers). Moving to the corrected text is a VRRP-section change, so it is
// classified restart (an announced VIP interruption), never a silent reload.
func TestUnicastCorrectionIsRestartClassOnExistingDirector(t *testing.T) {
	r := New(services.Host{R: &execx.Fake{}})
	spec, err := r.Decode([]byte(`{"enabled":true,"vip":"10.0.0.53/24","router_id":53,"priority":150,"auth_pass":"8charsMx","src_ip":"10.0.0.11"}`))
	if err != nil {
		t.Fatal(err)
	}
	fixed := Render(spec.(*Spec), "eth0")
	old := strings.Replace(fixed, "  advert_int 1\n", "  advert_int 1\n", 1)
	old = strings.Replace(old, "  virtual_ipaddress {", "  unicast_src_ip 10.0.0.11\n  virtual_ipaddress {", 1)
	if old == fixed {
		t.Fatal("test setup did not build the old text")
	}
	ch, err := classify(&old, fixed)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Kind != changeRestart {
		t.Fatalf("kind = %s, want restart", ch.Kind)
	}
}
