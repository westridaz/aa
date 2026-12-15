package adminaccess

import (
	"strings"
	"testing"
)

func okSpec() *Spec {
	return &Spec{Enabled: true, CertFile: "/c", KeyFile: "/k", Listeners: []Listener{
		{Name: "lan-v4", Kind: KindDirect, Bind: "10.0.1.175", Port: 8080, Scheme: "http", Trusted: []string{"10.0.1.0/24"}, Upstream: "127.0.0.1:3000"},
		{Name: "lan-v6", Kind: KindDirect, Bind: "2a02:a469:614a:1001::175", Port: 8080, Scheme: "http", Trusted: []string{"2a02:a469:614a:1001::/64"}, Upstream: "127.0.0.1:3000"},
		{Name: "vip-v4", Kind: KindVIP, Bind: "10.0.1.165", Port: 8080, Scheme: "http", Trusted: []string{"10.0.1.0/24"}, Upstream: "10.0.1.175:8080"},
	}}
}

func TestValidSpecPasses(t *testing.T) {
	if err := okSpec().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSpecRefusals(t *testing.T) {
	cases := map[string]func(*Spec){
		"wildcard bind":             func(s *Spec) { s.Listeners[0].Bind = "0.0.0.0" },
		"v6 wildcard":               func(s *Spec) { s.Listeners[0].Bind = "::" },
		"loopback bind":             func(s *Spec) { s.Listeners[0].Bind = "127.0.0.1" },
		"hostname bind":             func(s *Spec) { s.Listeners[0].Bind = "example.net" },
		"reserved DNS port":         func(s *Spec) { s.Listeners[0].Port = 53 },
		"reserved DoH port":         func(s *Spec) { s.Listeners[0].Port = 443 },
		"reserved DoT port":         func(s *Spec) { s.Listeners[0].Port = 853 },
		"AdGuard loopback port":     func(s *Spec) { s.Listeners[0].Port = 3000 },
		"agent port":                func(s *Spec) { s.Listeners[0].Port = 8443 },
		"privileged port":           func(s *Spec) { s.Listeners[0].Port = 81 },
		"no trusted networks":       func(s *Spec) { s.Listeners[0].Trusted = nil },
		"open to everyone v4":       func(s *Spec) { s.Listeners[0].Trusted = []string{"0.0.0.0/0"} },
		"open to everyone v6":       func(s *Spec) { s.Listeners[0].Trusted = []string{"::/0"} },
		"not a cidr":                func(s *Spec) { s.Listeners[0].Trusted = []string{"10.0.0.1"} },
		"direct to non loopback":    func(s *Spec) { s.Listeners[0].Upstream = "10.0.1.99:3000" },
		"vip to loopback":           func(s *Spec) { s.Listeners[2].Upstream = "127.0.0.1:3000" },
		"vip to itself":             func(s *Spec) { s.Listeners[2].Upstream = "10.0.1.165:8080" },
		"duplicate endpoint":        func(s *Spec) { s.Listeners[1].Bind = "10.0.1.175" },
		"duplicate name":            func(s *Spec) { s.Listeners[1].Name = "lan-v4" },
		"bad scheme":                func(s *Spec) { s.Listeners[0].Scheme = "ftp" },
		"https without cert":        func(s *Spec) { s.Listeners[0].Scheme = "https"; s.CertFile = "" },
		"https upstream no name":    func(s *Spec) { s.Listeners[2].UpstreamScheme = "https" },
		"tls name on http upstream": func(s *Spec) { s.Listeners[2].UpstreamTLSName = "x.example.net" },
		"unknown kind":              func(s *Spec) { s.Listeners[0].Kind = "public" },
		"enabled without listeners": func(s *Spec) { s.Listeners = nil },
	}
	for name, mut := range cases {
		s := okSpec()
		mut(s)
		if err := s.Validate(8443); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := (&Spec{Enabled: false, Listeners: okSpec().Listeners}).Validate(); err == nil {
		t.Error("a disabled spec that lists listeners must be refused")
	}
}

func TestParseSpecIsStrict(t *testing.T) {
	if _, err := ParseSpec([]byte(`{"enabled":true,"listeners":[],"public":true}`)); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown fields must be rejected: %v", err)
	}
	if _, err := ParseSpec([]byte(`{"enabled":false} {}`)); err == nil {
		t.Fatal("trailing data must be rejected")
	}
}
