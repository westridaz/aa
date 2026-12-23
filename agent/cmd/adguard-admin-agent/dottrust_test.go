package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWhetherAdGuardHomeUsesTheLocalDoTListener(t *testing.T) {
	d := t.TempDir()
	y, f := filepath.Join(d, "AdGuardHome.yaml"), filepath.Join(d, "up.txt")
	for _, c := range []struct {
		yaml, file string
		uses, bad  bool
	}{
		{yaml: "dns:\n  upstream_dns: ['127.0.0.1:5335']\n"},
		{yaml: "dns:\n  upstream_dns: ['tls://dns1-7.unbound.fournine.ltd:8535']\n", uses: true},
		{yaml: "dns:\n  upstream_dns: ['[/lan/]tls://dns1-7.unbound.fournine.ltd:8535']\n", uses: true},
		{yaml: "dns:\n  fallback_dns: ['tls://dns1-7.unbound.fournine.ltd:8535']\n", uses: true},
		{yaml: "dns:\n  upstream_dns: ['# tls://dns1-7.unbound.fournine.ltd:8535']\n"},
		{yaml: "dns:\n  upstream_dns_file: " + f + "\n", file: "# x\ntls://dns1-7.unbound.fournine.ltd:8535\n", uses: true},
		{yaml: "dns:\n  upstream_dns_file: " + d + "/missing\n", bad: true},
		{yaml: "dns: [", bad: true},
	} {
		_ = os.WriteFile(y, []byte(c.yaml), 0o600)
		_ = os.WriteFile(f, []byte(c.file), 0o600)
		uses, err := usesLocalDoT(y)
		if uses != c.uses || (err != nil) != c.bad {
			t.Errorf("%q: %v %v", c.yaml, uses, err)
		}
	}
	if _, err := usesLocalDoT(filepath.Join(d, "none")); err == nil {
		t.Error("a missing configuration was read")
	}
}

func TestTheHostsFileIsOnUnlessTheConfigurationSaysOtherwise(t *testing.T) {
	y := filepath.Join(t.TempDir(), "a.yaml")
	for in, want := range map[string]bool{"dns: {}\n": true, "dns:\n  hostsfile_enabled: false\n": false, "dns:\n  hostsfile_enabled: true\n": true} {
		_ = os.WriteFile(y, []byte(in), 0o600)
		if l, _, err := lookupOf(y); err != nil || l.HostsFile != want {
			t.Errorf("%q: %+v %v", in, l, err)
		}
	}
}
