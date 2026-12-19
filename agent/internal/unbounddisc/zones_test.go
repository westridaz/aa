package unbounddisc

import (
	"context"
	"os"
	"strings"
	"testing"
)

// R6.3 C5-R1: the forwarding evidence. A file that could hide a forward-zone and was not read makes the evidence incomplete, never empty.

func zonesFor(t *testing.T, f *fixture) ZoneEvidence {
	t.Helper()
	return Zones(context.Background(), f.env())
}

func TestZonesListEveryForwardAndStubClauseOfTheIncludeGraph(t *testing.T) {
	f := newFixture(t)
	f.mk("/etc/unbound/unbound.conf.d/zz-forward.conf", "forward-zone:\n  name: \".\"\n  forward-tls-upstream: yes\n  forward-addr: 10.0.0.11@53#dns.lan\n  forward-addr: 10.0.0.12\n\nstub-zone:\n  name: \"corp.lan\"\n  stub-host: ns.corp.lan\n\nserver:\n  verbosity: 1\nauth-zone:\n  name: \"x\"\nview:\n  name: v\n", 0o644)
	ev := zonesFor(t, f)
	if !ev.Complete || !ev.Valid || len(ev.Issues) != 0 {
		t.Fatalf("evidence: %+v", ev)
	}
	if len(ev.Zones) != 2 {
		t.Fatalf("zones: %+v", ev.Zones)
	}
	fw, st := ev.Zones[0], ev.Zones[1]
	if fw.Kind != "forward" || fw.Name != "." || !fw.TLS || len(fw.Addrs) != 2 || fw.Addrs[0] != "10.0.0.11@53#dns.lan" {
		t.Fatalf("forward: %+v", fw)
	}
	if st.Kind != "stub" || st.Name != "corp.lan" || len(st.Hosts) != 1 || st.Hosts[0] != "ns.corp.lan" {
		t.Fatalf("stub: %+v", st)
	}
	if ev.AuthZones != 1 || ev.Views != 1 || ev.ConfigHash == "" {
		t.Fatalf("counts: %+v", ev)
	}
}

func TestZonesAClauseEndsAtTheNextHeaderAndCommentsAreIgnored(t *testing.T) {
	f := newFixture(t)
	f.mk("/etc/unbound/unbound.conf.d/zz.conf", "forward-zone:\n  name: \"a\"\n  # forward-addr: 1.1.1.1\nserver:\n  forward-addr: 9.9.9.9\n", 0o644)
	ev := zonesFor(t, f)
	if len(ev.Zones) != 1 || len(ev.Zones[0].Addrs) != 0 {
		t.Fatalf("a comment or a line after the clause was counted: %+v", ev.Zones)
	}
}

func TestZonesNoForwardingIsAnEmptyCompleteAnswer(t *testing.T) {
	ev := zonesFor(t, newFixture(t))
	if !ev.Complete || len(ev.Zones) != 0 {
		t.Fatalf("%+v", ev)
	}
}

func TestZonesAFileThatWasNotReadMakesTheEvidenceIncomplete(t *testing.T) {
	cases := map[string]func(f *fixture){
		"key material": func(f *fixture) {
			f.mk("/etc/unbound/unbound.conf.d/zz.conf", "forward-zone:\n  name: x\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n", 0o644)
		},
		"too large": func(f *fixture) {
			f.mk("/etc/unbound/unbound.conf.d/zz.conf", strings.Repeat("# padding\n", 40000), 0o644)
		},
		"missing include": func(f *fixture) {
			f.mk("/etc/unbound/unbound.conf.d/zz.conf", "include: \"/etc/unbound/absent/exact.conf\"\n", 0o644)
		},
		"outside the tree": func(f *fixture) {
			f.mk("/etc/unbound/unbound.conf.d/zz.conf", "include: \"/etc/other/*.conf\"\n", 0o644)
			f.mk("/etc/other/a.conf", "forward-zone:\n  name: x\n", 0o644)
		},
		"relative include": func(f *fixture) {
			f.mk("/etc/unbound/unbound.conf.d/zz.conf", "include: \"relative.conf\"\n", 0o644)
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			setup(f)
			ev := zonesFor(t, f)
			if ev.Complete || len(ev.Issues) == 0 {
				t.Fatalf("incomplete evidence was reported complete: %+v", ev)
			}
		})
	}
}

func TestZonesAnInvalidConfigurationIsNotComplete(t *testing.T) {
	f := newFixture(t)
	f.checkconf = 1
	f.checkOut = "error: syntax error"
	ev := zonesFor(t, f)
	if ev.Complete || ev.Valid {
		t.Fatalf("%+v", ev)
	}
}

func TestZonesAChangeChangesTheHashAndNothingIsWritten(t *testing.T) {
	f := newFixture(t)
	a := zonesFor(t, f).ConfigHash
	f.mk("/etc/unbound/unbound.conf.d/zz.conf", "server:\n  verbosity: 2\n", 0o644)
	if b := zonesFor(t, f).ConfigHash; a == b {
		t.Fatal("hash did not change")
	}
	for _, c := range f.fake.Calls {
		if c.Name != "unbound-checkconf" || len(c.Args) != 1 {
			t.Fatalf("an unexpected command ran: %s %v", c.Name, c.Args)
		}
	}
	if _, err := os.Stat(f.p("/etc/unbound/zones.state")); err == nil {
		t.Fatal("something was written")
	}
}
