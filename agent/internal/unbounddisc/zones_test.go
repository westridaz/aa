package unbounddisc

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// R6.3 C5-R1: the forwarding evidence. A file that could hide a forward-zone and was not read makes the evidence incomplete, never empty.

func zonesFor(t *testing.T, f *fixture) ZoneEvidence {
	t.Helper()
	// a managed installation turns the control channel off; the default fixture is the adopted TEST-DNS, which has it on
	if b, _ := os.ReadFile(f.p("/etc/unbound/unbound.conf.d/remote-control.conf")); !f.keepControl && !strings.Contains(string(b), "control-enable: no") {
		f.mk("/etc/unbound/unbound.conf.d/remote-control.conf", "remote-control:\n  control-enable: no\n", 0o644)
	}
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
		if c.Name == "systemctl" && len(c.Args) > 1 && c.Args[0] == "show" {
			continue // the read-only start-time question
		}
		if c.Name != "unbound-checkconf" || len(c.Args) != 1 {
			t.Fatalf("an unexpected command ran: %s %v", c.Name, c.Args)
		}
	}
	if _, err := os.Stat(f.p("/etc/unbound/zones.state")); err == nil {
		t.Fatal("something was written")
	}
}

// ---- C5-R2: fail closed ---------------------------------------------------------------------------------------------------------------

func TestZonesUnsupportedSyntaxMakesTheEvidenceIncomplete(t *testing.T) {
	cases := map[string]string{
		"an option the proof does not understand": "forward-zone:\n  name: \".\"\n  forward-addr: 10.0.0.1\n  forward-future-option: yes\n",
		"a header with a value":                   "forward-zone: x\n  name: a\n",
		"an include inside a clause":              "forward-zone:\n  name: a\n  include: \"/etc/unbound/x.conf\"\n",
		"an unterminated quote":                   "forward-zone:\n  name: \"a\n",
		"a clause without a name":                 "forward-zone:\n  forward-addr: 10.0.0.1\n",
		"a stub option in a forward clause":       "forward-zone:\n  name: a\n  stub-addr: 10.0.0.1\n",
		"control enabled":                         "server:\n  control-enable: yes\n",
		"python module":                           "server:\n  module-config: \"validator python iterator\"\n",
		"text that is not an option":              "forward-zone:\n  name: a\n  10.0.0.1\n",
		"a case the file format does not allow":   "Forward-Zone:\n  name: a\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.mk("/etc/unbound/unbound.conf.d/zz.conf", body, 0o644)
			ev := zonesFor(t, f)
			if ev.Complete || len(ev.Issues) == 0 {
				t.Fatalf("unsupported syntax was reported as complete evidence: %+v", ev)
			}
		})
	}
}

// Found by the first live run: the managed file itself says "access-control: 127.0.0.0/8 allow" (a server option with two values).
func TestZonesServerOptionsMayTakeSeveralValues(t *testing.T) {
	f := newFixture(t)
	f.mk("/etc/unbound/unbound.conf.d/zz.conf", "server:\n    access-control: 0.0.0.0/0 refuse\n    access-control: 127.0.0.0/8 allow\n    local-zone: \"x.lan\" static\n    local-data: \"a.x.lan A 10.0.0.1\"\nforward-zone:\n  name: \"corp.lan\"\n  forward-addr: 10.0.0.53\n", 0o644)
	ev := zonesFor(t, f)
	if !ev.Complete || len(ev.Zones) != 1 {
		t.Fatalf("a server option with several values was refused or the zone was lost: %+v", ev)
	}
}

func TestZonesReadsTheFileTheWayUnboundDoesNotLineByLine(t *testing.T) {
	f := newFixture(t)
	// valid unbound.conf: one line, and a value on the line after its keyword
	f.mk("/etc/unbound/unbound.conf.d/zz.conf", "forward-zone: name: \"corp.lan\" forward-addr: 10.0.0.53@53\nforward-zone:\n name:\n  \"b.lan\"\n forward-addr:\n 10.0.0.54\n", 0o644)
	ev := zonesFor(t, f)
	if !ev.Complete || len(ev.Zones) != 2 {
		t.Fatalf("%+v", ev)
	}
	if ev.Zones[0].Name != "b.lan" && ev.Zones[1].Name != "b.lan" {
		t.Fatalf("%+v", ev.Zones)
	}
	for _, z := range ev.Zones {
		if len(z.Addrs) != 1 {
			t.Fatalf("an address was lost: %+v", z)
		}
	}
}

func TestZonesAListThatWouldBeCutShortIsNotComplete(t *testing.T) {
	var many strings.Builder
	many.WriteString("forward-zone:\n  name: a\n")
	for i := 0; i <= maxValues; i++ {
		many.WriteString(fmt.Sprintf("  forward-addr: 10.0.%d.1\n", i))
	}
	long := "forward-zone:\n  name: a\n  forward-addr: " + strings.Repeat("x", 300) + "\n"
	for name, body := range map[string]string{"more addresses than are kept": many.String(), "a value longer than is kept": long} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.mk("/etc/unbound/unbound.conf.d/zz.conf", body, 0o644)
			if ev := zonesFor(t, f); ev.Complete {
				t.Fatalf("a truncated list was reported complete: %d addrs", len(ev.Zones[0].Addrs))
			}
		})
	}
	// the include graph: the file limit and the depth limit already say so
	f := newFixture(t)
	for i := 0; i < maxFiles+2; i++ {
		f.mk(fmt.Sprintf("/etc/unbound/unbound.conf.d/f%03d.conf", i), "server:\n  verbosity: 1\n", 0o644)
	}
	if ev := zonesFor(t, f); ev.Complete {
		t.Fatal("an include graph larger than the limit was reported complete")
	}
}

func TestZonesAConfigurationChangedAfterTheProcessStartedIsNotTheRunningOne(t *testing.T) {
	f := newFixture(t)
	f.mk("/etc/unbound/unbound.conf.d/zz.conf", "server:\n  verbosity: 1\n", 0o644)
	// the process started an hour ago: nothing has changed since
	f.startedAt(time.Now().Add(time.Hour))
	if ev := zonesFor(t, f); !ev.Complete {
		t.Fatalf("a configuration older than the process was refused: %+v", ev.Issues)
	}
	// the process started before the files were written
	f.startedAt(time.Now().Add(-time.Hour))
	ev := zonesFor(t, f)
	if ev.Complete || !hasIssue(ev, "changed after the running Unbound started") {
		t.Fatalf("a file newer than the process was accepted: %+v", ev)
	}
	// a file added to an include directory is in no hash: the directory's own change time shows it
	g := newFixture(t)
	zonesFor(t, g) // writes the managed control file
	g.startedAt(time.Now().Add(time.Hour))
	if ev := zonesFor(t, g); !ev.Complete {
		t.Fatalf("%+v", ev.Issues)
	}
	// every file is older than the process, but the include directory changed after it: files were added or removed
	g.startedAt(time.Now().Add(-time.Hour))
	old := time.Now().Add(-2 * time.Hour)
	filepath.WalkDir(g.p("/etc/unbound"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			os.Chtimes(p, old, old)
		}
		return nil
	})
	// Chtimes changes ctime too, so a file edit that kept its mtime is still seen: assert that separately below
	ev = zonesFor(t, g)
	if ev.Complete {
		t.Fatalf("the directory changed after the start but the evidence is complete: %+v", ev)
	}
	if !hasIssue(ev, "files were added or removed") {
		t.Fatalf("the include directory was not the reason: %+v", ev.Issues)
	}
}

func TestZonesWithoutAStartTimeTheEvidenceIsNotComplete(t *testing.T) {
	for name, state := range map[string]string{
		"not active": "ActiveState=failed\nMainPID=0\nExecMainStartTimestamp=@1\n",
		"no pid":     "ActiveState=active\nMainPID=0\nExecMainStartTimestamp=@1\n",
		"no stamp":   "ActiveState=active\nMainPID=7\nExecMainStartTimestamp=\n",
		"not unix":   "ActiveState=active\nMainPID=7\nExecMainStartTimestamp=Thu 2026-12-10 11:02:13 CET\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.unitState = state
			if ev := zonesFor(t, f); ev.Complete {
				t.Fatalf("%+v", ev)
			}
		})
	}
}

func hasIssue(ev ZoneEvidence, sub string) bool {
	for _, i := range ev.Issues {
		if strings.Contains(i, sub) {
			return true
		}
	}
	return false
}

func TestZonesAnEditThatKeptTheOldModificationTimeIsStillSeen(t *testing.T) {
	f := newFixture(t)
	zonesFor(t, f)
	f.mk("/etc/unbound/unbound.conf.d/zz.conf", "server:\n  verbosity: 1\n", 0o644)
	old := time.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(f.p("/etc/unbound/unbound.conf.d/zz.conf"), old, old); err != nil { // cp -p, rsync -t, touch -d
		t.Fatal(err)
	}
	f.startedAt(time.Now().Add(-time.Hour))
	// every other file is made old by the same means so only the status change of zz.conf can be the reason
	if ev := zonesFor(t, f); ev.Complete || !hasIssue(ev, "zz.conf: changed after") {
		t.Fatalf("an edit with an old modification time was missed: %+v", ev.Issues)
	}
}
