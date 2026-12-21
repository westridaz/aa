package unbounddisc

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/execx"
)

// R6.3 OR-1. The files under testdata/or1 are the VERBATIM output of the real commands, captured on Ubuntu 24.04.5 with Unbound 1.19.2 and the
// stock remote-control.conf (see encrypted-dns-r63-or1-proposal.md section 7). zones.conf.txt is the configuration that process was running.

func or1(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "or1", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// controlHost is an adopted ordinary recursive host with the stock remote control on: no zone in any file, and the captured answers of a
// real recursive Unbound (no forward zone; the root hints as the only stub).
func controlHost(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.keepControl = true
	f.runtimeAnswers = true
	f.forwardsOut = or1(t, "list_forwards_recursive.txt")
	f.stubsOut = or1(t, "list_stubs_recursive.txt")
	return f
}

// zonedHost is the same host with explicit forward and stub zones declared in a file (captured before the safety correction).
func zonedHost(t *testing.T) *fixture {
	t.Helper()
	f := controlHost(t)
	f.mk("/etc/unbound/unbound.conf.d/zz-zones.conf", or1(t, "zones.conf.txt"), 0o644)
	f.forwardsOut = or1(t, "list_forwards_files.txt")
	f.stubsOut = or1(t, "list_stubs_files.txt")
	return f
}

// lineWith is the line of the captured output that holds a marker.
func lineWith(s, marker string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, marker) {
			return l + "\n"
		}
	}
	return ""
}

// lastLine is the one line a runtime-only change added to the captured output.
func lastLine(s string) string {
	l := strings.Split(strings.TrimRight(s, "\n"), "\n")
	return l[len(l)-1] + "\n"
}

func TestOR1ARunningProcessThatHoldsExactlyTheFilesIsVerifiedAndTheEvidenceComplete(t *testing.T) {
	f := controlHost(t)
	ev := zonesFor(t, f)
	if !ev.Complete || len(ev.Issues) != 0 {
		t.Fatalf("not complete: %+v", ev)
	}
	rt := ev.Runtime
	if rt == nil || !rt.Attempted || !rt.Verified || rt.Reason != "" || !rt.RootHints || rt.Forwards != 0 || rt.Stubs != 1 || rt.SetSHA256 == "" || rt.CheckedAt == "" {
		t.Fatalf("runtime: %+v", rt)
	}
	if got := strings.Join(f.asked, "|"); got != "status|list_forwards|list_stubs" {
		t.Fatalf("commands run: %s", got)
	}
	if !strings.Contains(rt.Scope, "forward-tls-upstream") || !strings.Contains(rt.Scope, "ordinary recursive") {
		t.Fatalf("the result must say what is not proven: %q", rt.Scope)
	}
}

func TestOR1TheVerifiedHashBindsTheRuntimeSet(t *testing.T) {
	a := controlHost(t)
	b := controlHost(t)
	// the same files, and the root hints with the new b.root address instead of the previous one: still the standard root hints, a different set
	b.stubsOut = strings.Replace(b.stubsOut, "199.9.14.201", "170.247.170.2", 1)
	ea, eb := zonesFor(t, a), zonesFor(t, b)
	if !ea.Complete || !eb.Complete {
		t.Fatalf("both are verified: %+v / %+v", ea.Issues, eb.Issues)
	}
	if ea.ConfigHash == eb.ConfigHash || ea.Runtime.SetSHA256 == eb.Runtime.SetSHA256 {
		t.Fatalf("a change of what the process holds must change the proof: %s %s", ea.ConfigHash, eb.ConfigHash)
	}
}

func notVerified(t *testing.T, ev ZoneEvidence, want string) {
	t.Helper()
	if ev.Complete {
		t.Fatalf("must stay refused: %+v", ev)
	}
	if ev.Runtime == nil || !ev.Runtime.Attempted || ev.Runtime.Verified || !strings.Contains(ev.Runtime.Reason, want) {
		t.Fatalf("runtime reason should contain %q: %+v", want, ev.Runtime)
	}
	if len(ev.Issues) == 0 || !strings.Contains(strings.Join(ev.Issues, " "), ctlIssueMarker) {
		t.Fatalf("the earlier refusal must stay in place: %v", ev.Issues)
	}
}

func TestOR1AForwardOnlyTheRunningProcessHoldsIsRefused(t *testing.T) {
	f := controlHost(t)
	f.forwardsOut = lastLine(or1(t, "list_forwards_runtime_only.txt")) // captured after `unbound-control forward_add runtime.example.test. 203.0.113.9`
	notVerified(t, zonesFor(t, f), "holds the forward zone runtime.example.test. that no file declares")
}

func TestOR1AStubOnlyTheRunningProcessHoldsIsRefused(t *testing.T) {
	f := controlHost(t)
	f.stubsOut += lineWith(or1(t, "list_stubs_runtime_only.txt"), "rtstub.example.test.") // captured after `unbound-control stub_add rtstub.example.test. 203.0.113.10`
	notVerified(t, zonesFor(t, f), "holds the stub zone rtstub.example.test. that no file declares")
}

// The safety correction: explicit forward or stub zones are never qualified while remote control is on, whatever the process holds, because
// Unbound prints neither their ports nor forward-tls-upstream, forward-first and forward-no-cache. The refusal comes before anything is asked.
func TestOR1ExplicitZonesAreRefusedEvenWhenTheProcessMatchesTheFiles(t *testing.T) {
	f := zonedHost(t) // the captured answers of the process that runs exactly these files
	ev := zonesFor(t, f)
	notVerified(t, ev, "explicit forward or stub zones are declared (4)")
	if len(f.asked) != 0 || len(ev.Runtime.Commands) != 0 {
		t.Fatalf("nothing is asked of the process for a host with explicit zones: %v %v", f.asked, ev.Runtime.Commands)
	}
}

func TestOR1EachKindOfExplicitZoneIsRefused(t *testing.T) {
	for name, conf := range map[string]string{
		"forward":                        "forward-zone:\n  name: \"corp.example.test\"\n  forward-addr: 192.0.2.53\n",
		"forward with a port and a name": "forward-zone:\n  name: \".\"\n  forward-tls-upstream: yes\n  forward-addr: 9.9.9.9@853#dns.quad9.net\n",
		"stub":                           "stub-zone:\n  name: \"corp.example.test\"\n  stub-addr: 192.0.2.54\n",
		"stub for the root":              "stub-zone:\n  name: \".\"\n  stub-addr: 203.0.113.1\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := controlHost(t)
			f.mk("/etc/unbound/unbound.conf.d/zz-one.conf", conf, 0o644)
			notVerified(t, zonesFor(t, f), "explicit forward or stub zones are declared (1)")
			if len(f.asked) != 0 {
				t.Fatalf("asked: %v", f.asked)
			}
		})
	}
}

// Control-disabled hosts are unchanged: explicit zones are qualified from the files exactly as before, and the process is never asked.
func TestOR1ControlDisabledHostsKeepTheirBehaviour(t *testing.T) {
	f := newFixture(t) // zonesFor turns the control channel off
	f.mk("/etc/unbound/unbound.conf.d/zz-zones.conf", or1(t, "zones.conf.txt"), 0o644)
	ev := zonesFor(t, f)
	if !ev.Complete || len(ev.Zones) != 4 || ev.Runtime != nil || len(f.asked) != 0 {
		t.Fatalf("complete=%v zones=%d runtime=%v asked=%v issues=%v", ev.Complete, len(ev.Zones), ev.Runtime, f.asked, ev.Issues)
	}
}

func TestOR1TheRecursiveHostWithTheStandardRootHintsOnlyQualifies(t *testing.T) {
	f := controlHost(t)
	ev := zonesFor(t, f)
	if !ev.Complete || len(ev.Zones) != 0 || ev.Runtime == nil || !ev.Runtime.Verified || !ev.Runtime.RootHints {
		t.Fatalf("%+v %+v", ev, ev.Runtime)
	}
	// the same answer without any root hints line is also an ordinary recursive Unbound
	g := controlHost(t)
	g.stubsOut = ""
	if ev := zonesFor(t, g); !ev.Complete || ev.Runtime.RootHints {
		t.Fatalf("%+v", ev.Runtime)
	}
}

func TestOR1TheRootHintsAreOnlyTheStandardOnes(t *testing.T) {
	// the same stub for ".", but sending the root to a server that is not a root server: not the root hints, so it is a zone nobody declared
	f := controlHost(t)
	f.stubsOut = strings.Replace(f.stubsOut, "198.41.0.4", "203.0.113.1", 1)
	notVerified(t, zonesFor(t, f), "stub zone . that no file declares")
	// not primed
	g := controlHost(t)
	g.stubsOut = strings.Replace(g.stubsOut, ". IN stub prime", ". IN stub noprime", 1)
	notVerified(t, zonesFor(t, g), "stub zone . that no file declares")
	// host names that are not root servers
	h := controlHost(t)
	h.stubsOut = strings.Replace(h.stubsOut, "M.ROOT-SERVERS.NET.", "evil.example.test.", 1)
	notVerified(t, zonesFor(t, h), "stub zone . that no file declares")
}

func TestOR1TheChannelBeingUnreachableKeepsTheRefusal(t *testing.T) {
	f := controlHost(t)
	f.runtimeAnswers = false // the captured error is "connect: Connection refused for /run/unbound.ctl"
	notVerified(t, zonesFor(t, f), "list_forwards failed")
}

func TestOR1AnythingNotInTheDocumentedShapeKeepsTheRefusal(t *testing.T) {
	for name, mut := range map[string]func(f *fixture){
		"garbage":        func(f *fixture) { f.forwardsOut = "not a zone line\n" },
		"unknown kind":   func(f *fixture) { f.forwardsOut = ". IN stub 1.1.1.1\n" },
		"no prime flag":  func(f *fixture) { f.stubsOut = "x.example.test. IN stub 192.0.2.54\n" },
		"bad target":     func(f *fixture) { f.forwardsOut = ". IN forward not_an_address\n" },
		"twice":          func(f *fixture) { f.forwardsOut += ". IN forward 8.8.8.8\n" },
		"unreadable key": func(f *fixture) { f.forwardsOut = "bad zone! IN forward 1.1.1.1\n" },
	} {
		t.Run(name, func(t *testing.T) {
			f := controlHost(t)
			mut(f)
			ev := zonesFor(t, f)
			if ev.Complete || ev.Runtime == nil || ev.Runtime.Verified {
				t.Fatalf("must stay refused: %+v %+v", ev.Complete, ev.Runtime)
			}
		})
	}
}

func TestOR1AnAnswerAtTheOutputLimitIsTreatedAsCutAndRefused(t *testing.T) {
	f := controlHost(t)
	f.forwardsOut = f.forwardsOut + strings.Repeat("#", MaxOutput)
	notVerified(t, zonesFor(t, f), "longer than the limit")
}

func TestOR1ANonLocalControlInterfaceIsNotAsked(t *testing.T) {
	for _, iface := range [][]string{{"0.0.0.0@8953"}, {"192.0.2.1@8953"}, {}, {"/run/unbound.ctl", "10.0.0.1"}} {
		f := controlHost(t)
		f.opts["control-interface"] = iface
		ev := zonesFor(t, f)
		notVerified(t, ev, "not a Unix socket or a loopback")
		for _, a := range f.asked {
			if a != "status" {
				t.Fatalf("nothing is asked of a non-local channel: %v", f.asked)
			}
		}
	}
	f := controlHost(t)
	f.opts["control-interface"] = []string{"127.0.0.1@8953", "::1@8953"}
	if ev := zonesFor(t, f); !ev.Complete {
		t.Fatalf("loopback is local: %+v", ev.Runtime)
	}
}

func TestOR1OtherIssuesKeepTheRefusalAndTheProcessIsNotAsked(t *testing.T) {
	for name, extra := range map[string]string{
		"python module": "server:\n  module-config: \"python validator iterator\"\n",
		"auth zone":     "auth-zone:\n  name: \"example.test\"\n  zonefile: \"/var/lib/unbound/example.test.zone\"\n",
		"view":          "view:\n  name: \"v1\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := controlHost(t)
			f.mk("/etc/unbound/unbound.conf.d/zz-other.conf", extra, 0o644)
			ev := zonesFor(t, f)
			if ev.Complete || ev.Runtime != nil {
				t.Fatalf("another reason to refuse means no runtime question: %+v", ev.Runtime)
			}
			for _, a := range f.asked {
				if strings.HasPrefix(a, "list_") {
					t.Fatalf("list command run: %v", f.asked)
				}
			}
		})
	}
}

func TestOR1AFileChangedAfterTheProcessStartedKeepsTheRefusal(t *testing.T) {
	f := controlHost(t)
	f.startedAt(time.Now().Add(-time.Hour))
	ev := zonesFor(t, f)
	if ev.Complete || ev.Runtime != nil {
		t.Fatalf("a changed file is another issue and refuses: %+v", ev.Runtime)
	}
}

func TestOR1EveryOtherControlCommandIsRefusedBeforeItRuns(t *testing.T) {
	inner := &execx.Fake{Handler: func(name string, args []string) execx.Result {
		t.Fatalf("an unlisted command reached the shell: %s %v", name, args)
		return execx.Result{}
	}}
	c := Checked{Inner: inner}
	for _, args := range [][]string{
		{"forward_add", "x.", "1.1.1.1"}, {"forward_remove", "x."}, {"stub_add", "x.", "1.1.1.1"}, {"stub_remove", "x."}, {"reload"}, {"reload_keep_cache"},
		{"flush_zone", "x."}, {"flush_infra", "all"}, {"set_option", "x:", "y"}, {"stop"}, {"list_local_zones"}, {"list_local_data"}, {"dump_cache"},
		{"list_forwards", "x."}, {"list_stubs", "-c", "/tmp/x"}, {"-c", "/tmp/x", "list_forwards"}, {"list_forwards", "list_stubs"}, {},
	} {
		if _, _, err := c.Run(context.Background(), "unbound-control", args...); !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("%v must be refused, got %v", args, err)
		}
	}
	for _, args := range [][]string{{"status"}, {"list_forwards"}, {"list_stubs"}} {
		if !allowed("unbound-control", args) {
			t.Fatalf("%v must be allowed", args)
		}
	}
}

func TestOR1ParserAndNormalisation(t *testing.T) {
	zs, err := parseRuntimeZones("forward", ". IN forward 1.1.1.1 9.9.9.9 2606:4700:4700::1111\nCorp.Example.Test. IN forward NS.corp.example.test. 192.0.2.53\n")
	if err != nil || len(zs) != 2 || zs[1].name != "corp.example.test." || zs[1].hosts[0] != "ns.corp.example.test." || len(zs[0].addrs) != 3 {
		t.Fatalf("%+v %v", zs, err)
	}
	if zs, err := parseRuntimeZones("forward", ""); err != nil || len(zs) != 0 {
		t.Fatalf("an empty answer is no zones: %+v %v", zs, err)
	}
	for in, want := range map[string]string{"10.0.0.11@53#dns.lan": "10.0.0.11", "9.9.9.9@853#dns.quad9.net": "9.9.9.9", "2606:4700:4700::1111": "2606:4700:4700::1111", "::ffff:192.0.2.1": "192.0.2.1"} {
		if got, ok := normAddr(in); !ok || got != want {
			t.Fatalf("%s -> %s %v", in, got, ok)
		}
	}
	if _, ok := normAddr("dns.example"); ok {
		t.Fatal("a name is not an address")
	}
}

// The default fixture has no control channel answer: every earlier test keeps its refusal, and nothing but the three read-only words is run.
func TestOR1TheEarlierRefusalIsUnchangedWithoutAnAnswer(t *testing.T) {
	f := newFixture(t)
	f.keepControl = true
	ev := zonesFor(t, f)
	if ev.Complete {
		t.Fatal("control-enable yes with no answer must stay refused")
	}
	for _, a := range f.asked {
		if a != "status" && a != "list_forwards" && a != "list_stubs" {
			t.Fatalf("unexpected control command %q", a)
		}
	}
}
