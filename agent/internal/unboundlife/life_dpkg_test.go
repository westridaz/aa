package unboundlife

import (
	"context"
	"os"
	"strings"
	"testing"
)

// What dpkg-query -W -f '${binary:Package}\t${Version}\t${db:Status-Abbrev}\n' prints for packages in the states dpkg really has (the abbreviations are
// dpkg's: first letter the desired action, second the status, third the error flag, which is a blank for a healthy package).
const realisticDpkg = "adduser\t3.137ubuntu1\tii \n" +
	"libc6:amd64\t2.39-0ubuntu8.3\tii \n" +
	"unbound\t1.19.2-1ubuntu3.3\thi \n" + // installed and held
	"unbound-anchor\t1.19.2-1ubuntu3.12\tiF \n" + // half-configured: the postinst failed
	"libunbound8:amd64\t1.19.2-1ubuntu3.12\tiU \n" + // unpacked, not configured
	"dns-root-data\t2024071801~ubuntu0.24.04.1\tiH \n" + // half-installed
	"man-db\t2.12.0-4build2\tit \n" + // triggers pending
	"ntp\t1:4.2.8p15\tiW \n" + // triggers awaited
	"oldpkg\t1.0\tri \n" + // installed, marked for removal
	"broken\t2.0\tiiR\n" + // reinstall required
	"gone\t1.0\trc \n" + // removed, configuration files left
	"never\t\tun \n" // not installed

func TestInventoryParsesRealDpkgStates(t *testing.T) {
	inv, err := parseInventory(realisticDpkg, "amd64")
	must(t, err)
	want := map[string]string{
		"adduser": "3.137ubuntu1", "libc6": "2.39-0ubuntu8.3",
		"unbound":        "1.19.2-1ubuntu3.3", // a hold is policy, not damage: the bare version
		"unbound-anchor": "1.19.2-1ubuntu3.12 [iF]", "libunbound8": "1.19.2-1ubuntu3.12 [iU]", "dns-root-data": "2024071801~ubuntu0.24.04.1 [iH]",
		"man-db": "2.12.0-4build2 [it]", "ntp": "1:4.2.8p15 [iW]", "oldpkg": "1.0", "broken": "2.0 [iiR]",
	}
	for n, v := range want {
		if inv[n] != v {
			t.Errorf("%s: got %q want %q", n, inv[n], v)
		}
	}
	for _, absent := range []string{"gone", "never"} {
		if _, ok := inv[absent]; ok {
			t.Errorf("%s is not on the system (config files only / not installed) and must not be in the inventory", absent)
		}
	}
	if len(inv) != len(want) {
		t.Errorf("%d entries, want %d: %v", len(inv), len(want), inv)
	}
}

func TestAPartiallyInstalledPackageIsADifferenceNeverARemoval(t *testing.T) {
	before, _ := parseInventory("unbound\t1.19.2-1ubuntu3.3\tii \nlibc6\t2.39\tii \n", "amd64")
	after, _ := parseInventory("unbound\t1.19.2-1ubuntu3.12\tiF \nlibc6\t2.39\tii \n", "amd64")
	ch := diffInventory(before, after)
	if len(ch) != 1 || ch[0].To != "1.19.2-1ubuntu3.12 [iF]" || ch[0].From != "1.19.2-1ubuntu3.3" {
		t.Fatalf("%+v", ch)
	}
	// even the exact expected version is not satisfied by a half-configured package
	if un := unexpected(ch, map[string]Expect{"unbound": {From: "1.19.2-1ubuntu3.3", To: "1.19.2-1ubuntu3.12"}}); len(un) == 0 {
		t.Fatal("a half-configured package was accepted as the approved update")
	}
	if invVersion("1.2-3 [iF]") != "1.2-3" || invVersion("1.2-3") != "1.2-3" {
		t.Fatal("invVersion")
	}
}

func TestAnUnreadableInventoryLineIsAnErrorNotASkip(t *testing.T) {
	for _, bad := range []string{"unbound\t1.0\n", "unbound\t1.0\tzz zz\n", "unbound\t1.0\t  \n"} {
		if _, err := parseInventory(bad, "amd64"); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestAbbreviations(t *testing.T) {
	for abbrev, c := range map[string][3]bool{ // present, clean
		"ii ": {true, true, false}, "hi ": {true, true, false}, "iF ": {true, false, false}, "iU ": {true, false, false}, "iH ": {true, false, false},
		"it ": {true, false, false}, "iW ": {true, false, false}, "rc ": {false, false, false}, "un ": {false, false, false}, "iiR": {true, false, false},
	} {
		s, ok := parseAbbrev(abbrev)
		if !ok || s.Present() != c[0] || s.Clean() != c[1] {
			t.Errorf("%q: %+v present=%v clean=%v", abbrev, s, s.Present(), s.Clean())
		}
	}
	if _, ok := parseAbbrev(" i "); ok {
		t.Error("a blank desired action is not a dpkg state")
	}
}

func TestHeldUnboundIsStillThere(t *testing.T) {
	h, env := newHost(t)
	h.states = map[string]string{"unbound": "hi ", "unbound-anchor": "hi "}
	h.held = []string{"unbound", "unbound-anchor"}
	f := env.Facts(context.Background())
	names := []string{}
	for _, p := range f.Packages {
		names = append(names, p.Name)
	}
	if !strings.Contains(strings.Join(names, ","), "unbound,") && !strings.HasPrefix(strings.Join(names, ","), "unbound") {
		t.Fatalf("a held Unbound was taken for an absent one: %v", names)
	}
	if len(f.Unclean) != 0 {
		t.Fatalf("a hold is not damage: %v", f.Unclean)
	}
	pv, _ := env.Preview(context.Background(), KindUpdate)
	if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "hold") {
		t.Fatalf("a held package must be refused as held, not ignored: %+v", pv)
	}
	pv, _ = env.Preview(context.Background(), KindUninstall)
	if len(pv.Remove) == 0 {
		t.Fatalf("the uninstall plan lost the held packages: %+v", pv)
	}
}

func TestHalfConfiguredAndUnpackedPackagesAreNotAbsentAndNothingStartsOnThem(t *testing.T) {
	for state, text := range map[string]string{"iF ": "half-configured", "iU ": "unpacked", "iH ": "half-installed", "iW ": "triggers"} {
		h, env := newHost(t)
		h.states = map[string]string{"unbound": state}
		f := env.Facts(context.Background())
		if len(f.Unclean) != 1 || !strings.Contains(f.Unclean[0], text) || !strings.HasPrefix(f.Unclean[0], "unbound ") {
			t.Fatalf("%q: %v", state, f.Unclean)
		}
		found := false
		for _, p := range f.Packages {
			found = found || p.Name == "unbound"
		}
		if !found {
			t.Fatalf("%q: the package was taken for an absent one", state)
		}
		for _, k := range []string{KindUpdate, KindRemoveConfig, KindUninstall} {
			pv, _ := env.Preview(context.Background(), k)
			if pv.Allowed || !strings.Contains(strings.Join(pv.Refusals, " "), "not cleanly installed") {
				t.Fatalf("%q %s: %+v", state, k, pv)
			}
		}
		if h.ran("install -y") || h.ran("remove -y") {
			t.Fatal("a package command ran")
		}
	}
}

func TestAFailedUpdateWhoseRollbackIsUnavailableReportsTheHalfConfiguredPackage(t *testing.T) {
	h, env := newHost(t)
	h.archive["unbound"] = []string{"1.19.2-1ubuntu3.12"}
	h.archive["unbound-anchor"] = []string{"1.19.2-1ubuntu3.12"}
	h.failUpdate = true
	op, _, err := request(t, env, KindUpdate, "op-halfconf-001", nil)
	must(t, err)
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome == OutDone || op.Outcome == OutRolledBack {
		t.Fatalf("%+v", op)
	}
	joined := ""
	for _, c := range op.Inventory.Changes {
		joined += c.Name + ":" + c.To + ";"
	}
	if !strings.Contains(joined, "unbound:1.19.2-1ubuntu3.12 [iF]") || strings.Contains(joined, "unbound:;") {
		t.Fatalf("the half-configured package must show as such, never as removed: %s", joined)
	}
	if op.Rollback != nil && op.Rollback.PackagesRestored {
		t.Fatalf("%+v", op.Rollback)
	}
}

func TestARealRollbackLeavesNoHalfConfiguredPackage(t *testing.T) {
	h, env := newHost(t)
	h.failUpdate = true
	op, _, err := request(t, env, KindUpdate, "op-rollback-clean1", nil)
	must(t, err)
	op, _ = env.Run(context.Background(), op.ID)
	if op.Outcome != OutRolledBack || len(h.states) != 0 || len(op.Inventory.Changes) != 0 {
		t.Fatalf("%+v states=%v", op, h.states)
	}
}

func TestRecoveryFindsAHalfConfiguredPackage(t *testing.T) {
	h, env := newHost(t)
	op, _, err := request(t, env, KindUpdate, "op-recover-hc-01", nil)
	must(t, err)
	inv, _ := env.inventory(context.Background())
	must(t, env.saveInventory(op, inv))
	op.Phase = "installing"
	must(t, env.saveOp(op))
	h.installed["unbound"] = "1.19.2-1ubuntu3.12"
	h.states = map[string]string{"unbound": "iU "}
	env.RecoverOps(context.Background())
	got, _ := env.Operation(op.ID)
	if got.Outcome != OutFailed || !strings.Contains(got.Detail, "[iU]") {
		t.Fatalf("%+v", got)
	}
}

// The same parser on output captured from a real dpkg (see testdata/dpkg_states_captured.txt), not typed by hand.
func TestInventoryParsesOutputCapturedFromRealDpkg(t *testing.T) {
	b, err := os.ReadFile("testdata/dpkg_states_captured.txt")
	must(t, err)
	var data []string
	for _, l := range strings.Split(string(b), "\n") {
		if l != "" && !strings.HasPrefix(l, "#") {
			data = append(data, l)
		}
	}
	inv, err := parseInventory(strings.Join(data, "\n"), "amd64")
	must(t, err)
	want := map[string]string{"c7cap-ok": "1.0", "c7cap-held": "1.0", "c7cap-fail": "1.0 [iF]", "c7cap-unp": "1.0 [iU]"}
	if len(inv) != len(want) {
		t.Fatalf("%v", inv)
	}
	for n, v := range want {
		if inv[n] != v {
			t.Errorf("%s: %q want %q", n, inv[n], v)
		}
	}
}

func TestMultiArchNamesAreNormalisedToWhatAptPrints(t *testing.T) {
	// found by the real-host run: dpkg prints "libunbound8:amd64", apt and the plan say "libunbound8"
	inv, err := parseInventory("libunbound8:amd64\t1.19.2-1ubuntu3.12\tii \nlibfoo:i386\t1.0\tii \n", "amd64")
	must(t, err)
	if inv["libunbound8"] != "1.19.2-1ubuntu3.12" || inv["libfoo:i386"] != "1.0" || len(inv) != 2 {
		t.Fatalf("%v", inv)
	}
}

// Found by the real-host run: a flat repository prints its source line as "500 file:/path ./ Packages" (no suite/component pair), which the old pattern
// did not recognise, so a version offered only there was reported as "no longer offered" and the rollback as unavailable.
func TestPolicyOfAFlatRepositoryCountsAsASource(t *testing.T) {
	b, err := os.ReadFile("testdata/apt_policy_flat_repo_captured.txt")
	must(t, err)
	p := ParsePolicy("unbound", string(b))
	got := map[string]int{}
	for _, v := range p.Versions {
		got[v.Version] = len(v.Sources)
	}
	for _, v := range p.Versions {
		if strings.Contains(v.Version, "+c7.") && !p.fetchable(v.Version) {
			t.Fatalf("%s is offered by the flat repository but not fetchable: %v", v.Version, got)
		}
	}
	if len(p.Versions) < 3 {
		t.Fatalf("%v", got)
	}
}
