package selfupdate

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// upgradeHarness builds an Updater with a state directory and a scripted candidate description.
func upgradeHarness(t *testing.T, payload []byte, info Info, required []string) (*Updater, string, string) {
	t.Helper()
	u, exe, _ := harness(t, payload)
	state := t.TempDir()
	u.StateDir = state
	u.Required = func() []string { return required }
	u.ProbeInfo = func(ctx context.Context, path string) (Info, error) { return info, nil }
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	return u, exe, state
}

func okInfo(art ...string) Info {
	return Info{Version: "0.2.0", Commit: "abc123", GoOS: "linux", GoArch: runtime.GOARCH, Artifact: art}
}

func apply(u *Updater, payload []byte, mut func(*Request)) *Error {
	req := Request{Version: "0.2.0", URL: os.Getenv("SELFUPDATE_TEST_URL") + "/linux/amd64", SHA256: sum(payload)}
	if mut != nil {
		mut(&req)
	}
	_, err := u.Apply(context.Background(), req)
	return err
}

func TestUpgradePreservesThePreviousBinaryAndRecordsIt(t *testing.T) {
	payload := []byte("new binary")
	u, exe, state := upgradeHarness(t, payload, okInfo("ipvs.services.v1"), []string{"ipvs.services.v1"})
	if err := apply(u, payload, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(exe); string(got) != string(payload) {
		t.Fatal("not replaced")
	}
	prev, _ := os.ReadFile(exe + ".prev")
	if string(prev) != "old binary" {
		t.Fatalf("previous binary not preserved: %q", prev)
	}
	r, err := ReadRecord(state)
	if err != nil || r == nil || r.Phase != PhaseInstalled || r.From != "0.1.0" || r.To != "0.2.0" || r.PrevSHA != sum([]byte("old binary")) || r.NewSHA != sum(payload) {
		t.Fatalf("%+v %v", r, err)
	}
	st, _ := os.Stat(filepath.Join(state, "upgrade.json"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("record mode %o", st.Mode().Perm())
	}
}

func TestAnUnsupportedDowngradeIsRefusedBeforeTheBinaryIsReplaced(t *testing.T) {
	payload := []byte("older binary")
	// The active configuration needs DoQ; the candidate does not contain it.
	u, exe, state := upgradeHarness(t, payload, okInfo("ipvs.services.v1"), []string{"ipvs.doq.v1", "ipvs.services.v1"})
	err := apply(u, payload, nil)
	if err == nil || err.Status != 409 || !strings.Contains(err.Error(), "unsupported downgrade") || !strings.Contains(err.Error(), "ipvs.doq.v1") {
		t.Fatalf("got %v", err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "old binary" {
		t.Fatal("the running binary was replaced")
	}
	if r, _ := ReadRecord(state); r != nil {
		t.Fatalf("a refused upgrade left a record: %+v", r)
	}
	if _, e := os.Stat(exe + ".new"); !os.IsNotExist(e) {
		t.Fatal("candidate left behind")
	}
}

func TestCandidateIdentityMismatchesAreRefused(t *testing.T) {
	payload := []byte("candidate")
	cases := map[string]struct {
		info Info
		mut  func(*Request)
		want string
	}{
		"wrong architecture":      {Info{Version: "0.2.0", GoOS: "linux", GoArch: "mips"}, nil, "linux/mips"},
		"wrong os":                {Info{Version: "0.2.0", GoOS: "windows", GoArch: runtime.GOARCH}, nil, "windows"},
		"build info version":      {Info{Version: "0.3.0", GoOS: "linux", GoArch: runtime.GOARCH}, nil, "build info"},
		"manifest arch":           {okInfo(), func(r *Request) { r.Arch = "arm64x" }, "manifest says"},
		"manifest commit":         {okInfo(), func(r *Request) { r.Commit = "deadbeef" }, "build commit"},
		"checksum (corrupt file)": {okInfo(), func(r *Request) { r.SHA256 = sum([]byte("something else")) }, "checksum mismatch"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			u, exe, state := upgradeHarness(t, payload, c.info, nil)
			err := apply(u, payload, c.mut)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
			if got, _ := os.ReadFile(exe); string(got) != "old binary" {
				t.Fatal("binary replaced")
			}
			if r, _ := ReadRecord(state); r != nil {
				t.Fatal("record written for a refused candidate")
			}
		})
	}
}

func TestACandidateThatCannotDescribeItselfIsRefused(t *testing.T) {
	payload := []byte("x")
	u, exe, _ := upgradeHarness(t, payload, okInfo(), nil)
	u.ProbeInfo = func(context.Context, string) (Info, error) { return Info{}, os.ErrInvalid }
	if err := apply(u, payload, nil); err == nil || !strings.Contains(err.Error(), "cannot describe itself") {
		t.Fatalf("got %v", err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "old binary" {
		t.Fatal("replaced")
	}
}

func TestConfirmAndRollbackAndTheRecordedChecksum(t *testing.T) {
	payload := []byte("new binary")
	u, exe, state := upgradeHarness(t, payload, okInfo(), nil)
	if err := apply(u, payload, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Confirm(state, "9.9.9"); err == nil {
		t.Fatal("confirming a version that is not the pending one must fail")
	}
	r, err := Confirm(state, "0.2.0")
	if err != nil || r.Phase != PhaseConfirmed {
		t.Fatalf("%+v %v", r, err)
	}
	if r, err := Confirm(state, "0.2.0"); err != nil || r.Phase != PhaseConfirmed {
		t.Fatal("confirm must be idempotent")
	}
	// The preserved binary is still there after confirmation, for a deliberate rollback.
	if _, err := Rollback(state, exe, "operator"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "old binary" {
		t.Fatal("not restored")
	}
	// A tampered preserved binary is refused, never installed.
	os.WriteFile(exe+".prev", []byte("tampered"), 0o755)
	if _, err := Rollback(state, exe, "again"); err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Fatalf("got %v", err)
	}
}

func TestACrashLoopingUpgradeIsRolledBackAtRestartAndAHealthyOneIsNot(t *testing.T) {
	payload := []byte("new binary")
	u, exe, state := upgradeHarness(t, payload, okInfo(), nil)
	if err := apply(u, payload, nil); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= MaxBoots; i++ { // the new binary starts but is never confirmed
		r, restored, err := Recover(state, exe, "0.2.0")
		if err != nil || restored || r.Boots != i {
			t.Fatalf("boot %d: %+v %v %v", i, r, restored, err)
		}
	}
	r, restored, err := Recover(state, exe, "0.2.0")
	if err != nil || !restored || r.Phase != PhaseRolledBack || !strings.Contains(r.Reason, "without being confirmed") {
		t.Fatalf("%+v %v %v", r, restored, err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "old binary" {
		t.Fatal("the previous binary was not restored")
	}
	// After the rollback the old version runs; nothing further happens.
	if _, restored, _ := Recover(state, exe, "0.1.0"); restored {
		t.Fatal("restored twice")
	}

	// A confirmed upgrade is never rolled back by restarts.
	u2, exe2, state2 := upgradeHarness(t, payload, okInfo(), nil)
	if err := apply(u2, payload, nil); err != nil {
		t.Fatal(err)
	}
	Confirm(state2, "0.2.0")
	for i := 0; i < 10; i++ {
		if _, restored, _ := Recover(state2, exe2, "0.2.0"); restored {
			t.Fatal("a confirmed upgrade was rolled back")
		}
	}
}

func TestInterruptedUpgradesRecover(t *testing.T) {
	// Crash after the record was written but before the binary was replaced: nothing to undo.
	state := t.TempDir()
	exe := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(exe, []byte("old binary"), 0o755)
	prev, sha, err := savePrevious(exe)
	if err != nil {
		t.Fatal(err)
	}
	writeRecord(state, &Record{From: "0.1.0", To: "0.2.0", Phase: PhasePrepared, At: time.Now(), PrevSHA: sha, PrevPath: prev})
	r, restored, err := Recover(state, exe, "0.1.0")
	if err != nil || restored || r != nil {
		t.Fatalf("%+v %v %v", r, restored, err)
	}
	if rec, _ := ReadRecord(state); rec != nil {
		t.Fatal("an upgrade that never happened left a record")
	}
	// Crash after the rename but before the phase update: the new binary is running.
	writeRecord(state, &Record{From: "0.1.0", To: "0.2.0", Phase: PhasePrepared, At: time.Now(), PrevSHA: sha, PrevPath: prev})
	r, restored, err = Recover(state, exe, "0.2.0")
	if err != nil || restored || r.Phase != PhaseInstalled || r.Boots != 1 {
		t.Fatalf("%+v %v %v", r, restored, err)
	}
	// A corrupt record is reported, not guessed at.
	os.WriteFile(filepath.Join(state, "upgrade.json"), []byte("{"), 0o600)
	if _, _, err := Recover(state, exe, "0.2.0"); err == nil {
		t.Fatal("a corrupt record must be an error")
	}
}

func TestACandidateCannotBePreservedOverAFullDisk(t *testing.T) {
	payload := []byte("new binary")
	u, exe, state := upgradeHarness(t, payload, okInfo(), nil)
	// Make the preserved-copy location unwritable by putting a directory where the file goes.
	os.Mkdir(exe+".prev", 0o755)
	if err := apply(u, payload, nil); err == nil || !strings.Contains(err.Error(), "not replaced") {
		t.Fatalf("got %v", err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "old binary" {
		t.Fatal("replaced although the previous binary could not be kept")
	}
	if r, _ := ReadRecord(state); r != nil {
		t.Fatal("record left")
	}
}
