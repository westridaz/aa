package unboundadopt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"adguard-admin/agent/internal/execx"
)

// C8-R1: the preview stages in a directory under StateDir. On a host that never hosted a managed Unbound that directory does not exist
// (run 50687235486: "cannot create the stage directory: stat .../unbound: no such file or directory").

func absentState(t *testing.T) *harness {
	h := newHarness(t)
	h.state = filepath.Join(t.TempDir(), "unbound") // genuinely absent: only its parent exists
	h.env.StateDir = h.state
	if _, err := os.Lstat(h.state); !os.IsNotExist(err) {
		t.Fatalf("the state directory must be absent for this test: %v", err)
	}
	return h
}

func stateLeftovers(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestPreviewInitializesAnAbsentStateDirectorySecurely(t *testing.T) {
	h := absentState(t)
	op := operatorFiles(h)
	pv, err := h.env.Preview(context.Background(), h.fragReq(map[string]string{"msg-cache-size": "64m", "hide-version": "yes"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(pv.Refusals) != 0 || !strings.Contains(pv.Fragment, "msg-cache-size: 64m") {
		t.Fatalf("a preview on a host without a state directory must work: refusals %v, fragment %q", pv.Refusals, pv.Fragment)
	}
	st, err := os.Stat(h.state)
	if err != nil || !st.IsDir() {
		t.Fatalf("the state directory was not created: %v", err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("the agent-owned state directory must be 0700, is %v", st.Mode().Perm())
	}
	if left := stateLeftovers(t, h.state); len(left) != 0 {
		t.Fatalf("staging left files behind: %v", left)
	}
	if fmt.Sprint(op) != fmt.Sprint(operatorFiles(h)) {
		t.Fatal("a preview changed an operator file")
	}
	if _, err := os.Stat(h.real(FragmentPath)); !os.IsNotExist(err) {
		t.Fatal("a preview wrote the fragment")
	}
	if h.reloads != 0 {
		t.Fatal("a preview reloaded Unbound")
	}
}

func TestPreviewHashAndApplyAreTheSameWhetherOrNotTheStateDirectoryExisted(t *testing.T) {
	req := map[string]string{"msg-cache-size": "64m", "hide-version": "yes"}
	a, b := absentState(t), newHarness(t)
	pa, err := a.env.Preview(context.Background(), a.fragReq(req))
	if err != nil {
		t.Fatal(err)
	}
	pb, err := b.env.Preview(context.Background(), b.fragReq(req))
	if err != nil {
		t.Fatal(err)
	}
	if pa.PreviewHash == "" || pa.PreviewHash != pb.PreviewHash || pa.FragmentSHA256 != pb.FragmentSHA256 || pa.Fragment != pb.Fragment {
		t.Fatalf("the preview must not depend on whether the state directory existed:\n%+v\n%+v", pa, pb)
	}
	// the hash still binds the approval: a tampered hash is refused, the genuine one applies, on the host that had no state directory
	bad := a.fragReq(req)
	bad.ObservedHash, bad.PreviewHash, bad.ApprovedBy = pa.ObservedHash, strings.Repeat("0", 64), "admin"
	if _, err := a.env.Apply(context.Background(), bad); err == nil {
		t.Fatal("an approval with another preview hash was accepted")
	}
	ok := a.fragReq(req)
	ok.ObservedHash, ok.PreviewHash, ok.ApprovedBy = pa.ObservedHash, pa.PreviewHash, "admin"
	res, err := a.env.Apply(context.Background(), ok)
	if err != nil || res.State != StateFragment || len(res.Problems) != 0 {
		t.Fatalf("apply after a preview on an absent state directory: %+v %v", res, err)
	}
}

func TestPreviewWithAnExistingStateDirectoryIsUnchanged(t *testing.T) {
	h := newHarness(t)
	if err := os.Chmod(h.state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.state, "adopt.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	pv, err := h.env.Preview(context.Background(), h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	if err != nil || len(pv.Refusals) != 0 {
		t.Fatalf("%v %v", pv.Refusals, err)
	}
	if left := stateLeftovers(t, h.state); fmt.Sprint(left) != "[adopt.json]" {
		t.Fatalf("existing state was disturbed or staging leaked: %v", left)
	}
	if b, _ := os.ReadFile(filepath.Join(h.state, "adopt.json")); string(b) != "{}" {
		t.Fatal("an existing state file changed")
	}
}

func TestPreviewFailsClosedWhenTheStateDirectoryCannotBeCreated(t *testing.T) {
	h := newHarness(t)
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.env.StateDir = filepath.Join(blocker, "unbound") // a regular file is in the way: MkdirAll must fail
	op := operatorFiles(h)
	pv, err := h.env.Preview(context.Background(), h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(pv.Refusals) == 0 || !strings.Contains(strings.Join(pv.Refusals, ";"), "cannot create the state directory") {
		t.Fatalf("a state directory that cannot be created must refuse the preview: %v", pv.Refusals)
	}
	req := h.fragReq(map[string]string{"msg-cache-size": "64m"})
	req.ObservedHash, req.PreviewHash, req.ApprovedBy = pv.ObservedHash, pv.PreviewHash, "admin"
	if _, err := h.env.Apply(context.Background(), req); err == nil {
		t.Fatal("a refused preview was applied")
	}
	if fmt.Sprint(op) != fmt.Sprint(operatorFiles(h)) || h.reloads != 0 {
		t.Fatal("a refused preview changed the host")
	}
	if _, err := os.Stat(h.real(FragmentPath)); !os.IsNotExist(err) {
		t.Fatal("a fragment was written after a refusal")
	}
}

func TestStagingIsRemovedWhenTheStagedConfigurationDoesNotValidate(t *testing.T) {
	h := absentState(t)
	inner := h.fake.Handler
	h.fake.Handler = func(name string, args []string) execx.Result {
		if name == "unbound-checkconf" && strings.Contains(args[len(args)-1], "adopt-stage-") {
			return execx.Result{Stderr: "unbound-checkconf: fatal error: staged\n", Err: errors.New("exit 1")}
		}
		return inner(name, args)
	}
	pv, err := h.env.Preview(context.Background(), h.fragReq(map[string]string{"msg-cache-size": "64m"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(pv.Refusals) == 0 || !strings.Contains(strings.Join(pv.Refusals, ";"), "does not validate") {
		t.Fatalf("the staged configuration was not judged: %v", pv.Refusals)
	}
	if left := stateLeftovers(t, h.state); len(left) != 0 {
		t.Fatalf("a refused preview left its stage directory behind: %v", left)
	}
}
