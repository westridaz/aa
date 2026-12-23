package certdeliver

import (
	"os"
	"path/filepath"
	"testing"

	"adguard-admin/agent/internal/certstore"
)

func (r *rig) files() (string, string) { return r.e.Mirror.CertPath, r.e.Mirror.KeyPath }

func (r *rig) holds(p pair) bool {
	c, k := r.files()
	a, _ := os.ReadFile(c)
	b, _ := os.ReadFile(k)
	return string(a) == string(p.cert) && string(b) == string(p.key)
}

func (r *rig) put(p pair, keyMode os.FileMode) {
	c, k := r.files()
	_ = os.MkdirAll(filepath.Dir(c), 0o755)
	_ = os.WriteFile(c, p.cert, 0o644)
	_ = os.WriteFile(k, p.key, keyMode)
	_ = os.Chmod(k, keyMode)
}

func fpOf(p pair) string { i, _ := certstore.Structural(p.cert, p.key); return i.Fingerprint }

func mirrored(q Request, takeover string) Request {
	q.Mirror = &MirrorRequest{Enabled: true, TakeoverFingerprint: takeover}
	return q
}

func TestTheMirrorIsOffByDefaultAndTouchesNothing(t *testing.T) {
	r := newRig(t)
	other, _, _ := issue(r.inter, 40)
	r.put(other, 0o600)
	p, _, _ := issue(r.inter, 60)
	st := r.deliver(r.request(p, 1))
	if st.Mirror.State != MirrorOff || st.Mirror.Enabled || !r.holds(other) || st.Mirror.ExistingLeaf != fpOf(other) {
		t.Fatalf("%+v", st.Mirror)
	}
}

func TestTheMirrorFollowsVerifiedGenerationsWithPrivatePermissions(t *testing.T) {
	r := newRig(t)
	p1, _, _ := issue(r.inter, 60)
	p2, _, _ := issue(r.inter, 90)
	for i, p := range []pair{p1, p2} {
		if st := r.deliver(mirrored(r.request(p, i+1), "")); st.Mirror.State != MirrorCurrent || !r.holds(p) {
			t.Fatalf("%d: %+v", i, st.Mirror)
		}
	}
	c, k := r.files()
	fk, _ := os.Stat(k)
	fc, _ := os.Stat(c)
	if fk.Mode().Perm() != 0o600 || fc.Mode().Perm() != 0o644 {
		t.Fatalf("modes %v %v", fk.Mode(), fc.Mode())
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(c), ".aa-tmp-*"))
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	// a delivery that fails verification never reaches the mirror
	r.svc.broken.Store(true)
	p3, _, _ := issue(r.inter, 120)
	if st := r.deliver(mirrored(r.request(p3, 3), "")); st.Phase != PhaseRolledBack || !r.holds(p2) {
		t.Fatalf("%+v", st)
	}
}

func TestExistingFilesNeedAnApprovalThatNamesThem(t *testing.T) {
	r := newRig(t)
	theirs, _, _ := issue(r.inter, 40)
	r.put(theirs, 0o600)
	p, _, _ := issue(r.inter, 60)
	if st := r.deliver(mirrored(r.request(p, 1), "")); st.Phase != PhaseVerified || st.Mirror.State != MirrorTakeover || st.Mirror.ExistingLeaf != fpOf(theirs) || !r.holds(theirs) {
		t.Fatalf("%+v", st.Mirror)
	}
	if st := r.deliver(mirrored(r.request(p, 1), fpOf(p))); st.Mirror.State != MirrorTakeover || !r.holds(theirs) {
		t.Fatalf("an approval for other files was accepted: %+v", st.Mirror)
	}
	if st := r.deliver(mirrored(r.request(p, 1), fpOf(theirs))); st.Mirror.State != MirrorCurrent || !r.holds(p) {
		t.Fatalf("%+v", st.Mirror)
	}
}

func TestAForeignWriterStopsTheMirrorAndIsNeverOverwritten(t *testing.T) {
	r := newRig(t)
	theirs, _, _ := issue(r.inter, 40)
	r.put(theirs, 0o600)
	p1, _, _ := issue(r.inter, 60)
	r.deliver(mirrored(r.request(p1, 1), fpOf(theirs)))
	r.put(theirs, 0o600) // the receiver is still running and writes its files again
	if st := r.e.Status(); st.Mirror.State != MirrorForeign || st.Mirror.ExistingLeaf != fpOf(theirs) {
		t.Fatalf("not noticed on a plain status read: %+v", st.Mirror)
	}
	// a renewal goes live in the store; the foreign files stay, and the approval used before does not work a second time
	p2, _, _ := issue(r.inter, 90)
	if st := r.deliver(mirrored(r.request(p2, 2), fpOf(theirs))); st.Phase != PhaseVerified || st.Mirror.State != MirrorForeign || !r.holds(theirs) {
		t.Fatalf("%+v", st.Mirror)
	}
	// turning the mirror off leaves the files; a new decision may take them over
	off := r.request(p2, 2)
	off.Mirror = &MirrorRequest{}
	if st := r.deliver(off); st.Mirror.State != MirrorOff || !r.holds(theirs) {
		t.Fatalf("%+v", st.Mirror)
	}
	if st := r.deliver(mirrored(r.request(p2, 2), fpOf(theirs))); st.Mirror.State != MirrorCurrent || !r.holds(p2) {
		t.Fatalf("%+v", st.Mirror)
	}
	// a file that disappears is also someone else's doing
	_, k := r.files()
	_ = os.Remove(k)
	if st := r.e.Status(); st.Mirror.State != MirrorForeign {
		t.Fatalf("%+v", st.Mirror)
	}
}

func TestUnsafeTargetsAreRefused(t *testing.T) {
	p, _, _ := issue(makeCA(nil, nil, "x"), 1)
	for name, c := range map[string]struct {
		prepare func(r *rig)
		want    string
	}{
		"the key is a symbolic link": {func(r *rig) {
			r.put(p, 0o600)
			_, k := r.files()
			_ = os.Rename(k, k+".real")
			_ = os.Symlink(k+".real", k)
		}, MirrorUnsafe},
		"others may write the directory": {func(r *rig) {
			r.put(p, 0o600)
			c, _ := r.files()
			_ = os.Chmod(filepath.Dir(c), 0o777)
		}, MirrorUnsafe},
		"the existing key is readable by its group": {func(r *rig) { r.put(p, 0o640) }, MirrorPermissions},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c.prepare(r)
			n, _, _ := issue(r.inter, 60)
			st := r.deliver(mirrored(r.request(n, 1), fpOf(p)))
			if st.Phase != PhaseVerified || st.Mirror.State != c.want || r.holds(n) {
				t.Fatalf("%+v", st.Mirror)
			}
		})
	}
}

func TestAnInterruptedMirrorWriteIsRecognisedAndCompleted(t *testing.T) {
	r := newRig(t)
	p1, _, _ := issue(r.inter, 60)
	r.deliver(mirrored(r.request(p1, 1), ""))
	p2, _, _ := issue(r.inter, 90)
	// the agent dies between the two renames: the key is new, the chain is old, and the journal names both
	type stop struct{}
	r.e.Mirror.afterKey = func() { panic(stop{}) }
	c, _ := r.files()
	func() {
		defer func() { _ = recover() }()
		rec := &r.e.load().Mirror
		r.e.Mirror.apply(rec, MirrorRequest{Enabled: true}, p2.cert, p2.key, fpOf(p2), func() error { return r.e.save() }, func(string) string { return "" })
	}()
	if r.holds(p1) || r.holds(p2) {
		t.Fatal("the test did not stop in the middle")
	}
	_ = c
	r.e.Mirror.afterKey = nil
	if st := r.deliver(mirrored(r.request(p2, 2), "")); st.Mirror.State != MirrorCurrent || !r.holds(p2) {
		t.Fatalf("%+v", st.Mirror)
	}
}

func TestAWriterThatInterferesDuringTheWriteWins(t *testing.T) {
	r := newRig(t)
	p1, _, _ := issue(r.inter, 60)
	r.deliver(mirrored(r.request(p1, 1), ""))
	theirs, _, _ := issue(r.inter, 40)
	r.e.Mirror.afterKey = func() { _, k := r.files(); _ = os.WriteFile(k, theirs.key, 0o600) }
	p2, _, _ := issue(r.inter, 90)
	st := r.deliver(mirrored(r.request(p2, 2), ""))
	_, k := r.files()
	b, _ := os.ReadFile(k)
	if st.Mirror.State != MirrorForeign || string(b) != string(theirs.key) {
		t.Fatalf("%+v", st.Mirror)
	}
}

func TestAnExposedMirrorKeyIsTakenBack(t *testing.T) {
	r := newRig(t)
	r.e.ReadableBy = func(u, path string) string {
		if path == r.e.Mirror.KeyPath {
			return "readable"
		}
		return "not_readable"
	}
	p, _, _ := issue(r.inter, 60)
	st := r.deliver(mirrored(r.request(p, 1), ""))
	_, k := r.files()
	if _, err := os.Stat(k); st.Phase != PhaseVerified || st.Mirror.State != MirrorKeyExposed || !os.IsNotExist(err) {
		t.Fatalf("%+v", st.Mirror)
	}
}
