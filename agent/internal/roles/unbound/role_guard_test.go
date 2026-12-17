package unbound

import (
	"context"
	"testing"
)

// R6.3 C4: while the host is held by a configuration change, the background pass reads nothing, saves nothing and reports no error.
func TestConvergeSkipsWhileTheHostIsHeld(t *testing.T) {
	r := New(Env{}, t.TempDir())
	released := false
	r.Guard = func() (func(), bool) { return func() { released = true }, false }
	out, err := r.Converge(context.Background(), &Spec{Enabled: true}, "", nil)
	if err != nil || !out.Enabled {
		t.Fatalf("a held host must skip the pass without an error: %+v %v", out, err)
	}
	if released {
		t.Fatal("a guard that refused must not be released")
	}
	freed := false
	r.Guard = func() (func(), bool) { return func() { freed = true }, true }
	_, _ = r.Converge(context.Background(), &Spec{Enabled: false}, "", nil)
	if !freed {
		t.Fatal("the guard is released when the pass ends")
	}
}
