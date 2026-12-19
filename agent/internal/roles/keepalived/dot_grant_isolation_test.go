package keepalived

import (
	"path/filepath"
	"testing"
	"time"

	"adguard-admin/agent/internal/activation"
)

// R6.3 C6: the operator's "dot" grant must not make the build apply DoH or DoQ services.
func TestADotOnlyGrantDoesNotMakeDoHOrDoQAvailable(t *testing.T) {
	st := &activation.Store{Path: filepath.Join(t.TempDir(), "activation.json")}
	if err := st.Replace([]activation.Grant{{Kind: "dot", Scope: activation.ScopeTest, ID: "TEST-C6", Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	activation.Install(st)
	t.Cleanup(func() { activation.Install(&activation.Store{Path: filepath.Join(t.TempDir(), "none")}) })
	if !kindAvailable("dot") {
		t.Fatal("a dot grant does not make dot available")
	}
	for _, k := range []string{"doh", "doq"} {
		if kindAvailable(k) {
			t.Fatalf("a dot-only grant made %s available", k)
		}
	}
}
