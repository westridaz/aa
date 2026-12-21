//go:build or1live

package unbounddisc

import (
	"os"
	"os/exec"
	"testing"
)

// R6.3 OR-1 live check: parse the output of the REAL unbound-control of a disposable Unbound instance. Run with
//
//	OR1_CONF=/tmp/or1/unbound.conf go test -tags or1live -run TestOR1Live ./internal/unbounddisc/
//
// The instance is private (its own config, socket under /tmp); nothing under /etc is touched. The commands are the same two read-only words.
func TestOR1LiveOutputParses(t *testing.T) {
	conf := os.Getenv("OR1_CONF")
	if conf == "" {
		t.Skip("OR1_CONF not set")
	}
	for kind, word := range map[string]string{"forward": "list_forwards", "stub": "list_stubs"} {
		out, err := exec.Command("unbound-control", "-c", conf, word).Output()
		if err != nil {
			t.Fatalf("%s: %v", word, err)
		}
		zs, perr := parseRuntimeZones(kind, string(out))
		if perr != nil {
			t.Fatalf("%s: real output rejected: %v\n%s", word, perr, out)
		}
		t.Logf("%s: %d zones parsed", word, len(zs))
		for _, z := range zs {
			if z.kind == "stub" && z.name == "." && !isRootHints(z) {
				t.Fatalf("the real root hints were not recognised: %v", z.key())
			}
			if z.kind == "stub" && z.name == "." {
				t.Log("the real root hints are recognised as the standard ones")
			}
		}
	}
}
