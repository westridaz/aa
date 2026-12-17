package unboundadopt

import (
	"fmt"
	"testing"
)

// R6.3 C4: many configuration changes must never grow the adoption record past what the manager accepts.
func TestHistoryIsBoundedToTheNewestEntries(t *testing.T) {
	e := Env{}
	var r Record
	for i := 0; i < 55; i++ {
		e.hist(&r, "configure", "ok", fmt.Sprint("revision ", i))
	}
	if len(r.History) != maxHistory {
		t.Fatalf("history has %d entries", len(r.History))
	}
	if r.History[len(r.History)-1].Detail != "revision 54" || r.History[0].Detail != "revision 35" {
		t.Fatalf("the newest entries must be kept: %+v .. %+v", r.History[0], r.History[len(r.History)-1])
	}
}
