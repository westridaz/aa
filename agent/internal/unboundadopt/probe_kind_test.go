package unboundadopt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"syscall"
	"testing"
)

// R6.3 C4 corrective: silence, refusal and transport failure are different facts, and silence is never an answer.
func TestClassifyKeepsTimeoutRefusalAndTransportApart(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{nil, ""},
		{os.ErrDeadlineExceeded, kindTimeout},
		{context.DeadlineExceeded, kindTimeout},
		{&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, kindTimeout},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, kindRefused},
		{errors.New("network is unreachable"), kindTransport},
		{fmt.Errorf("short reply"), kindTransport},
		{io.EOF, kindClosed},
		{syscall.ECONNRESET, kindClosed},
	}
	for _, c := range cases {
		if got := classify(c.err); got != c.want {
			t.Errorf("classify(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

func TestSilenceIsReportedWithItsKindAndNeverAsRejection(t *testing.T) {
	before := []probe{{Net: "udp", Addr: "127.0.0.1:5335", Name: "dnssec-failed.org", OK: true, RCode: 2}, {Net: "udp", Addr: "127.0.0.1:5335", Name: "cloudflare.com", OK: true, AD: true}}
	for kind, want := range map[string]string{kindTimeout: "[timeout after 10000 ms]", kindRefused: "[connection refused]", kindTransport: "[transport error]", kindClosed: "[connection closed without an answer]", kindSkipped: "[not asked"} {
		after := []probe{{Net: "udp", Addr: "127.0.0.1:5335", Name: "dnssec-failed.org", Kind: kind, Millis: 10000}, {Net: "udp", Addr: "127.0.0.1:5335", Name: "cloudflare.com", OK: true, AD: true}}
		bad := worse(before, after)
		if len(bad) != 1 || !contains(bad[0], "no answer after the change") || !contains(bad[0], want) {
			t.Fatalf("%s: an invalid name that stopped answering must be a problem that says why: %v", kind, bad)
		}
	}
	// a SERVFAIL that is still SERVFAIL is the only "rejection", and it is no problem
	ok := []probe{{Net: "udp", Addr: "127.0.0.1:5335", Name: "dnssec-failed.org", OK: true, RCode: 2}, before[1]}
	if bad := worse(before, ok); len(bad) != 0 {
		t.Fatalf("an unchanged SERVFAIL is not a difference: %v", bad)
	}
	// SERVFAIL turning into NOERROR is a different rcode, never retried as silence
	flip := []probe{{Net: "udp", Addr: "127.0.0.1:5335", Name: "dnssec-failed.org", OK: true, RCode: 0}, before[1]}
	if bad := worse(before, flip); len(bad) != 1 || onlyNoAnswer(bad) {
		t.Fatalf("a bogus name that now resolves must be a problem and must not be waited out: %v", bad)
	}
}

func TestOnlyTimeoutsAreWaitedOut(t *testing.T) {
	if !onlyNoAnswer([]string{"x over udp at a: no answer after the change [timeout after 10000 ms]"}) {
		t.Fatal("a timeout may be a resolver that is not ready yet")
	}
	if !onlyNoAnswer([]string{"x over tcp at a: no answer after the change [connection closed without an answer]"}) {
		t.Fatal("a connection the resolver closed without answering is silence, and may be a resolver that is not ready yet")
	}
	for _, s := range []string{"x: no answer after the change [connection refused]", "x: no answer after the change [transport error]", "x: rcode 2 before, 0 after", "x: the answer lost its DNSSEC authentication"} {
		if onlyNoAnswer([]string{s}) {
			t.Fatalf("must not be waited out: %s", s)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
