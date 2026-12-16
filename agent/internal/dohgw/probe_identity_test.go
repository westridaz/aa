package dohgw

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// probeUpstream answers like AdGuard Home with a ClientID: /dns-query and /dns-query/<id>. answer decides the
// response code per request path; the paths seen are recorded.
type probeUpstream struct {
	mu     sync.Mutex
	paths  []string
	answer func(path string) int // response code, or -1 for HTTP 500
}

func (u *probeUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/dns-query" && !strings.HasPrefix(r.URL.Path, "/dns-query/") {
		w.WriteHeader(401)
		return
	}
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.paths = append(u.paths, r.URL.Path)
	rc := u.answer(r.URL.Path)
	u.mu.Unlock()
	if rc < 0 {
		w.WriteHeader(500)
		return
	}
	resp := append([]byte(nil), body...)
	resp[2] |= 0x80
	resp[3] = resp[3]&0xf0 | byte(rc)
	w.Header().Set("Content-Type", dnsMessageType)
	_, _ = w.Write(resp)
}

func (u *probeUpstream) seen() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.paths...)
}

func withProbeID(id string) gwOpt { return func(c *Config) { c.ProbeClientID = id } }

func TestProbeUsesTheDedicatedClientIDAndClientsNeverDo(t *testing.T) {
	up := &probeUpstream{answer: func(string) int { return 0 }}
	g := startGatewayWith(t, up, withProbeID("aa-health-probe"))
	st := g.s.Status()
	if st.State != "ready" || st.Probe == nil || st.Probe.Identity != "identified" || st.Probe.ClientID != "aa-health-probe" {
		t.Fatalf("%+v %+v", st, st.Probe)
	}
	if st.Probe.IntervalSeconds != 0 && st.Probe.IntervalSeconds != 5 { // the test interval is 100 ms
		t.Fatalf("interval %d", st.Probe.IntervalSeconds)
	}
	resp := doPOST(t, g.client(false), query(7, "example.test", t))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	probe, plain := 0, 0
	for _, p := range up.seen() {
		switch p {
		case "/dns-query/aa-health-probe":
			probe++
		case "/dns-query":
			plain++
		default:
			t.Fatalf("unexpected path %q", p)
		}
	}
	if probe == 0 || plain != 1 {
		t.Fatalf("probe=%d plain=%d: the client query must be the only plain request", probe, plain)
	}
}

func TestRefusedIdentityFallsBackToThePlainProbeAndIsReported(t *testing.T) {
	up := &probeUpstream{answer: func(p string) int {
		if p != "/dns-query" {
			return 5 // REFUSED by an allow-list that does not list the ID
		}
		return 0
	}}
	g := startGatewayWith(t, up, withProbeID("aa-health-probe"))
	st := g.s.Status()
	if st.State != "ready" || st.Probe.Identity != "refused" {
		t.Fatalf("a blocked identity must be reported, and the plain probe decides readiness: %+v %+v", st, st.Probe)
	}
}

func TestAnIdentityProblemNeverMakesReadinessStricterOrLooserThanTheLegacyProbe(t *testing.T) {
	var mu sync.Mutex
	mode := "ok" // ok | idrefused | down
	up := &probeUpstream{answer: func(p string) int {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case mode == "down":
			return -1
		case mode == "idrefused" && p != "/dns-query":
			return 5
		}
		return 0
	}}
	g := startGatewayWith(t, up, withProbeID("aa-health-probe"))
	set := func(m string) { mu.Lock(); mode = m; mu.Unlock() }
	// an access list that refuses the identity only: ready through the plain probe, identity reported refused
	set("idrefused")
	deadline := time.Now().Add(5 * time.Second)
	for g.s.Status().Probe.Identity != "refused" && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if st := g.s.Status(); st.State != "ready" || st.Probe.Identity != "refused" {
		t.Fatalf("%+v %+v", st, st.Probe)
	}
	// AdGuard Home answering with HTTP errors on both paths is still not ready
	set("down")
	g.waitState(t, "not_ready")
	if r := g.s.Status().Reasons; len(r) != 1 || r[0] != "forwarding" {
		t.Fatalf("reasons %v", r)
	}
	set("ok")
	g.waitState(t, "ready")
	if g.s.Status().Probe.Identity != "identified" {
		t.Fatalf("%+v", g.s.Status().Probe)
	}
}

func TestUnconfiguredProbeKeepsTheLegacyPathAndReportsIt(t *testing.T) {
	up := &probeUpstream{answer: func(string) int { return 0 }}
	g := startGatewayWith(t, up)
	st := g.s.Status()
	if st.State != "ready" || st.Probe == nil || st.Probe.Identity != "unconfigured" {
		t.Fatalf("%+v", st)
	}
	for _, p := range up.seen() {
		if p != "/dns-query" {
			t.Fatalf("legacy probe used %q", p)
		}
	}
	time.Sleep(10 * time.Millisecond)
}

func TestProbeClientIDIsValidatedStrictly(t *testing.T) {
	for _, bad := range []string{"Bad_ID!", "UPPER", "a/b", "../x", "-x", "x-", strings.Repeat("a", 64), "a b", "a%2fb", "é"} {
		if ValidProbeClientID(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"aa-health-probe", "a", "a1", "x-y-z"} {
		if err := ValidProbeClientID(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}
