package imp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const token = "SYNTHETIC-token-0123456789"

type ca struct {
	c *x509.Certificate
	k *ecdsa.PrivateKey
}

func pemOf(kind string, b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}) }

func newCA(t *testing.T, parent *ca) *ca {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	c := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "synthetic " + sn.String()}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(9999 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	pc, pk := c, k
	if parent != nil {
		pc, pk = parent.c, parent.k
	}
	der, err := x509.CreateCertificate(rand.Reader, c, pc, &k.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := x509.ParseCertificate(der)
	return &ca{p, k}
}

func (a *ca) issue(t *testing.T, from, to time.Time, names ...string) (cert, key []byte) {
	t.Helper()
	if len(names) == 0 {
		names = []string{"*.test.invalid", "test.invalid"}
	}
	if names[0] == "" {
		names = nil
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: sn, NotBefore: from, NotAfter: to, DNSNames: names}, a.c, &k.PublicKey, a.k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return append(pemOf("CERTIFICATE", der), pemOf("CERTIFICATE", a.c.Raw)...), pemOf("PRIVATE KEY", kd)
}

// manager is a stand-in for AdGuard Admin's import API. The real one is used by backend/tests/boundary_cert_importer.py.
type manager struct {
	*httptest.Server
	gets, posts, reports int
	current              []map[string]any
	answer               []func(w http.ResponseWriter) // for the next requests (not reports); then the normal behaviour
	outcome              string
	last                 map[string]any
	keys                 []string
}

func say(code int, detail string, headers ...string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, `{"detail":"`+detail+`"}`)
	}
}

type rig struct {
	t       *testing.T
	m       *manager
	r       *Runner
	inter   *ca
	log     *bytes.Buffer
	dir     string
	now     time.Time
	slept   time.Duration
	onSleep func()
}

func newRig(t *testing.T) *rig {
	g := &rig{t: t, m: &manager{outcome: "created"}, log: &bytes.Buffer{}, dir: t.TempDir(), now: time.Now(), inter: newCA(t, newCA(t, nil))}
	mux := http.NewServeMux()
	guard := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token {
				say(401, "unauthorized")(w)
				return
			}
			h(w, r)
		}
	}
	scripted := func(w http.ResponseWriter) bool {
		if len(g.m.answer) == 0 {
			return false
		}
		f := g.m.answer[0]
		g.m.answer = g.m.answer[1:]
		if f != nil {
			f(w)
		}
		return f != nil
	}
	mux.HandleFunc("GET /api/certificates/import/7/current", guard(func(w http.ResponseWriter, r *http.Request) {
		g.m.gets++
		if !scripted(w) {
			_ = json.NewEncoder(w).Encode(map[string]any{"certificates": g.m.current})
		}
	}))
	mux.HandleFunc("POST /api/certificates/import/7", guard(func(w http.ResponseWriter, r *http.Request) {
		g.m.posts++
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		g.m.keys = append(g.m.keys, b["privkey_pem"])
		if scripted(w) {
			return
		}
		p, f := Check([]byte(b["fullchain_pem"]), []byte(b["privkey_pem"]), g.now)
		if f != nil {
			say(422, f.Word)(w)
			return
		}
		if g.m.outcome != "duplicate" {
			g.m.current = []map[string]any{{"names": p.Names, "leaf_fingerprint": p.LeafFP, "chain_fingerprint": p.ChainFP}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"outcome": g.m.outcome, "generation": g.m.posts, "leaf_fingerprint": p.LeafFP, "chain_fingerprint": p.ChainFP})
	}))
	mux.HandleFunc("POST /api/certificates/import/7/report", guard(func(w http.ResponseWriter, r *http.Request) {
		g.m.reports++
		_ = json.NewDecoder(r.Body).Decode(&g.m.last)
		_, _ = io.WriteString(w, "{}")
	}))
	g.m.Server = httptest.NewTLSServer(mux)
	t.Cleanup(g.m.Close)
	g.write("manager-ca.pem", pemOf("CERTIFICATE", g.m.Certificate().Raw), 0o644)
	g.write("token", []byte(token+"\n"), 0o600)
	g.r = &Runner{Config: Config{ManagerURL: g.m.URL, SourceID: 7, Certificate: g.p("fullchain.pem"), PrivateKey: g.p("privkey.pem"), ManagerCA: g.p("manager-ca.pem"), TokenFile: g.p("token")},
		StatePath: g.p("status.json"), Version: "t", Log: log.New(g.log, "", 0), Now: func() time.Time { return g.now },
		Sleep: func(d time.Duration) {
			g.slept += d
			if g.onSleep != nil {
				g.onSleep()
			}
		}}
	if err := g.r.Config.Check(); err != nil {
		t.Fatal(err)
	}
	return g
}

func (g *rig) p(n string) string { return filepath.Join(g.dir, n) }
func (g *rig) write(n string, b []byte, mode os.FileMode) {
	g.t.Helper()
	_ = os.Remove(g.p(n))
	if err := os.WriteFile(g.p(n), b, mode); err != nil {
		g.t.Fatal(err)
	}
}
func (g *rig) pair(cert, key []byte) {
	g.write("fullchain.pem", cert, 0o644)
	g.write("privkey.pem", key, 0o600)
}
func (g *rig) days(from, to int) {
	d := 24 * time.Hour
	g.pair(g.inter.issue(g.t, g.now.Add(time.Duration(from)*d), g.now.Add(time.Duration(to)*d)))
}
func (g *rig) run(want string) Status {
	g.t.Helper()
	st := g.r.Run(context.Background())
	if st.Outcome != want {
		g.t.Fatalf("got %q, want %q\n%s", st.Outcome, want, g.log)
	}
	return st
}

func TestAnImportHappensOnceAndOnlyWhenSomethingChanged(t *testing.T) {
	g := newRig(t)
	g.days(-1, 89)
	st := g.run(Imported)
	if !st.OK || st.Generation != 1 || g.m.posts != 1 || g.m.reports != 1 || g.m.last["ok"] != true || g.m.last["interval_seconds"] != float64(900) {
		t.Fatalf("%+v %+v", st, g.m.last)
	}
	for range 5 {
		g.run(Unchanged)
	}
	if g.m.posts != 1 {
		t.Fatal("an unchanged certificate was sent again")
	}
	g.m.outcome = "renewal"
	g.days(0, 90)
	g.run(Imported)
	// the same leaf and key, another intermediate: still a change
	g.m.outcome = "chain_changed"
	cert, _ := os.ReadFile(g.p("fullchain.pem"))
	first, _ := pem.Decode(cert)
	twin := &x509.Certificate{SerialNumber: big.NewInt(99), Subject: g.inter.c.Subject, NotBefore: g.now.Add(-time.Hour), NotAfter: g.now.Add(5000 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, twin, twin, &g.inter.k.PublicKey, g.inter.k)
	g.write("fullchain.pem", append(pemOf("CERTIFICATE", first.Bytes), pemOf("CERTIFICATE", der)...), 0o644)
	g.run(Imported)
	g.run(Unchanged)
	if g.m.posts != 3 {
		t.Fatalf("%d pushes", g.m.posts)
	}
}

func TestNoLifetimeIsAssumed(t *testing.T) {
	for _, days := range []int{6, 45, 47, 90, 200, 398} {
		g := newRig(t)
		g.days(-1, days-1)
		if st := g.run(Imported); int(st.NotAfter.Sub(st.NotBefore).Hours()/24) != days {
			t.Fatalf("%d: %+v", days, st)
		}
	}
	// a shorter-lived certificate that ends earlier than the one before is for the manager to judge, not held back here
	g := newRig(t)
	g.days(-1, 89)
	g.run(Imported)
	g.days(0, 45)
	g.m.outcome = "renewal"
	g.run(Imported)
}

func TestAPairThatIsBeingReplacedIsWaitedForAndAMismatchIsNeverSent(t *testing.T) {
	g := newRig(t)
	c1, k1 := g.inter.issue(t, g.now.Add(-time.Hour), g.now.Add(1000*time.Hour))
	c2, k2 := g.inter.issue(t, g.now.Add(-time.Hour), g.now.Add(2000*time.Hour))
	g.pair(c2, k1) // the writer has done the certificate only
	g.onSleep = func() { g.write("privkey.pem", k2, 0o600) }
	g.run(Imported)
	if !slices.Equal(g.m.keys, []string{string(k2)}) {
		t.Fatal("not the matching key")
	}
	g.onSleep = nil
	for what, f := range map[string][2][]byte{Mismatch: {c1, k2}, BadCertificate: {c1[:len(c1)/3], k1}, BadKey: {c1, k1[:40]}} {
		g.pair(f[0], f[1])
		posts := g.m.posts
		if st := g.run(what); st.OK || g.m.posts != posts || g.m.last["state"] != what || g.m.last["ok"] != false {
			t.Fatalf("%s: %+v", what, g.m.last)
		}
	}
	// a key inside the certificate file is not sent as a certificate
	g.pair(append(append([]byte{}, c1...), k1...), k1)
	g.run(BadCertificate)
	g.pair(c1, append(append([]byte{}, k1...), k2...))
	g.run(BadKey)
	g.pair(c1, pemOf("ENCRYPTED PRIVATE KEY", []byte("x")))
	g.run(EncryptedKey)
	_ = os.Remove(g.p("privkey.pem"))
	g.run(Unreadable)
	if len(g.m.keys) != 1 {
		t.Fatal("a refused key left the host")
	}
}

func TestUnusableCertificatesAreRefusedHere(t *testing.T) {
	g := newRig(t)
	g.days(-90, 0)
	g.now = g.now.Add(time.Minute)
	g.run(Expired)
	g.days(2, 90)
	g.run(NotYetValid)
	c, k := g.inter.issue(t, g.now.Add(-time.Hour), g.now.Add(time.Hour*999), "")
	g.pair(c, k)
	g.run(NoNames)
	c, k = g.inter.issue(t, g.now.Add(-time.Hour), g.now.Add(time.Hour*999))
	first, _ := pem.Decode(c)
	g.pair(append(pemOf("CERTIFICATE", first.Bytes), pemOf("CERTIFICATE", newCA(t, nil).c.Raw)...), k)
	g.run(ChainOrder)
	if g.m.posts != 0 {
		t.Fatal("something was sent")
	}
}

func TestPassingTroubleIsRetriedALimitedNumberOfTimes(t *testing.T) {
	g := newRig(t)
	g.days(-1, 89)
	g.m.answer = []func(http.ResponseWriter){say(502, "x"), say(503, "x"), nil}
	if st := g.run(Imported); st.Attempts != 3 || g.slept < 6*time.Second {
		t.Fatalf("%+v slept %s", st, g.slept)
	}
	g.m.current, g.m.gets, g.slept = nil, 0, 0
	g.m.answer = slices.Repeat([]func(http.ResponseWriter){say(500, "x")}, 50)
	if st := g.run(Unreachable); g.m.gets != 4 || g.slept > time.Minute || st.Failures != 1 {
		t.Fatalf("%d requests, slept %s", g.m.gets, g.slept)
	}
	if st := g.run(Unreachable); st.Failures != 2 {
		t.Fatal(st.Failures)
	}
	g.m.answer = nil
	if st := g.run(Imported); st.Failures != 0 || st.LastSuccess.IsZero() {
		t.Fatalf("%+v", st)
	}
	// the manager says when to come back: soon is waited for, late is left to the next run
	g.m.current, g.slept = nil, 0
	g.m.answer = []func(http.ResponseWriter){say(429, "rate_limited", "Retry-After", "7")}
	g.run(Imported)
	if g.slept != 7*time.Second {
		t.Fatal(g.slept)
	}
	g.m.gets, g.slept = 0, 0
	g.m.answer = []func(http.ResponseWriter){say(429, "rate_limited", "Retry-After", "300")}
	g.run("rate_limited")
	if g.m.gets != 1 || g.slept != 0 {
		t.Fatal("it hammered a manager that asked for a pause")
	}
}

func TestALostAnswerDoesNotMakeASecondCertificate(t *testing.T) {
	g := newRig(t)
	g.days(-1, 89)
	g.m.answer = []func(http.ResponseWriter){nil, say(504, "x")} // the push arrived, its answer did not
	g.m.outcome = "duplicate"
	if st := g.run(Imported); g.m.posts != 2 || st.Held != nil {
		t.Fatalf("%+v", st)
	}
}

func TestARefusalIsReportedAndTheKeyIsNotSentAgainForNothing(t *testing.T) {
	g := newRig(t)
	g.days(-1, 89)
	refuse := func(why string, code int) { g.m.answer = []func(http.ResponseWriter){nil, say(code, why)} }
	refuse("stale_generation", 409)
	if st := g.run(Refused + "stale_generation"); st.OK || g.m.last["state"] != "stale_generation" {
		t.Fatalf("%+v", g.m.last)
	}
	for range 3 {
		g.run(Refused + "stale_generation")
	}
	if g.m.posts != 1 {
		t.Fatal("sent again at once")
	}
	g.days(-1, 99) // another certificate is tried immediately
	refuse("name_not_allowed", 422)
	g.run(Refused + "name_not_allowed")
	if g.m.posts != 2 {
		t.Fatal(g.m.posts)
	}
	g.now = g.now.Add(holdRefused + time.Minute) // the administrator may have changed the settings
	g.run(Imported)
}

func TestACertificateSetAsideByAnAdministratorIsLeftAlone(t *testing.T) {
	g := newRig(t)
	g.days(-1, 89)
	g.m.outcome = "duplicate" // known, and not the one in use
	for range 4 {
		if st := g.run(Settled); !st.OK {
			t.Fatal("not a failure")
		}
	}
	if g.m.posts != 1 {
		t.Fatal("it argued with the administrator")
	}
	g.now = g.now.Add(holdSettled + time.Minute)
	g.run(Settled)
	if g.m.posts != 2 {
		t.Fatal("a manager restored from a backup would never get it again")
	}
}

func TestTheManagerMustProveWhoItIsAndNothingIsRedirected(t *testing.T) {
	g := newRig(t)
	g.days(-1, 89)
	ca := g.r.Config.ManagerCA
	g.r.Config.ManagerCA = "" // the system does not know the test server's CA
	g.run(TLSFailed)
	g.write("other.pem", pemOf("CERTIFICATE", newCA(t, nil).c.Raw), 0o644)
	g.r.Config.ManagerCA = g.p("other.pem")
	g.run(TLSFailed)
	g.r.Config.ManagerCA = ca
	g.r.Config.ManagerURL = strings.Replace(g.m.URL, "127.0.0.1", "localhost", 1) // a name its certificate does not carry
	g.run(TLSFailed)
	g.r.Config.ManagerURL = g.m.URL
	if g.m.gets+g.m.posts+g.m.reports != 0 {
		t.Fatal("the token went to a server that was not verified")
	}
	stolen := ""
	thief := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { stolen = r.Header.Get("Authorization") }))
	defer thief.Close()
	g.m.answer = []func(http.ResponseWriter){say(302, "x", "Location", thief.URL)}
	g.run("http_302")
	if stolen != "" {
		t.Fatal("the token followed a redirect")
	}
	t.Setenv("HTTPS_PROXY", thief.URL)
	g.run(Imported)
	g.m.answer = []func(http.ResponseWriter){func(w http.ResponseWriter) { _, _ = io.WriteString(w, "<html>"+token) }}
	g.run(BadAnswer)
}

func TestAWrongTokenIsNotTriedTwiceInOneRun(t *testing.T) {
	g := newRig(t)
	g.days(-1, 89)
	g.write("token", []byte("another-token-0123456789\n"), 0o600)
	if st := g.run(Unauthorized); st.Attempts != 1 || g.m.posts != 0 {
		t.Fatalf("%+v", st)
	}
	g.write("token", []byte(token), 0o640)
	g.run(BadToken)
	g.write("token", []byte("short"), 0o600)
	g.run(BadToken)
	g.write("token", []byte(token), 0o600)
	g.m.answer = []func(http.ResponseWriter){say(403, NetRefused)}
	g.run(NetRefused)
}

func TestNothingSecretIsEverWrittenDown(t *testing.T) {
	g := newRig(t)
	g.days(-1, 89)
	key, _ := os.ReadFile(g.p("privkey.pem"))
	cert, _ := os.ReadFile(g.p("fullchain.pem"))
	echo := func(w http.ResponseWriter) { // a manager gone mad echoes the request
		w.WriteHeader(422)
		b, _ := json.Marshal(map[string]any{"detail": string(key) + token})
		_, _ = w.Write(b)
	}
	g.m.answer = []func(http.ResponseWriter){nil, echo}
	g.run(Refused + "http_422")
	g.now = g.now.Add(2 * holdRefused)
	g.run(Imported)
	g.write("token", []byte("tok en"+token), 0o600)
	g.run(BadToken)
	state, _ := os.ReadFile(g.p("status.json"))
	rep, _ := json.Marshal(g.m.last)
	secret := strings.Split(string(key), "\n")[1]
	pub := strings.Split(string(cert), "\n")[1]
	for where, s := range map[string]string{"log": g.log.String(), "state": string(state), "report": string(rep)} {
		if strings.Contains(s, secret) || strings.Contains(s, token) || strings.Contains(s, pub) || strings.Contains(s, "PRIVATE") {
			t.Fatalf("the %s holds a secret:\n%s", where, s)
		}
	}
}

func TestConfiguration(t *testing.T) {
	good := `{"manager_url":"https://aa.test:9443/","source_id":3,"certificate":"/a/fullchain.pem","private_key":"/a/privkey.pem"}`
	f := filepath.Join(t.TempDir(), "c.json")
	load := func(s string) (Config, error) {
		_ = os.WriteFile(f, []byte(s), 0o600)
		return Load(f)
	}
	c, err := load(good)
	if err != nil || c.IntervalMin != 15 || c.ManagerURL != "https://aa.test:9443" || c.TokenFile != TokenFile {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range [][2]string{{"https://aa", "http://aa"}, {"https://aa", "https://u:p@aa"}, {":9443/", "/x"}, {"/a/privkey.pem", "privkey.pem"}, {"/a/privkey.pem", "/a/fullchain.pem"},
		{"/a/privkey.pem", "/a/../b"}, {`"source_id":3`, `"source_id":0`}, {`"source_id":3`, `"source_id":3,"interval_minutes":2000`}, {`"source_id":3`, `"source_id":3,"insecure":true`},
		{`"source_id":3`, `"source_id":3,"attempts":99`}} {
		if _, err := load(strings.Replace(good, bad[0], bad[1], 1)); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestSetupHasItsOwnUnitsAndLeavesEverythingElseAlone(t *testing.T) {
	root := t.TempDir()
	var calls []string
	active := false
	_ = os.MkdirAll(filepath.Join(root, "usr/lib/systemd"), 0o755)
	_ = os.WriteFile(filepath.Join(root, proxyd), nil, 0o755)
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"), 0o644)
	s := Setup{Root: root, Version: minSystemd, Account: accounts(root, &calls), Systemctl: func(a ...string) error {
		calls = append(calls, strings.Join(a, " "))
		if a[0] == "is-active" && !active {
			return os.ErrNotExist
		}
		return nil
	}}
	// an existing synchronisation on the same host
	others := map[string]string{"etc/systemd/system/fournine-cert-sync.service": "[Service]\nExecStart=/opt/fournine-cert-sync/run\n", "etc/systemd/system/fournine-cert-sync.timer": "[Timer]\nOnUnitActiveSec=15min\n",
		"opt/fournine-cert-sync/servers.conf": "a\nb\n"}
	for p, b := range others {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		_ = os.WriteFile(filepath.Join(root, p), []byte(b), 0o644)
	}
	same := func() {
		t.Helper()
		for p, b := range others {
			if got, _ := os.ReadFile(filepath.Join(root, p)); string(got) != b {
				t.Fatalf("%s was changed", p)
			}
		}
	}
	c := Config{ManagerURL: "https://aa.test", ManagerAddr: "192.0.2.7", SourceID: 1, Certificate: "/x/fullchain.pem", PrivateKey: "/x/privkey.pem"}
	if err := s.Apply(c); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(calls, "|"), "enable") || strings.Contains(strings.Join(calls, "|"), "start") {
		t.Fatalf("setup started something: %v", calls)
	}
	read := func(p string) string { b, _ := os.ReadFile(filepath.Join(root, p)); return string(b) }
	if !strings.Contains(read("etc/systemd/system/"+Name+".timer"), "OnUnitActiveSec=15min") {
		t.Fatal(read("etc/systemd/system/" + Name + ".timer"))
	}
	svc := read("etc/systemd/system/" + Name + ".service")
	for _, want := range []string{"User=" + User + "\n", "CapabilityBoundingSet=\n", "ProtectSystem=strict", "ExecStart=" + BinaryPath + " run --service\n"} {
		if !strings.Contains(svc, want) {
			t.Fatalf("no %s", want)
		}
	}
	active, c.IntervalMin = true, 60
	if err := s.Apply(c); err != nil || !strings.Contains(read("etc/systemd/system/"+Name+".timer"), "OnUnitActiveSec=60min") || calls[len(calls)-1] != "restart "+Name+".timer" {
		t.Fatalf("%v %v", err, calls)
	}
	same()
	if err := s.Remove(true); err != nil || read("etc/systemd/system/"+Name+".service") != "" || read("etc/"+Name+"/config.json") != "" {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(calls, "|"), "disable --now "+Name+".timer|stop "+Name+".service") {
		t.Fatalf("a run that is going on was not stopped before the unit went away: %v", calls)
	}
	same()
	// a unit of that name somebody else wrote
	p := filepath.Join(root, "etc/systemd/system/"+Name+".timer")
	_ = os.WriteFile(p, []byte("[Timer]\n"), 0o644)
	if s.Apply(c) == nil || s.Remove(false) == nil || read("etc/systemd/system/"+Name+".timer") != "[Timer]\n" || read("etc/systemd/system/"+Name+".service") != "" {
		t.Fatal("it took over a unit it did not write")
	}
}

func TestCheckSendsNothingPrivate(t *testing.T) {
	g := newRig(t)
	g.days(-1, 44)
	out, err := g.r.Check(context.Background())
	if err != nil || out.Lifetime != 45 || out.Manager != "answers" || out.Held || g.m.posts+g.m.reports != 0 {
		t.Fatalf("%+v %v", out, err)
	}
	g.run(Imported)
	if out, _ := g.r.Check(context.Background()); !out.Held {
		t.Fatal("not recognised")
	}
	g.write("token", []byte("another-token-0123456789\n"), 0o600)
	if _, err := g.r.Check(context.Background()); err == nil {
		t.Fatal("a wrong token passed the check")
	}
}
