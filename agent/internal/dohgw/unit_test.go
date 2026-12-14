package dohgw

import (
	"crypto/x509"
	"os"
	"strings"
	"testing"
	"time"
)

func TestValidateQueryAcceptsOrdinaryQueries(t *testing.T) {
	q, _ := BuildQuery(0xABCD, "www.example.test", 28)
	if id, err := ValidateQuery(q); err != nil || id != 0xABCD {
		t.Fatalf("%d %v", id, err)
	}
	root, _ := BuildQuery(1, "", 2)
	if _, err := ValidateQuery(root); err != nil {
		t.Fatal(err)
	}
	// EDNS0 OPT record: root name, type 41, class (udp size), ttl, rdlen 0.
	edns := append(append([]byte{}, q...), 0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0)
	edns[11] = 1
	if _, err := ValidateQuery(edns); err != nil {
		t.Fatalf("EDNS: %v", err)
	}
}

func TestValidateQueryRefusals(t *testing.T) {
	q, _ := BuildQuery(1, "example.test", 1)
	for name, m := range map[string][]byte{
		"nil": nil, "header only": q[:12], "no qtype": q[:len(q)-3],
		"ad count too high":  func() []byte { b := append([]byte{}, q...); b[11] = 3; return b }(),
		"missing additional": func() []byte { b := append([]byte{}, q...); b[11] = 1; return b }(),
		"huge":               make([]byte, MaxMessage+1),
		"reserved label":     append(append([]byte{}, q[:12]...), 0x80, 0, 0, 1, 0, 1),
	} {
		if _, err := ValidateQuery(m); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestValidateResponse(t *testing.T) {
	q, _ := BuildQuery(0x4242, "example.test", 1)
	r := append([]byte{}, q...)
	r[2] |= 0x80
	if err := ValidateResponse(r, 0x4242); err != nil {
		t.Fatal(err)
	}
	if ValidateResponse(r, 1) == nil || ValidateResponse(q, 0x4242) == nil || ValidateResponse(r[:5], 0x4242) == nil {
		t.Fatal("an invalid response was accepted")
	}
}

func goodConfig() Config {
	return Config{Listen: []string{"192.0.2.53:443", "[2001:db8::53]:443", "192.0.2.11:443"}, TLSName: "dns.example.test",
		CertFile: "/c", KeyFile: "/k", Upstream: "http://127.0.0.1:3000", AdminPorts: []int{3000, 80}}
}

func TestConfigValidation(t *testing.T) {
	if _, err := goodConfig().Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Config){
		"wildcard v4":               func(c *Config) { c.Listen = []string{"0.0.0.0:443"} },
		"wildcard v6":               func(c *Config) { c.Listen = []string{"[::]:443"} },
		"loopback listen":           func(c *Config) { c.Listen = []string{"127.0.0.1:443"} },
		"no port":                   func(c *Config) { c.Listen = []string{"192.0.2.53"} },
		"port zero":                 func(c *Config) { c.Listen = []string{"192.0.2.53:0"} },
		"duplicate":                 func(c *Config) { c.Listen = []string{"192.0.2.53:443", "192.0.2.53:443"} },
		"no listeners":              func(c *Config) { c.Listen = nil },
		"hostname listen":           func(c *Config) { c.Listen = []string{"dns.example.test:443"} },
		"ip as name":                func(c *Config) { c.TLSName = "192.0.2.1" },
		"wildcard name":             func(c *Config) { c.TLSName = "*.example.test" },
		"empty name":                func(c *Config) { c.TLSName = "" },
		"no cert":                   func(c *Config) { c.CertFile = "" },
		"newline in path":           func(c *Config) { c.KeyFile = "/k\nx" },
		"remote upstream":           func(c *Config) { c.Upstream = "http://192.0.2.9:3000" },
		"https upstream":            func(c *Config) { c.Upstream = "https://127.0.0.1:3000" },
		"name upstream":             func(c *Config) { c.Upstream = "http://localhost:3000" },
		"upstream path":             func(c *Config) { c.Upstream = "http://127.0.0.1:3000/control" },
		"upstream creds":            func(c *Config) { c.Upstream = "http://a:b@127.0.0.1:3000" },
		"upstream no port":          func(c *Config) { c.Upstream = "http://127.0.0.1" },
		"no admin ports":            func(c *Config) { c.AdminPorts = nil },
		"admin port is listen port": func(c *Config) { c.AdminPorts = []int{443} },
		"admin port range":          func(c *Config) { c.AdminPorts = []int{70000} },
		"limit too high":            func(c *Config) { c.Limits.MaxConns = 1 << 30 },
		"per ip > total":            func(c *Config) { c.Limits = Limits{MaxConns: 4, MaxConnsPerIP: 8} },
	}
	for name, mut := range cases {
		c := goodConfig()
		mut(&c)
		if _, err := c.Validate(); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, err := ParseConfig([]byte(`{"listen":["192.0.2.53:443"],"unknown":1}`)); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Fatalf("unknown fields must be refused: %v", err)
	}
	p, _ := goodConfig().Validate()
	if p.Lim.MaxHeaderBytes != 8192 || p.Lim.MaxStreams != 32 || p.Lim.MaxConnsPerIP != 64 {
		t.Fatalf("defaults %+v", p.Lim)
	}
}

func TestCertificateValidation(t *testing.T) {
	pki := newPKI(t)
	now := time.Now()
	good, _ := os.ReadFile(pki.certFile)
	key, _ := os.ReadFile(pki.keyFile)
	if _, _, err := ValidateKeyPair(good, key, testName, now, pki.caPool); err != nil {
		t.Fatal(err)
	}
	type tc struct {
		name, reason string
		do           func() ([]byte, []byte, string, time.Time, *x509.CertPool)
	}
	other, otherKey := issue(t, pki.caCert, pki.caKey, []string{"other.example.test"}, now.Add(-time.Hour), now.Add(time.Hour))
	expired, expiredKey := issue(t, pki.caCert, pki.caKey, []string{testName}, now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	future, futureKey := issue(t, pki.caCert, pki.caKey, []string{testName}, now.Add(24*time.Hour), now.Add(48*time.Hour))
	rogueCA, rogueKey := newCA(t)
	rogue, rogueLeafKey := issue(t, rogueCA, rogueKey, []string{testName}, now.Add(-time.Hour), now.Add(time.Hour))
	for _, c := range []tc{
		{"name mismatch", "name_mismatch", func() ([]byte, []byte, string, time.Time, *x509.CertPool) {
			return other, otherKey, testName, now, pki.caPool
		}},
		{"expired", "expired", func() ([]byte, []byte, string, time.Time, *x509.CertPool) {
			return expired, expiredKey, testName, now, pki.caPool
		}},
		{"not yet valid", "not_yet_valid", func() ([]byte, []byte, string, time.Time, *x509.CertPool) {
			return future, futureKey, testName, now, pki.caPool
		}},
		{"key mismatch", "key_mismatch", func() ([]byte, []byte, string, time.Time, *x509.CertPool) {
			return good, otherKey, testName, now, pki.caPool
		}},
		{"untrusted chain", "untrusted_chain", func() ([]byte, []byte, string, time.Time, *x509.CertPool) {
			return rogue, rogueLeafKey, testName, now, pki.caPool
		}},
		{"expires later in the run", "expired", func() ([]byte, []byte, string, time.Time, *x509.CertPool) {
			return good, key, testName, now.Add(72 * time.Hour), pki.caPool
		}},
		{"garbage", "key_mismatch", func() ([]byte, []byte, string, time.Time, *x509.CertPool) {
			return []byte("x"), []byte("y"), testName, now, pki.caPool
		}},
	} {
		certPEM, keyPEM, name, at, roots := c.do()
		_, reason, err := ValidateKeyPair(certPEM, keyPEM, name, at, roots)
		if err == nil || reason != c.reason {
			t.Fatalf("%s: reason %q err %v", c.name, reason, err)
		}
		if strings.Contains(err.Error(), "BEGIN") || strings.Contains(err.Error(), pki.keyFile) {
			t.Fatalf("%s: the error leaks key material or paths", c.name)
		}
	}
	// A real chain with an intermediate verifies; the system store (no roots given) rejects a test CA.
	if _, reason, err := ValidateKeyPair(good, key, testName, now, nil); err == nil || reason != "untrusted_chain" {
		t.Fatalf("a test CA must not be trusted by the system store: %q %v", reason, err)
	}
}

func TestFileCertsReportsAndNeverFallsBack(t *testing.T) {
	pki := newPKI(t)
	f, err := LoadFileCerts(pki.certFile+".missing", pki.keyFile, testName, time.Now(), pki.caPool)
	if err == nil {
		t.Fatal("a missing file loaded")
	}
	if st := f.Check(time.Now()); st.Loaded || st.Reason != "unreadable" {
		t.Fatalf("%+v", st)
	}
	if _, err := f.GetCertificate(nil); err == nil {
		t.Fatal("there must be no fallback certificate")
	}
	if f.Leaf() != nil {
		t.Fatal("leaf without a certificate")
	}
	ok, err := LoadFileCerts(pki.certFile, pki.keyFile, testName, time.Now(), pki.caPool)
	if err != nil || !ok.Check(time.Now()).Loaded {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", t.TempDir()) // no copy there: the configured path is used
	if got := resolveCredential("/etc/x/fullchain.pem"); got != "/etc/x/fullchain.pem" {
		t.Fatal(got)
	}
	dir := t.TempDir()
	_ = os.WriteFile(dir+"/fullchain.pem", []byte("x"), 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	if got := resolveCredential("/etc/x/fullchain.pem"); got != dir+"/fullchain.pem" {
		t.Fatal(got)
	}
}

func TestCleanTargetTable(t *testing.T) {
	for target, want := range map[string]int{
		"/dns-query": 0, "/dns-query?dns=AAAA": 0, "/": 404, "/x": 404, "/dns-query/": 404,
		"": 400, "dns-query": 400, "*": 400, "/dns-query?": 400, "/a b": 400, "/dns-query\x00": 400, "/é": 400,
		"/%41": 400, "//": 400, "/a/../b": 400, "/a;b": 400, "/a\\b": 400, "/a#b": 400,
	} {
		if _, code := cleanTarget(target); code != want {
			t.Fatalf("%q: %d, want %d", target, code, want)
		}
	}
}
