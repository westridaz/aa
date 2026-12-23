package aghtrust

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/dotident"
	"adguard-admin/agent/internal/execx"
)

func newCA(t *testing.T) *x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	c := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "synthetic"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(999 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, PermittedDNSDomainsCritical: true,
		PermittedDNSDomains: []string{"unbound.fournine.ltd"}, ExcludedIPRanges: []*net.IPNet{dotident.IPv4Any, dotident.IPv6Any}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := x509.ParseCertificate(der)
	return p
}

// host is a machine whose "systemd" gives a restarted AdGuard Home the environment of its drop-in, as the real one does.
type host struct {
	e         *Env
	root      string
	restarts  int
	extra     string // environment the operator gave the unit
	failStart map[int]bool
	downAfter map[int]bool // plain DNS is down after the Nth restart
	native    bool
	uses      bool
	allowed   bool
	resolves  bool
	ca        *x509.Certificate
}

func newHost(t *testing.T) *host {
	h := &host{root: t.TempDir(), native: true, allowed: true, resolves: true, ca: newCA(t), failStart: map[int]bool{}, downAfter: map[int]bool{}}
	h.e = &Env{Root: h.root, Unit: "AdGuardHome", StatePath: filepath.Join(h.root, "state", "trust.json"), Tries: 2, Sleep: func(time.Duration) {},
		Native: func() (bool, string) { return h.native, "runs in a container" }, CA: func() *x509.Certificate { return h.ca },
		Allowed: func() bool { return h.allowed }, UsesDoT: func() (bool, error) { return h.uses, nil },
		PlainDNS: func(context.Context) (bool, error) {
			if h.downAfter[h.restarts] {
				return false, errors.New("no answer")
			}
			return h.resolves, nil
		}}
	h.e.Run = &execx.Fake{Handler: func(name string, a []string) execx.Result {
		switch {
		case a[0] == "show":
			return execx.Result{Stdout: "42\n"}
		case a[0] == "restart":
			h.restarts++
			h.start(t)
			if h.failStart[h.restarts] {
				return execx.Result{Err: errors.New("failed")}
			}
		}
		return execx.Result{}
	}}
	h.start(t)
	return h
}

func (h *host) start(t *testing.T) {
	env := "PATH=/usr/bin\x00" + h.extra
	if b, err := os.ReadFile(filepath.Join(h.root, h.e.dropIn())); err == nil {
		if m := regexp.MustCompile(`Environment="([^"]+)"`).FindSubmatch(b); m != nil {
			env += string(m[1]) + "\x00"
		}
	}
	h.write(t, "/proc/42/environ", env)
}

func (h *host) write(t *testing.T, p, s string) {
	t.Helper()
	p = filepath.Join(h.root, p)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (h *host) do(t *testing.T, action string) (Last, error) {
	t.Helper()
	p, err := h.e.Preview(context.Background(), action)
	if err != nil {
		t.Fatal(err)
	}
	return h.e.Apply(context.Background(), action, p.Hash)
}

func (h *host) setting() string {
	b, _ := os.ReadFile(filepath.Join(h.root, h.e.dropIn()))
	return string(b)
}

func TestTrustIsGivenToAdGuardHomeOnlyAndKeepsItsNormalRoots(t *testing.T) {
	h := newHost(t)
	p, err := h.e.Preview(context.Background(), "install")
	if err != nil || len(p.Refusals) != 0 || !p.Restart || p.Namespace != "unbound.fournine.ltd" || h.restarts != 0 || h.setting() != "" {
		t.Fatalf("%+v %v", p, err)
	}
	l, err := h.e.Apply(context.Background(), "install", p.Hash)
	if err != nil || l.Outcome != Done || h.restarts != 1 {
		t.Fatalf("%+v %v restarts %d", l, err, h.restarts)
	}
	if !strings.Contains(h.setting(), "SSL_CERT_DIR=/etc/ssl/certs:/etc/pki/tls/certs:"+Dir+"/ca-") || strings.Contains(h.setting(), "SSL_CERT_FILE") {
		t.Fatal(h.setting())
	}
	if _, err := os.Stat(filepath.Join(h.root, "/etc/ssl")); err == nil {
		t.Fatal("the machine's own trust store was touched")
	}
	st := h.e.Status(context.Background())
	if !st.Supported || !st.Installed || !st.Active || !st.PlainDNS || st.Last == nil || st.Last.Outcome != Done {
		t.Fatalf("%+v", st)
	}
	if p, _ := h.e.Preview(context.Background(), "install"); len(p.Refusals) == 0 {
		t.Fatal("a second, needless restart was offered")
	}
	if l, err := h.do(t, "remove"); err != nil || l.Outcome != Done || h.setting() != "" {
		t.Fatalf("%+v %v", l, err)
	}
	if _, err := os.Stat(filepath.Join(h.root, Dir)); err == nil {
		t.Fatal("the CA stayed behind")
	}
}

func TestAnApprovalHoldsOnlyForWhatWasPreviewed(t *testing.T) {
	h := newHost(t)
	p, _ := h.e.Preview(context.Background(), "install")
	h.ca = newCA(t)
	if _, err := h.e.Apply(context.Background(), "install", p.Hash); err == nil || h.restarts != 0 || h.setting() != "" {
		t.Fatalf("another CA went in on an old approval: %v", err)
	}
	if _, err := h.e.Apply(context.Background(), "install", ""); err == nil {
		t.Fatal("applied without an approval")
	}
}

func TestRefusalsChangeNothing(t *testing.T) {
	for what, set := range map[string]func(*host){
		"a container":                func(h *host) { h.native = false },
		"no grant":                   func(h *host) { h.allowed = false },
		"no certificate yet":         func(h *host) { h.ca = nil },
		"an unlimited CA":            func(h *host) { c := *h.ca; c.PermittedDNSDomains = nil; h.ca = &c },
		"operator's SSL_CERT_DIR":    func(h *host) { h.extra = "SSL_CERT_DIR=/srv/ca\x00"; h.start(t) },
		"operator's SSL_CERT_FILE":   func(h *host) { h.extra = "SSL_CERT_FILE=/srv/ca.pem\x00"; h.start(t) },
		"an exclusive root dir":      func(h *host) { h.write(t, "/opt/etc/ssl/certs/x.pem", "x") },
		"someone else's setting":     func(h *host) { h.write(t, h.e.dropIn(), "[Service]\n") },
		"plain DNS already not good": func(h *host) { h.downAfter[0] = true },
	} {
		h := newHost(t)
		set(h)
		before := h.setting()
		if _, err := h.do(t, "install"); err == nil || h.restarts != 0 || h.setting() != before {
			t.Errorf("%s: %v, restarts %d", what, err, h.restarts)
		}
	}
	h := newHost(t)
	if _, err := h.do(t, "remove"); err == nil {
		t.Error("removed nothing")
	}
	if _, err := h.do(t, "install"); err != nil {
		t.Fatal(err)
	}
	h.uses = true
	if _, err := h.do(t, "remove"); err == nil || !strings.Contains(err.Error(), "still uses") || h.restarts != 1 {
		t.Errorf("trust removed while it is needed: %v", err)
	}
}

func TestAFailedChangeIsPutBackAndProved(t *testing.T) {
	for what, set := range map[string]func(*host){
		"it does not start":       func(h *host) { h.failStart[1] = true },
		"plain DNS does not come": func(h *host) { h.downAfter[1] = true },
		"it no longer resolves":   func(h *host) { h.e.PlainDNS = func(context.Context) (bool, error) { return h.restarts != 1, nil } },
		"it ignores the setting":  func(h *host) { h.extra = "" },
	} {
		h := newHost(t)
		set(h)
		if what == "it ignores the setting" {
			// the unit starts AdGuard Home without the drop-in's environment
			f := h.e.Run.(*execx.Fake)
			old := f.Handler
			f.Handler = func(n string, a []string) execx.Result {
				r := old(n, a)
				if a[0] == "restart" {
					h.write(t, "/proc/42/environ", "PATH=/usr/bin\x00")
				}
				return r
			}
		}
		l, err := h.do(t, "install")
		if err != nil || l.Outcome != RolledBack || l.Reason == "" || h.restarts != 2 || h.setting() != "" {
			t.Errorf("%s: %+v %v restarts %d %q", what, l, err, h.restarts, h.setting())
		}
	}
	// the way back fails too: say so
	h := newHost(t)
	h.downAfter[1], h.downAfter[2] = true, true
	if l, _ := h.do(t, "install"); l.Outcome != Unproven || !strings.Contains(l.Reason, "not proved") {
		t.Fatalf("%+v", l)
	}
	if st := h.e.Status(context.Background()); st.Last.Outcome != Unproven || st.PlainDNS {
		t.Fatalf("%+v", st)
	}
	// a failed removal keeps the trust
	h = newHost(t)
	if _, err := h.do(t, "install"); err != nil {
		t.Fatal(err)
	}
	was := h.setting()
	h.downAfter[2] = true
	if l, _ := h.do(t, "remove"); l.Outcome != RolledBack || h.setting() != was || !h.e.Status(context.Background()).Active {
		t.Fatalf("%+v", l)
	}
}

func TestAnInterruptedChangeIsPutBackAtStart(t *testing.T) {
	h := newHost(t)
	p, _ := h.e.Preview(context.Background(), "install")
	if err := h.e.save(journal{Open: true, Action: "install", Resolve: true, NewDir: caDir(p.CAFingerprint)}); err != nil {
		t.Fatal(err)
	}
	h.write(t, h.e.dropIn(), p.After) // the agent died between the setting and the restart
	if _, err := h.e.Apply(context.Background(), "install", p.Hash); err == nil {
		t.Fatal("a new change began before the old one was settled")
	}
	h.e.Recover(context.Background())
	if h.setting() != "" || h.restarts != 1 {
		t.Fatalf("restarts %d %q", h.restarts, h.setting())
	}
	if l := h.e.Status(context.Background()).Last; l == nil || l.Outcome != RolledBack {
		t.Fatalf("%+v", l)
	}
	h.e.Recover(context.Background())
	if h.restarts != 1 {
		t.Fatal("a settled change was put back again")
	}
}

func TestADamagedCAFileIsNotTrust(t *testing.T) {
	h := newHost(t)
	if _, err := h.do(t, "install"); err != nil {
		t.Fatal(err)
	}
	fp := h.e.TrustedCA()
	h.write(t, fmt.Sprintf("%s/ca-%s/ca.pem", Dir, fp[:16]), "damaged")
	if st := h.e.Status(context.Background()); st.Installed || st.Active || st.CAFingerprint != "" {
		t.Fatalf("%+v", st)
	}
}
