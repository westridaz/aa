package certdeliver

// R6.4.3 delivery tests. Every certificate is synthetic and made here; the services are real TLS listeners in this process that read
// the store's live link the way AdGuard Home does. No host file outside the test directory is touched.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/dnsprobe"
	"adguard-admin/agent/internal/dohgw"
)

const tlsName = "dns.test.invalid"

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func serial() *big.Int { n, _ := rand.Int(rand.Reader, big.NewInt(1<<62)); return n }

func makeCA(parent *authority, key *ecdsa.PrivateKey, cn string) *authority {
	if key == nil {
		key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-72 * time.Hour),
		NotAfter: time.Now().Add(9000 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	pc, pk := tpl, key
	if parent != nil {
		pc, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, pc, &key.PublicKey, pk)
	if err != nil {
		panic(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &authority{c, key, pool}
}

type pair struct{ cert, key []byte }

// issue makes a leaf from inter; days is its remaining life.
func issue(inter *authority, days int, names ...string) (pair, []byte, *ecdsa.PrivateKey) {
	if len(names) == 0 {
		names = []string{"*.test.invalid"}
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Duration(days) * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, inter.cert, &k.PublicKey, inter.key)
	return assemble(der, k, inter), der, k
}

func assemble(leaf []byte, k *ecdsa.PrivateKey, inter *authority) pair {
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	c := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})
	c = append(c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.cert.Raw})...)
	return pair{c, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})}
}

// service is a DoT server that reads the store's live pair by path for each new connection, like AdGuard Home after its own reload.
// broken makes it keep serving what it had (a reload that never happens).
type service struct {
	store  *certstore.Store
	broken atomic.Bool
	dead   atomic.Bool
	mu     sync.Mutex
	last   *tls.Certificate
	conns  atomic.Int64
}

func (s *service) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last != nil && s.broken.Load() {
		return s.last, nil
	}
	c, err := tls.LoadX509KeyPair(s.store.LiveCertPath(), s.store.LiveKeyPath())
	if err != nil {
		return nil, err
	}
	s.last = &c
	return &c, nil
}

func (s *service) listen(t *testing.T, network, addr string) string {
	t.Helper()
	l, err := tls.Listen(network, addr, &tls.Config{GetCertificate: s.get})
	if err != nil {
		return ""
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if s.dead.Load() {
					return
				}
				s.conns.Add(1)
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				var n [2]byte
				if _, err := io.ReadFull(c, n[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(n[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				q[2] |= 0x80 // an answer to exactly this question
				_, _ = c.Write(append(n[:], q...))
			}()
		}
	}()
	return l.Addr().String()
}

type rig struct {
	t       *testing.T
	root    *authority
	inter   *authority
	e       *Engine
	svc     *service
	logs    *syncBuf
	ok      atomic.Bool
	plainUp atomic.Bool
	dir     atomic.Bool
	extra   []Target
	noSvc   bool
	addrs   [2]string
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	r := &rig{t: t, root: makeCA(nil, nil, "synthetic root"), logs: &syncBuf{}}
	r.inter = makeCA(r.root, nil, "synthetic intermediate")
	st := &certstore.Store{Dir: filepath.Join(dir, "certs")}
	r.svc = &service{store: st}
	r.addrs = [2]string{r.svc.listen(t, "tcp4", "127.0.0.1:0"), r.svc.listen(t, "tcp6", "[::1]:0")}
	r.ok.Store(true)
	r.plainUp.Store(true)
	r.e = r.engine(dir, st)
	t.Cleanup(func() { r.e.Wait() })
	return r
}

func (r *rig) engine(dir string, st *certstore.Store) *Engine {
	return &Engine{Store: st, StatePath: filepath.Join(dir, "delivery.json"), Logger: log.New(r.logs, "", 0), Roots: r.root.pool,
		Allowed: r.ok.Load, Director: r.dir.Load, Poll: 20 * time.Millisecond,
		Plain: func(string) error {
			if r.plainUp.Load() {
				return nil
			}
			return errors.New("no answer")
		},
		Targets: func() []Target {
			if r.noSvc {
				return r.extra
			}
			return append([]Target{{dnsprobe.DoT, "ipv4", r.addrs[0], tlsName}, {dnsprobe.DoT, "ipv6", r.addrs[1], tlsName}, {"dns", "ipv4", "127.0.0.1:1", ""}}, r.extra...)
		},
		Mirror: &Mirror{CertPath: filepath.Join(dir, "etc", "fullchain.pem"), KeyPath: filepath.Join(dir, "etc", "privkey.pem")}}
}

func (r *rig) request(p pair, gen int) Request {
	r.t.Helper()
	i, err := certstore.Structural(p.cert, p.key)
	if err != nil {
		r.t.Fatal(err)
	}
	return Request{DeliveryID: "0123456789abcdef", Generation: gen, TLSName: tlsName, LeafFingerprint: i.Fingerprint, ChainFingerprint: i.ChainFP,
		CertificatePEM: string(p.cert), PrivateKeyPEM: string(p.key), VerifySeconds: 5}
}

func (r *rig) deliver(q Request) Status {
	r.t.Helper()
	if _, ref := r.e.Submit(q); ref != nil {
		r.t.Fatalf("refused: %v", ref)
	}
	r.e.Wait()
	return r.e.Status()
}

func (r *rig) refused(q Request, code int, reason string) {
	r.t.Helper()
	before, _ := r.e.Store.Live()
	_, ref := r.e.Submit(q)
	r.e.Wait()
	if ref == nil || ref.Reason != reason || ref.Code != code {
		r.t.Fatalf("got %+v, want %d %s", ref, code, reason)
	}
	after, _ := r.e.Store.Live()
	if (before == nil) != (after == nil) || (before != nil && before.Name != after.Name) {
		r.t.Fatal("a refused delivery changed what is live")
	}
}

func served(st Status, proto, fam string) string {
	for _, c := range st.Checks {
		if c.Protocol == proto && c.Family == fam {
			return c.Result
		}
	}
	return "absent"
}

func TestADeliveryIsVerifiedByWhatTheServiceServesOverIPv4AndIPv6(t *testing.T) {
	r := newRig(t)
	p1, _, _ := issue(r.inter, 60)
	st := r.deliver(r.request(p1, 1))
	want6 := "served"
	if r.addrs[1] == "" {
		if os.Getenv("AA_REQUIRE_IPV6") != "" {
			t.Fatal("this runner has no IPv6 loopback, so IPv6 verification was not exercised")
		}
		want6 = "not_present"
	}
	if st.Phase != PhaseVerified || served(st, "dot", "ipv4") != "served" || served(st, "dot", "ipv6") != want6 || served(st, "dns", "ipv4") != "answers" {
		t.Fatalf("%+v", st)
	}
	if !st.Live.Managed || st.Live.LeafFingerprint != st.LeafFingerprint || r.svc.conns.Load() == 0 {
		t.Fatalf("live %+v", st.Live)
	}
	p2, _, _ := issue(r.inter, 90)
	if st = r.deliver(r.request(p2, 2)); st.Phase != PhaseVerified || st.Generation != 2 {
		t.Fatalf("renewal: %+v", st)
	}
}

func TestARenewalThatIsNotServedIsRolledBackAndTheReturnIsProven(t *testing.T) {
	r := newRig(t)
	p1, _, _ := issue(r.inter, 60)
	first := r.deliver(r.request(p1, 1))
	r.svc.broken.Store(true) // the service never picks up the new files
	p2, _, _ := issue(r.inter, 90)
	q := r.request(p2, 2)
	st := r.deliver(q)
	if st.Phase != PhaseRolledBack || st.Reason != ReasonNotServed || served(st, "dot", "ipv4") != "other_certificate" || st.RollbackProven == nil || !*st.RollbackProven {
		t.Fatalf("%+v", st)
	}
	if st.Live.LeafFingerprint != first.LeafFingerprint {
		t.Fatal("the last known good is not live")
	}
	if n := len(r.e.Store.Generations()); n != 1 {
		t.Fatalf("the failed generation was kept: %d", n)
	}
	// the receiver cannot bring the failed certificate back while a good one is live, and can when nothing usable is
	if !r.e.RefuseReceiver(q.LeafFingerprint, true) || r.e.RefuseReceiver(q.LeafFingerprint, false) {
		t.Fatal("the failed leaf is not held back correctly")
	}
	// an explicit new attempt that works clears that
	r.svc.broken.Store(false)
	if st = r.deliver(q); st.Phase != PhaseVerified || r.e.RefuseReceiver(q.LeafFingerprint, true) {
		t.Fatalf("retry: %+v", st)
	}
}

// A service that reads its files only when told to, which is how AdGuard Home behaves with a switched link.
func TestTheServiceIsToldAfterTheSwitchAndAfterTheReturn(t *testing.T) {
	r := newRig(t)
	p1, _, _ := issue(r.inter, 60)
	r.deliver(r.request(p1, 1))
	r.svc.broken.Store(true) // nothing is read without a signal from here on
	n := 0
	r.e.Reload = func() {
		n++
		r.svc.broken.Store(false)
		_, _ = r.svc.get(nil)
		r.svc.broken.Store(true)
	}
	p2, _, _ := issue(r.inter, 90)
	if st := r.deliver(r.request(p2, 2)); st.Phase != PhaseVerified || n != 1 {
		t.Fatalf("%+v after %d signals", st, n)
	}
	p3, _, _ := issue(r.inter, 120)
	r.e.ReadableBy = func(string, string) string { return "readable" } // refused for another reason, after it was served
	if st := r.deliver(r.request(p3, 3)); st.Phase != PhaseRolledBack || !*st.RollbackProven || n != 3 {
		t.Fatalf("%+v after %d signals", st, n)
	}
}

func TestARollbackThatCannotBeShownIsReportedAsUnproven(t *testing.T) {
	r := newRig(t)
	p1, _, _ := issue(r.inter, 60)
	r.deliver(r.request(p1, 1))
	// the service answers until the switch, then never again
	r.e.Probe = func(Target, time.Duration) (string, string, error) {
		if r.e.phase() == PhaseVerifying {
			return "", "", errors.New("down")
		}
		g, _ := r.e.Store.Live()
		return g.Info.Fingerprint, g.Info.ChainFP, nil
	}
	p2, _, _ := issue(r.inter, 90)
	st := r.deliver(r.request(p2, 2))
	if st.Phase != PhaseRolledBack || st.RollbackProven == nil || *st.RollbackProven || st.Live.LeafFingerprint != fpOf(p1) {
		t.Fatalf("%+v", st)
	}
}

func (e *Engine) phase() string { e.mu.Lock(); defer e.mu.Unlock(); return e.load().Status.Phase }

func TestPlainDNSThatStopsCausesARollbackButAnOldOutageIsNotBlamed(t *testing.T) {
	r := newRig(t)
	p1, _, _ := issue(r.inter, 60)
	r.plainUp.Store(false)
	if st := r.deliver(r.request(p1, 1)); st.Phase != PhaseVerified || served(st, "dns", "ipv4") != "was_not_answering_before" {
		t.Fatalf("%+v", st)
	}
	r.plainUp.Store(true)
	p2, _, _ := issue(r.inter, 90)
	n := 0
	r.e.Plain = func(string) error {
		if n++; n == 1 {
			return nil // before the switch
		}
		return errors.New("no answer")
	}
	if st := r.deliver(r.request(p2, 2)); st.Phase != PhaseRolledBack || st.Reason != ReasonPlainDNS || *st.RollbackProven {
		t.Fatalf("%+v", st)
	}
}

func TestWithoutAServiceTheCertificateIsStoredNotVerified(t *testing.T) {
	r := newRig(t)
	r.noSvc = true
	p, _, _ := issue(r.inter, 60)
	if st := r.deliver(r.request(p, 1)); st.Phase != PhaseStored || st.Live == nil || len(st.Checks) != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestEveryRefusalChangesNothing(t *testing.T) {
	r := newRig(t)
	good, _, _ := issue(r.inter, 60)
	r.deliver(r.request(good, 1))
	next, _, _ := issue(r.inter, 90)
	q := r.request(next, 2)

	r.ok.Store(false)
	r.refused(q, http.StatusForbidden, ReasonLocked)
	r.ok.Store(true)
	r.dir.Store(true)
	r.refused(q, http.StatusConflict, ReasonDirector)
	r.dir.Store(false)

	older, _, _ := issue(r.inter, 30)
	r.refused(r.request(older, 3), http.StatusConflict, ReasonOlder)

	x := q
	x.LeafFingerprint = strings.Repeat("0", 64)
	r.refused(x, http.StatusUnprocessableEntity, ReasonFingerprint)
	x = q
	x.ChainFingerprint = strings.Repeat("0", 64)
	r.refused(x, http.StatusUnprocessableEntity, ReasonFingerprint)

	x = q
	x.PrivateKeyPEM = string(good.key)
	r.refused(x, http.StatusUnprocessableEntity, certstore.ReasonKeyMismatch)
	other, _, _ := issue(r.inter, 90, "*.other.invalid")
	r.refused(r.request(other, 2), http.StatusUnprocessableEntity, certstore.ReasonNameMismatch)
	stranger := makeCA(nil, nil, "stranger")
	bad, _, _ := issue(stranger, 90)
	r.refused(r.request(bad, 2), http.StatusUnprocessableEntity, certstore.ReasonUntrustedChain)

	for _, f := range []func(*Request){
		func(q *Request) { q.DeliveryID = "../x" }, func(q *Request) { q.Generation = 0 }, func(q *Request) { q.TLSName = "*.test.invalid" },
		func(q *Request) { q.VerifySeconds = 9999 }, func(q *Request) { q.Withdrawn = []string{"zz"} }, func(q *Request) { q.Withdrawn = []string{q.LeafFingerprint} },
		func(q *Request) { q.Mirror = &MirrorRequest{TakeoverFingerprint: "zz"} },
	} {
		x := q
		f(&x)
		r.refused(x, http.StatusBadRequest, ReasonBadRequest)
	}
	r.e.Store.Lock().Lock()
	r.refused(q, http.StatusConflict, ReasonBusy)
	r.e.Store.Lock().Unlock()
}

func TestAnApprovedRollbackGoesBackAndTheReceiverCannotUndoIt(t *testing.T) {
	r := newRig(t)
	p1, _, _ := issue(r.inter, 60)
	p2, _, _ := issue(r.inter, 90)
	r.deliver(r.request(p1, 1))
	two := r.request(p2, 2)
	r.deliver(two)
	back := r.request(p1, 1)
	r.refused(back, http.StatusConflict, ReasonOlder) // the same certificate without the approval
	back.AllowOlder, back.Withdrawn = true, []string{two.LeafFingerprint}
	if st := r.deliver(back); st.Phase != PhaseVerified || st.Live.LeafFingerprint != back.LeafFingerprint {
		t.Fatalf("%+v", st)
	}
	// the existing receiver still offers the newer, withdrawn certificate
	src := filepath.Join(t.TempDir(), "recv")
	_ = os.MkdirAll(src, 0o700)
	_ = os.WriteFile(filepath.Join(src, "c"), p2.cert, 0o644)
	_ = os.WriteFile(filepath.Join(src, "k"), p2.key, 0o600)
	y := &certstore.Syncer{Source: certstore.Source{CertPath: filepath.Join(src, "c"), KeyPath: filepath.Join(src, "k")}, Store: r.e.Store, Name: tlsName, Roots: r.root.pool, Refuse: r.e.RefuseReceiver}
	if res := y.Sync(); res.Outcome != certstore.Rejected || res.Reason != certstore.ReasonWithdrawn {
		t.Fatalf("%+v", res)
	}
	p3, _, _ := issue(r.inter, 120) // a later renewal through the receiver is still a valid fallback
	_ = os.WriteFile(filepath.Join(src, "c"), p3.cert, 0o644)
	_ = os.WriteFile(filepath.Join(src, "k"), p3.key, 0o600)
	if res := y.Sync(); res.Outcome != certstore.Promoted {
		t.Fatalf("%+v", res)
	}
	if g, _ := r.e.Store.Live(); g.Managed {
		t.Fatal("a receiver generation is marked as managed")
	}
}

func TestAChangedChainWithTheSameLeafIsANewGeneration(t *testing.T) {
	r := newRig(t)
	p, leaf, k := issue(r.inter, 60)
	first := r.deliver(r.request(p, 1))
	reissued := makeCA(r.root, r.inter.key, "synthetic intermediate")
	st := r.deliver(r.request(assemble(leaf, k, reissued), 2))
	if st.Phase != PhaseVerified || st.LeafFingerprint != first.LeafFingerprint || st.ChainFingerprint == first.ChainFingerprint || len(r.e.Store.Generations()) != 2 {
		t.Fatalf("%+v", st)
	}
	// and a service that keeps the old chain is noticed although the leaf is right
	r.svc.broken.Store(true)
	again := makeCA(r.root, r.inter.key, "synthetic intermediate")
	if st = r.deliver(r.request(assemble(leaf, k, again), 3)); st.Phase != PhaseRolledBack || served(st, "dot", "ipv4") != "other_certificate" {
		t.Fatalf("%+v", st)
	}
}

func TestARepeatedDeliveryIsIdempotentAndVerifiesAgain(t *testing.T) {
	r := newRig(t)
	p, _, _ := issue(r.inter, 60)
	q := r.request(p, 1)
	r.deliver(q)
	n := len(r.e.Store.Generations())
	if st := r.deliver(q); st.Phase != PhaseVerified || len(r.e.Store.Generations()) != n {
		t.Fatalf("%+v", st)
	}
	r.svc.dead.Store(true)
	if st := r.deliver(q); st.Phase != PhaseFailed || st.RollbackProven != nil || st.Live == nil {
		t.Fatalf("there is nothing to return to, and the certificate stays: %+v", st)
	}
}

func TestAFailedFirstCertificateLeavesNothingLive(t *testing.T) {
	r := newRig(t)
	r.svc.dead.Store(true)
	p, _, _ := issue(r.inter, 60)
	st := r.deliver(r.request(p, 1))
	if st.Phase != PhaseRolledBack || st.Live != nil || !*st.RollbackProven {
		t.Fatalf("%+v", st)
	}
	if err := r.e.Store.Open(); err != nil {
		t.Fatal(err)
	}
	if g, _ := r.e.Store.Live(); g != nil {
		t.Fatal("a repair brought the failed generation back")
	}
}

func TestManyFailedDeliveriesNeverPushOutTheLastKnownGood(t *testing.T) {
	r := newRig(t)
	p, _, _ := issue(r.inter, 60)
	first := r.deliver(r.request(p, 1))
	r.svc.broken.Store(true)
	r.e.Poll = 6 * time.Second // one look per phase
	for i := 0; i < 5; i++ {
		n, _, _ := issue(r.inter, 70+i)
		if st := r.deliver(r.request(n, 2+i)); st.Phase != PhaseRolledBack || st.Live.LeafFingerprint != first.LeafFingerprint {
			t.Fatalf("%d: %+v", i, st)
		}
	}
}

// ---- restart ----

func (r *rig) restart() {
	r.e.Wait()
	r.e = r.engine(filepath.Dir(r.e.StatePath), r.e.Store)
	r.e.Recover()
	r.e.Wait()
}

func TestARestartSettlesAnInterruptedDelivery(t *testing.T) {
	r := newRig(t)
	p1, _, _ := issue(r.inter, 60)
	first := r.deliver(r.request(p1, 1))
	prev, _ := r.e.Store.Live()
	p2, _, _ := issue(r.inter, 90)
	q := r.request(p2, 2)
	journal := func(phase, newGen string) {
		if err := r.e.update(func(rec *record) {
			rec.Status = Status{Phase: phase, DeliveryID: q.DeliveryID, Generation: 2, LeafFingerprint: q.LeafFingerprint, ChainFingerprint: q.ChainFingerprint}
			rec.PrevGen, rec.NewGen, rec.Verify, rec.TLSName = prev.Name, newGen, 5, tlsName
		}); err != nil {
			t.Fatal(err)
		}
	}
	// stopped before the switch: nothing changed, and that is what is said
	journal(PhaseActivating, "")
	r.restart()
	if st := r.e.Status(); st.Phase != PhaseFailed || st.Reason != ReasonInterrupted || st.Live.LeafFingerprint != first.LeafFingerprint {
		t.Fatalf("%+v", st)
	}
	// stopped after the switch, before the record of the new generation: it is verified now
	journal(PhaseActivating, "")
	_, info, _, _ := certstore.Validate(p2.cert, p2.key, certstore.Policy{Name: tlsName, Roots: r.root.pool})
	if _, err := r.e.Store.PromoteManaged(p2.cert, p2.key, info); err != nil {
		t.Fatal(err)
	}
	r.restart()
	if st := r.e.Status(); st.Phase != PhaseVerified || st.Live.LeafFingerprint != q.LeafFingerprint {
		t.Fatalf("%+v", st)
	}
	// stopped while going back: the return is completed and reported as a rollback
	if err := r.e.Store.Restore(prev.Name, ""); err != nil {
		t.Fatal(err)
	}
	journal(PhaseVerifying, "gen-9-gone")
	r.restart()
	if st := r.e.Status(); st.Phase != PhaseRolledBack || st.RollbackProven == nil || !*st.RollbackProven || st.Live.LeafFingerprint != first.LeafFingerprint {
		t.Fatalf("%+v", st)
	}
}

func TestStoppingTheAgentLeavesTheJournalForTheNextStart(t *testing.T) {
	r := newRig(t)
	r.svc.dead.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	r.e.Ctx, r.e.Poll = ctx, time.Second
	p, _, _ := issue(r.inter, 60)
	if _, ref := r.e.Submit(r.request(p, 1)); ref != nil {
		t.Fatal(ref)
	}
	cancel()
	r.e.Wait()
	if st := r.e.Status(); st.Phase != PhaseVerifying {
		t.Fatalf("%+v", st)
	}
	r.svc.dead.Store(false)
	r.restart()
	if st := r.e.Status(); st.Phase != PhaseVerified {
		t.Fatalf("%+v", st)
	}
}

// ---- the DoH gateway ----

func TestTheGatewayIsGivenTheCertificateAndItsRefusalRollsBack(t *testing.T) {
	r := newRig(t)
	dir, _ := os.MkdirTemp("", "gw")
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var pushed atomic.Int64
	var refuse atomic.Bool
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		pushed.Add(1)
		if refuse.Load() {
			w.WriteHeader(422)
			_ = json.NewEncoder(w).Encode(dohgw.PushResponse{Reason: "name_mismatch"})
			return
		}
		_ = json.NewEncoder(w).Encode(dohgw.PushResponse{OK: true})
	})}
	go func() { _ = srv.Serve(l) }()
	defer srv.Close()
	r.e.GatewaySocket = sock
	r.extra = []Target{{Protocol: dnsprobe.DoH, Family: "ipv6"}} // the gateway runs; no address of that family
	p1, leaf, k := issue(r.inter, 60)
	first := r.deliver(r.request(p1, 1))
	if first.Phase != PhaseVerified || pushed.Load() != 1 || served(first, "doh", "ipv6") != "not_present" {
		t.Fatalf("%+v pushes=%d", first, pushed.Load())
	}
	r.deliver(r.request(assemble(leaf, k, makeCA(r.root, r.inter.key, "synthetic intermediate")), 2)) // same leaf, other chain
	if pushed.Load() != 2 {
		t.Fatal("a changed chain was not handed to the gateway")
	}
	refuse.Store(true)
	p3, _, _ := issue(r.inter, 90)
	if st := r.deliver(r.request(p3, 3)); st.Phase != PhaseRolledBack || st.Reason != ReasonGateway || *st.RollbackProven {
		t.Fatalf("%+v", st)
	}
}

// ---- who can read the key ----

func TestAKeyUnboundCanReadIsRefusedAndAServiceUserThatCannotIsNoticed(t *testing.T) {
	r := newRig(t)
	answer := map[string]string{"unbound": "not_readable", "agh": "readable"}
	r.e.ReadableBy = func(u, _ string) string { return answer[u] }
	r.e.ServiceUser = func() string { return "agh" }
	p1, _, _ := issue(r.inter, 60)
	if st := r.deliver(r.request(p1, 1)); st.Phase != PhaseVerified || len(st.Access) != 2 {
		t.Fatalf("%+v", st)
	}
	p2, _, _ := issue(r.inter, 90)
	answer["unbound"] = "readable"
	if st := r.deliver(r.request(p2, 2)); st.Phase != PhaseRolledBack || st.Reason != ReasonKeyExposed {
		t.Fatalf("%+v", st)
	}
	answer["unbound"], answer["agh"] = "no_such_user", "not_readable"
	if st := r.deliver(r.request(p2, 2)); st.Phase != PhaseRolledBack || st.Reason != ReasonServiceCannot {
		t.Fatalf("%+v", st)
	}
}

// The kernel's own answer for real accounts. Needs root and the two fixture accounts, which only an isolated runner or container has:
// AA_FIXTURE_USERS="unbound:adguardhome". Skipped everywhere else.
func TestServiceUserAccessMeasuredByTheKernel(t *testing.T) {
	names := strings.Split(os.Getenv("AA_FIXTURE_USERS"), ":")
	if os.Geteuid() != 0 || len(names) != 2 || names[0] != "unbound" {
		t.Skip("needs root and AA_FIXTURE_USERS on an isolated host")
	}
	base, err := os.MkdirTemp("/var/tmp", "aa-access")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)
	_ = os.Chmod(base, 0o755)
	r := newRig(t)
	r.e.Store.Dir = filepath.Join(base, "certs")
	r.svc.store = r.e.Store
	r.e.ReadableBy = ReadableBy
	p, _, _ := issue(r.inter, 60)
	st := r.deliver(r.request(p, 1))
	if st.Phase != PhaseVerified || st.Access[0].Result != "not_readable" {
		t.Fatalf("%+v", st)
	}
	key := r.e.Store.LiveKeyPath()
	if g := ReadableBy(names[1], key); g != "not_readable" {
		t.Fatalf("another service user: %s", g)
	}
	// a public file through a public directory, to show that the measurement can say yes
	open := filepath.Join(base, "open")
	_ = os.WriteFile(open, []byte("x"), 0o644)
	if g := ReadableBy("unbound", open); g != "readable" {
		t.Fatalf("control: %s", g)
	}
	// permissions loosened behind the agent's back are found by the next delivery
	_ = os.WriteFile(filepath.Join(base, "note"), nil, 0o600)
	r.e.ReadableBy = func(u, path string) string {
		_ = os.Chmod(filepath.Dir(r.e.Store.Dir), 0o755)
		return ReadableBy(u, open)
	}
	p2, _, _ := issue(r.inter, 90)
	if st := r.deliver(r.request(p2, 2)); st.Reason != ReasonKeyExposed {
		t.Fatalf("%+v", st)
	}
	if ReadableBy("no-such-user-here", open) != "no_such_user" {
		t.Fatal("unknown user")
	}
}

// ---- nothing leaks ----

func TestNoKeyInTheStatusTheStateFileOrTheLog(t *testing.T) {
	r := newRig(t)
	p, _, _ := issue(r.inter, 60)
	q := r.request(p, 1)
	q.Mirror = &MirrorRequest{Enabled: true}
	st := r.deliver(q)
	r.svc.broken.Store(true)
	p2, _, _ := issue(r.inter, 90)
	st2 := r.deliver(r.request(p2, 2))
	raw, _ := os.ReadFile(r.e.StatePath)
	a, _ := json.Marshal([]Status{st, st2})
	blob := string(raw) + string(a) + r.logs.String()
	for _, k := range [][]byte{p.key, p2.key} {
		line := strings.Split(string(k), "\n")[1]
		if strings.Contains(blob, line) || strings.Contains(blob, "PRIVATE KEY") {
			t.Fatal("key material left the store")
		}
	}
	if fi, _ := os.Stat(r.e.StatePath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v", fi.Mode())
	}
}

func TestTheReceiverWaitsWhileADeliveryIsVerified(t *testing.T) {
	r := newRig(t)
	p, _, _ := issue(r.inter, 60)
	r.deliver(r.request(p, 1))
	src := t.TempDir()
	p2, _, _ := issue(r.inter, 90)
	_ = os.WriteFile(filepath.Join(src, "c"), p2.cert, 0o644)
	_ = os.WriteFile(filepath.Join(src, "k"), p2.key, 0o600)
	y := &certstore.Syncer{Source: certstore.Source{CertPath: filepath.Join(src, "c"), KeyPath: filepath.Join(src, "k")}, Store: &certstore.Store{Dir: r.e.Store.Dir}, Name: tlsName, Roots: r.root.pool}
	r.e.Store.Lock().Lock()
	res := y.Sync()
	r.e.Store.Lock().Unlock()
	if res.Outcome != certstore.Unchanged || res.Gen == nil {
		t.Fatalf("%+v", res)
	}
	if res = y.Sync(); res.Outcome != certstore.Promoted {
		t.Fatalf("%+v", res)
	}
}
