// Package mgmtcert holds the management identities of one agent (R6.2.6).
//
// Three purposes, each with its own key generated HERE and never sent anywhere (the manager only ever receives a
// certificate signing request, which carries a public key and a proof of possession):
//
//	server      what a browser sees on an administration listener. Issued by the management CA, which operators may
//	            install in their browsers. Names are IP and DNS addresses the manager authorized for this host.
//	hop-server  what a backend presents on the internal director-to-backend hop. Issued by the hop CA.
//	hop-client  what a director presents to that hop. Issued by the hop CA, naming the zone and the director.
//
// The two CAs are separate on purpose: the hop CA is never exported and never installed in a browser, and none of these
// certificates is the agent's control-plane identity (internal/pki), so a management certificate cannot be used to call
// the agent API and an agent certificate cannot open a management hop.
package mgmtcert

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/pki"
)

type Purpose string

const (
	Server    Purpose = "server"
	HopServer Purpose = "hop-server"
	HopClient Purpose = "hop-client"
)

// Purposes in a fixed order.
var Purposes = []Purpose{Server, HopServer, HopClient}

// URIPrefix starts every hop identity: aa-mgmt-hop://backend/<agent id>, aa-mgmt-hop://zone/<zone id>/director/<agent id>.
const URIPrefix = "aa-mgmt-hop://"

// Valid reports whether p is a known purpose.
func Valid(p string) bool {
	for _, k := range Purposes {
		if string(k) == p {
			return true
		}
	}
	return false
}

func (p Purpose) eku() x509.ExtKeyUsage {
	if p == HopClient {
		return x509.ExtKeyUsageClientAuth
	}
	return x509.ExtKeyUsageServerAuth
}

// Info is what is reported about a purpose: names and dates, never key material or paths.
type Info struct {
	Purpose       string    `json:"purpose"`
	State         string    `json:"state"` // none, ok, expiring or expired
	Names         []string  `json:"names,omitempty"`
	URIs          []string  `json:"uris,omitempty"`
	NotBefore     time.Time `json:"not_before,omitempty"`
	NotAfter      time.Time `json:"not_after,omitempty"`
	DaysLeft      int       `json:"days_left,omitempty"`
	Fingerprint   string    `json:"fingerprint,omitempty"`
	CAFingerprint string    `json:"ca_fingerprint,omitempty"`
	KeyType       string    `json:"key_type,omitempty"`
	LastGood      bool      `json:"last_known_good"`
}

// Store keeps the identities under Dir/<purpose>/.
type Store struct {
	Dir string
	Now func() time.Time

	mu      sync.Mutex
	pending map[Purpose]*ecdsa.PrivateKey
	cache   map[Purpose]*cached
}

type cached struct {
	mt   time.Time
	pair *tls.Certificate
	pool *x509.CertPool
	leaf *x509.Certificate
}

// NewStore returns a store below the agent's state directory.
func NewStore(d config.Dirs) *Store {
	return &Store{Dir: filepath.Join(d.State, "admin-access"), pending: map[Purpose]*ecdsa.PrivateKey{}, cache: map[Purpose]*cached{}}
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) dir(p Purpose) string { return filepath.Join(s.Dir, string(p)) }

func (s *Store) init() {
	if s.pending == nil {
		s.pending = map[Purpose]*ecdsa.PrivateKey{}
	}
	if s.cache == nil {
		s.cache = map[Purpose]*cached{}
	}
}

// CSR creates a fresh key for the purpose and returns a request carrying only its public key. The key stays in memory
// until a matching certificate is installed; an abandoned request leaves nothing on disk and the identity in force unchanged.
func (s *Store) CSR(p Purpose) ([]byte, error) {
	if !Valid(string(p)) {
		return nil, fmt.Errorf("unknown purpose %q", p)
	}
	key, err := pki.GenerateKey()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.init()
	s.pending[p] = key
	s.mu.Unlock()
	// The subject and any names in the request are ignored by the manager: it decides them. The common name is a label.
	return pki.CSR(key, "aa-management-"+string(p), "")
}

func parseAll(pemBytes []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, pemBytes = pem.Decode(pemBytes)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(b.Bytes); err == nil {
				out = append(out, c)
			}
		}
	}
}

func fp(c *x509.Certificate) string { h := sha256.Sum256(c.Raw); return hex.EncodeToString(h[:]) }

// verify checks a certificate for a purpose against the trust anchor that came with it.
func verify(p Purpose, leaf *x509.Certificate, caPEM []byte, now time.Time) (*x509.CertPool, error) {
	cas := parseAll(caPEM)
	if len(cas) == 0 {
		return nil, errors.New("no CA certificate was supplied")
	}
	pool := x509.NewCertPool()
	for _, c := range cas {
		if !c.IsCA {
			return nil, errors.New("the supplied trust anchor is not a CA certificate")
		}
		pool.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{p.eku()}}); err != nil {
		return nil, fmt.Errorf("the certificate does not verify for %s: %w", p, err)
	}
	if leaf.IsCA {
		return nil, errors.New("a CA certificate cannot be installed as a management identity")
	}
	switch p {
	case Server:
		if len(leaf.IPAddresses)+len(leaf.DNSNames) == 0 {
			return nil, errors.New("a server certificate must name at least one IP address or DNS name")
		}
	case HopServer, HopClient:
		ok := false
		for _, u := range leaf.URIs {
			ok = ok || strings.HasPrefix(u.String(), URIPrefix)
		}
		if !ok {
			return nil, errors.New("a hop certificate must carry an " + URIPrefix + " identity")
		}
	}
	return pool, nil
}

// Install validates a certificate against its pending key and trust anchor and only then makes it current. The previous
// generation is kept as the last known good; a certificate that fails any check changes nothing.
func (s *Store) Install(p Purpose, certPEM, caPEM []byte) (Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if !Valid(string(p)) {
		return Info{}, fmt.Errorf("unknown purpose %q", p)
	}
	certs := parseAll(certPEM)
	if len(certs) == 0 {
		return Info{}, errors.New("no certificate in the request")
	}
	leaf := certs[0]
	if _, err := verify(p, leaf, caPEM, s.now()); err != nil {
		return Info{}, err
	}
	key := s.pending[p]
	if key == nil || !pki.PublicKeyMatches(leaf, key) {
		// A re-install of the certificate that is already current is allowed (same key on disk).
		cur, err := os.ReadFile(filepath.Join(s.dir(p), "key.pem"))
		if err != nil {
			return Info{}, errors.New("no certificate request is pending for this purpose")
		}
		ck, err := pki.ParseKey(cur)
		if err != nil || !pki.PublicKeyMatches(leaf, ck) {
			return Info{}, errors.New("the certificate does not match the key created for this purpose")
		}
		key = ck
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		return Info{}, err
	}
	d := s.dir(p)
	if err := os.MkdirAll(filepath.Join(d, "prev"), 0o700); err != nil {
		return Info{}, err
	}
	for _, f := range []string{"key.pem", "cert.pem", "ca.pem"} { // keep the last known good
		if b, err := os.ReadFile(filepath.Join(d, f)); err == nil {
			_ = config.WriteFileAtomic(filepath.Join(d, "prev", f), b, 0o600)
		}
	}
	for _, w := range []struct {
		n string
		b []byte
		m os.FileMode
	}{{"key.pem", keyPEM, 0o600}, {"cert.pem", certPEM, 0o644}, {"ca.pem", caPEM, 0o644}} {
		if err := config.WriteFileAtomic(filepath.Join(d, w.n), w.b, w.m); err != nil {
			return Info{}, err
		}
	}
	delete(s.pending, p)
	delete(s.cache, p)
	return s.infoLocked(p), nil
}

// Remove deletes every file of a purpose (a retired identity). The key is overwritten before removal.
func (s *Store) Remove(p Purpose) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	if !Valid(string(p)) {
		return fmt.Errorf("unknown purpose %q", p)
	}
	d := s.dir(p)
	for _, f := range []string{filepath.Join(d, "key.pem"), filepath.Join(d, "prev", "key.pem")} {
		if fi, err := os.Stat(f); err == nil {
			_ = os.WriteFile(f, make([]byte, fi.Size()), 0o600)
		}
	}
	delete(s.pending, p)
	delete(s.cache, p)
	return os.RemoveAll(d)
}

// Material is a loaded, currently valid identity.
type Material struct {
	Pair  *tls.Certificate
	Roots *x509.CertPool
	Leaf  *x509.Certificate
}

// Load returns the identity of a purpose if it exists and is valid right now. An expired certificate is an error: a
// listener never serves one, and nothing falls back to a different identity.
func (s *Store) Load(p Purpose) (*Material, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	d := s.dir(p)
	fi, err := os.Stat(filepath.Join(d, "cert.pem"))
	if err != nil {
		return nil, fmt.Errorf("no %s certificate is installed", p)
	}
	c := s.cache[p]
	if c == nil || !c.mt.Equal(fi.ModTime()) {
		certPEM, err := os.ReadFile(filepath.Join(d, "cert.pem"))
		if err != nil {
			return nil, err
		}
		keyPEM, err := os.ReadFile(filepath.Join(d, "key.pem"))
		if err != nil {
			return nil, err
		}
		caPEM, err := os.ReadFile(filepath.Join(d, "ca.pem"))
		if err != nil {
			return nil, err
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		leaf := parseAll(certPEM)
		if len(leaf) == 0 {
			return nil, errors.New("unreadable certificate")
		}
		pool := x509.NewCertPool()
		for _, ca := range parseAll(caPEM) {
			pool.AddCert(ca)
		}
		c = &cached{mt: fi.ModTime(), pair: &pair, pool: pool, leaf: leaf[0]}
		s.cache[p] = c
	}
	if now := s.now(); now.After(c.leaf.NotAfter) || now.Before(c.leaf.NotBefore.Add(-5*time.Minute)) {
		return nil, fmt.Errorf("the %s certificate is not valid now (expired %s)", p, c.leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return &Material{Pair: c.pair, Roots: c.pool, Leaf: c.leaf}, nil
}

// GetCertificate serves a purpose's certificate to new TLS connections, so a renewal needs no restart.
func (s *Store) GetCertificate(p Purpose) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		m, err := s.Load(p)
		if err != nil {
			return nil, err
		}
		return m.Pair, nil
	}
}

// GetClientCertificate presents the hop-client identity to a backend.
func (s *Store) GetClientCertificate() func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		m, err := s.Load(HopClient)
		if err != nil {
			return nil, err
		}
		return m.Pair, nil
	}
}

// Info reports a purpose without touching key material.
func (s *Store) Info(p Purpose) Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.init()
	return s.infoLocked(p)
}

func (s *Store) infoLocked(p Purpose) Info {
	in := Info{Purpose: string(p), State: "none"}
	d := s.dir(p)
	certPEM, err := os.ReadFile(filepath.Join(d, "cert.pem"))
	if err != nil {
		return in
	}
	leaf := parseAll(certPEM)
	if len(leaf) == 0 {
		return in
	}
	c := leaf[0]
	if _, err := os.Stat(filepath.Join(d, "prev", "cert.pem")); err == nil {
		in.LastGood = true
	}
	for _, ip := range c.IPAddresses {
		in.Names = append(in.Names, ip.String())
	}
	in.Names = append(in.Names, c.DNSNames...)
	sort.Strings(in.Names)
	for _, u := range c.URIs {
		in.URIs = append(in.URIs, u.String())
	}
	sort.Strings(in.URIs)
	in.NotBefore, in.NotAfter, in.Fingerprint, in.KeyType = c.NotBefore, c.NotAfter, fp(c), "ecdsa"
	if caPEM, err := os.ReadFile(filepath.Join(d, "ca.pem")); err == nil {
		if cas := parseAll(caPEM); len(cas) > 0 {
			in.CAFingerprint = fp(cas[0])
		}
	}
	left := c.NotAfter.Sub(s.now())
	in.DaysLeft = int(left / (24 * time.Hour))
	switch {
	case left <= 0:
		in.State, in.DaysLeft = "expired", 0
	case left < 3*24*time.Hour:
		in.State = "expiring"
	default:
		in.State = "ok"
	}
	return in
}

// Covers reports whether the certificate of a purpose names the address (IP literals compare as IPs).
func (in Info) Covers(addr string) bool {
	want := net.ParseIP(addr)
	for _, n := range in.Names {
		if n == addr {
			return true
		}
		if ip := net.ParseIP(n); ip != nil && want != nil && ip.Equal(want) {
			return true
		}
	}
	return false
}

var _ = pkix.Name{}
