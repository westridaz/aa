// Package dotident holds this host's own certificate for the local DNS-over-TLS link between AdGuard Home and Unbound (R6.4.4).
//
// The private key is made here and never leaves the host: the manager gets a signing request and answers with a certificate from its
// private DoT CA. That CA is accepted only when it is limited, by critical name constraints, to one DNS namespace and to no IP address at
// all, and a certificate is accepted only for the key made here and for exactly the one name that was asked for.
//
// The store is separate from the certificate store of the public (wildcard) certificate. Nothing here reads that store.
package dotident

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/dnsprobe"
)

const pendingFile = "pending.json"

// Store is one host's DoT identity.
type Store struct {
	Dir string // root only
	Now func() time.Time

	mu sync.Mutex
}

type pending struct {
	Name string `json:"name"`
	Key  string `json:"key_pem"`
}

// Status is what the host reports about its identity. It holds no key and no path.
type Status struct {
	State         string    `json:"state"` // none | valid | expired
	Name          string    `json:"name,omitempty"`
	Fingerprint   string    `json:"fingerprint,omitempty"`
	CAFingerprint string    `json:"ca_fingerprint,omitempty"`
	Namespace     string    `json:"namespace,omitempty"`
	NotAfter      time.Time `json:"not_after,omitempty"`
	DaysLeft      int       `json:"days_left"`
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Certs is the generation store of this identity (never the public certificate's store).
func (s *Store) Certs() *certstore.Store {
	return &certstore.Store{Dir: filepath.Join(s.Dir, "generations")}
}

// CheckCA accepts only a CA that cannot vouch for anything but one DNS namespace, and returns that namespace.
func CheckCA(ca *x509.Certificate, now time.Time) (string, error) {
	switch {
	case !ca.BasicConstraintsValid || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0:
		return "", errors.New("not a CA certificate")
	case ca.CheckSignatureFrom(ca) != nil:
		return "", errors.New("the CA is not self-signed")
	case ca.MaxPathLen != 0 || !ca.MaxPathLenZero:
		return "", errors.New("the CA may issue other CAs")
	case now.Before(ca.NotBefore) || now.After(ca.NotAfter):
		return "", errors.New("the CA is not valid now")
	case !ca.PermittedDNSDomainsCritical || len(ca.PermittedDNSDomains) != 1:
		return "", errors.New("the CA is not limited to one DNS namespace by a critical name constraint")
	}
	ns := strings.ToLower(ca.PermittedDNSDomains[0])
	if _, err := dnsprobe.ValidTLSName(ns); err != nil || strings.HasPrefix(ns, ".") || strings.Count(ns, ".") < 2 {
		return "", errors.New("the CA's DNS namespace is too wide")
	}
	var v4, v6 bool
	for _, n := range ca.ExcludedIPRanges {
		ones, bits := n.Mask.Size()
		v4 = v4 || (ones == 0 && bits == 32)
		v6 = v6 || (ones == 0 && bits == 128)
	}
	if !v4 || !v6 || len(ca.PermittedIPRanges) != 0 {
		return "", errors.New("the CA does not exclude every IP address")
	}
	return ns, nil
}

func inNamespace(name, ns string) bool {
	label, ok := strings.CutSuffix(name, "."+ns)
	return ok && label != "" && !strings.Contains(label, ".") && !strings.Contains(label, "*")
}

// CSR makes a new key, keeps it (root only) and returns the request for exactly one name.
func (s *Store) CSR(name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, err := dnsprobe.ValidTLSName(name)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "adguard-admin-dot"}, DNSNames: []string{name}}, key)
	if err != nil {
		return nil, err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(pending{Name: name, Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}))})
	if err := config.WriteFileAtomic(filepath.Join(s.Dir, pendingFile), b, 0o600); err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

func parseOne(b []byte) (*x509.Certificate, error) {
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("expected exactly one PEM certificate")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// Install accepts the manager's answer to the last request. trustedCA, when not empty, is the CA AdGuard Home on this host trusts now: a
// certificate from another CA is refused, because AdGuard Home would stop accepting the listener.
func (s *Store) Install(certPEM, caPEM []byte, trustedCA string) (certstore.Info, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	no := func(f string, a ...any) (certstore.Info, error) { return certstore.Info{}, fmt.Errorf(f, a...) }
	raw, err := os.ReadFile(filepath.Join(s.Dir, pendingFile))
	if err != nil {
		return no("there is no open certificate request on this host")
	}
	var p pending
	if json.Unmarshal(raw, &p) != nil || p.Name == "" {
		return no("the open certificate request is unreadable")
	}
	ca, err := parseOne(caPEM)
	if err != nil {
		return no("the CA certificate: %v", err)
	}
	leaf, err := parseOne(certPEM)
	if err != nil {
		return no("the certificate: %v", err)
	}
	now := s.now()
	ns, err := CheckCA(ca, now)
	if err != nil {
		return no("the DoT CA was refused: %v", err)
	}
	if fp := certstore.Fingerprint(ca.Raw); trustedCA != "" && trustedCA != fp {
		return no("this certificate comes from another CA than the one AdGuard Home trusts here; withdraw DoT and that trust first")
	}
	if !inNamespace(p.Name, ns) {
		return no("the name %s is not directly under the CA's namespace %s", p.Name, ns)
	}
	if len(leaf.DNSNames) != 1 || !strings.EqualFold(leaf.DNSNames[0], p.Name) || len(leaf.IPAddresses)+len(leaf.URIs)+len(leaf.EmailAddresses) != 0 || leaf.IsCA {
		return no("the certificate does not name exactly %s", p.Name)
	}
	chain := append(append([]byte(nil), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})...),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})...)
	_, info, reason, err := certstore.Validate(chain, []byte(p.Key), certstore.Policy{Name: p.Name, Roots: Roots(ca, now), Now: now})
	if err != nil {
		return no("the certificate was refused (%s): %v", reason, err)
	}
	if _, err := s.Certs().Promote(chain, []byte(p.Key), info); err != nil {
		return certstore.Info{}, err
	}
	_ = os.Remove(filepath.Join(s.Dir, pendingFile))
	return info, nil
}

// ChainCA is the CA certificate at the end of an installed chain (leaf, CA), or nil when that is not what the chain holds.
func ChainCA(chainPEM []byte) *x509.Certificate {
	var certs []*x509.Certificate
	for {
		blk, rest := pem.Decode(chainPEM)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil
		}
		certs, chainPEM = append(certs, c), rest
	}
	if len(certs) != 2 || !certs[1].IsCA {
		return nil
	}
	return certs[1]
}

// Roots is a pool of only this CA when it is an acceptable private DoT CA, and an empty pool (which trusts nothing) otherwise. Never nil:
// nil would mean the system's roots.
func Roots(ca *x509.Certificate, now time.Time) *x509.CertPool {
	pool := x509.NewCertPool()
	if ca != nil {
		if _, err := CheckCA(ca, now); err == nil {
			pool.AddCert(ca)
		}
	}
	return pool
}

// CA returns the CA of the current identity, or nil.
func (s *Store) CA() *x509.Certificate {
	g, err := s.Certs().Live()
	if err != nil {
		return nil
	}
	b, err := os.ReadFile(g.CertPath())
	if err != nil {
		return nil
	}
	return ChainCA(b)
}

// Status reads the identity from disk.
func (s *Store) Status() Status {
	g, err := s.Certs().Live()
	if err != nil || len(g.Info.Names) != 1 {
		return Status{State: "none"}
	}
	st := Status{State: "valid", Name: g.Info.Names[0], Fingerprint: g.Info.Fingerprint, NotAfter: g.Info.NotAfter,
		DaysLeft: int(g.Info.NotAfter.Sub(s.now()).Hours() / 24)}
	if !g.Info.NotAfter.After(s.now()) {
		st.State = "expired"
	}
	if ca := s.CA(); ca != nil {
		st.CAFingerprint = certstore.Fingerprint(ca.Raw)
		if len(ca.PermittedDNSDomains) == 1 {
			st.Namespace = ca.PermittedDNSDomains[0]
		}
	}
	return st
}

// IPv4Any and IPv6Any are the ranges a DoT CA must exclude (used by tests).
var (
	IPv4Any = &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
	IPv6Any = &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}
)
