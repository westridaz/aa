package dohgw

// The certificate boundary (R3.4).
//
// The gateway terminates TLS with the backend's existing service certificate,
// the same files AdGuard Home's DoT uses and the receiver already deploys. It
// holds no second key and creates none. This file defines the interface R5 will
// extend with hot reload and last-known-good retention; R3 loads and validates
// once at start and reports the state. There is no temporary or self-signed
// fallback and no switch that skips verification: without a valid certificate
// the gateway is not ready.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// CertState is what the gateway reports about its certificate.
type CertState struct {
	Loaded   bool      `json:"loaded"`
	NotAfter time.Time `json:"not_after,omitempty"`
	// Fingerprint (SHA-256 of the serving leaf) lets the agent see which generation is live.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Reloads counts accepted replacements; LastReject is the reason word of the latest refused one.
	Reloads    int    `json:"reloads,omitempty"`
	LastReject string `json:"last_reject,omitempty"`
	// Reason is a fixed vocabulary word when not loaded or not valid, never a path or key detail.
	Reason string `json:"reason,omitempty"`
}

// CertSource supplies the serving certificate. R5 implements Reload and the
// last-known-good policy behind this same interface.
type CertSource interface {
	// GetCertificate is the tls.Config callback; it must return the current
	// certificate without blocking.
	GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error)
	// Check re-evaluates validity at now (expiry) and reports the state.
	Check(now time.Time) CertState
	// Leaf returns the serving leaf, for the exposure guard's pinned self-probe.
	Leaf() *x509.Certificate
}

// ValidateKeyPair checks a certificate chain and key for tlsName at now:
// the key matches, the leaf covers the name, the validity window holds, the
// leaf may be used for server authentication, and the chain verifies to roots
// (nil roots means the system trust store). It returns the certificate and the
// stable reason word on failure.
func ValidateKeyPair(certPEM, keyPEM []byte, tlsName string, now time.Time, roots *x509.CertPool) (*tls.Certificate, string, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, "key_mismatch", errors.New("the certificate and key do not form a pair")
	}
	if len(pair.Certificate) == 0 {
		return nil, "no_certificate", errors.New("no certificate in the chain file")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, "unparsable", errors.New("the leaf certificate cannot be parsed")
	}
	pair.Leaf = leaf
	if now.Before(leaf.NotBefore) {
		return nil, "not_yet_valid", errors.New("the certificate is not valid yet")
	}
	if now.After(leaf.NotAfter) {
		return nil, "expired", errors.New("the certificate has expired")
	}
	if err := leaf.VerifyHostname(tlsName); err != nil {
		return nil, "name_mismatch", fmt.Errorf("the certificate does not cover %s", tlsName)
	}
	inter := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			inter.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName: tlsName, Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return nil, "untrusted_chain", errors.New("the certificate chain does not verify against the trust store")
	}
	return &pair, "", nil
}

// FileCerts is the R3 certificate source: files read once at start.
type FileCerts struct {
	name  string
	roots *x509.CertPool
	cur   atomic.Pointer[tls.Certificate]
	err   atomic.Pointer[string]
}

// LoadFileCerts reads and validates the certificate and key files. certFile and
// keyFile are resolved through the systemd credentials directory when the
// service runs with LoadCredential (see resolveCredential).
func LoadFileCerts(certFile, keyFile, tlsName string, now time.Time, roots *x509.CertPool) (*FileCerts, error) {
	f := &FileCerts{name: tlsName, roots: roots}
	certPEM, err := os.ReadFile(resolveCredential(certFile))
	if err != nil {
		f.fail("unreadable")
		return f, errors.New("the certificate file cannot be read")
	}
	keyPEM, err := os.ReadFile(resolveCredential(keyFile))
	if err != nil {
		f.fail("unreadable")
		return f, errors.New("the key file cannot be read")
	}
	if blk, _ := pem.Decode(certPEM); blk == nil {
		f.fail("unparsable")
		return f, errors.New("the certificate file is not PEM")
	}
	cert, reason, err := ValidateKeyPair(certPEM, keyPEM, tlsName, now, roots)
	if err != nil {
		f.fail(reason)
		return f, err
	}
	f.cur.Store(cert)
	return f, nil
}

func (f *FileCerts) fail(reason string) { f.err.Store(&reason) }

// resolveCredential maps a configured path to the copy systemd placed in
// $CREDENTIALS_DIRECTORY (same base name) when the service has one.
func resolveCredential(path string) string {
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		p := filepath.Join(dir, filepath.Base(path))
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return path
}

// GetCertificate implements CertSource.
func (f *FileCerts) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := f.cur.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("no certificate loaded")
}

// Check implements CertSource.
func (f *FileCerts) Check(now time.Time) CertState {
	c := f.cur.Load()
	if c == nil {
		reason := "not_loaded"
		if r := f.err.Load(); r != nil && *r != "" {
			reason = *r
		}
		return CertState{Reason: reason}
	}
	st := CertState{Loaded: true, NotAfter: c.Leaf.NotAfter}
	if now.After(c.Leaf.NotAfter) {
		st.Loaded, st.Reason = false, "expired"
	}
	return st
}

// Leaf implements CertSource.
func (f *FileCerts) Leaf() *x509.Certificate {
	if c := f.cur.Load(); c != nil {
		return c.Leaf
	}
	return nil
}
