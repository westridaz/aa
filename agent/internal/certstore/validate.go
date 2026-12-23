// Package certstore is the agent's certificate custody for encrypted DNS (R5).
//
// The certificate receiver (`adguard-cert-deploy`, fed by the NPMplus distribution over a
// restricted SSH command) keeps writing /etc/adguardhome/certs/{fullchain,privkey}.pem
// exactly as before. Those files are only ever a CANDIDATE here. The agent, running as root,
//
//  1. reads the candidate with permission checks (the key must not be group/world accessible),
//  2. validates it completely (this file),
//  3. promotes it atomically into a root-only generation store and keeps the previous
//     generations (store.go), and
//  4. publishes it to consumers (the DoH gateway by an authenticated push, AdGuard Home by file
//     path) from the store, never from the receiver's files (sync.go).
//
// A renewal that is bad (key mismatch, wrong name, expired, untrusted chain, weak key, replayed
// older certificate) is recorded and ignored: the last known good certificate keeps serving, and
// that choice survives restarts because it is on disk, not in memory. Directors are never given
// a certificate or a key; this package is only used on DNS backends.
package certstore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Reason words are a fixed vocabulary, safe to log and to report: never a path, never key material.
const (
	ReasonTooLarge       = "too_large"
	ReasonNotPEM         = "not_pem"
	ReasonEncryptedKey   = "encrypted_key"
	ReasonKeyMismatch    = "key_mismatch"
	ReasonUnparsable     = "unparsable"
	ReasonWeakKey        = "weak_key"
	ReasonNotYetValid    = "not_yet_valid"
	ReasonExpired        = "expired"
	ReasonExpiringSoon   = "expiring_too_soon"
	ReasonNameMismatch   = "name_mismatch"
	ReasonUntrustedChain = "untrusted_chain"
	ReasonOlderThanLive  = "older_than_live"
	ReasonUnreadable     = "unreadable"
	ReasonSourcePerms    = "source_permissions"
	ReasonNoSource       = "no_source"
	// ReasonWithdrawn (R6.4.3): the manager withdrew this certificate, or a managed delivery of it failed verification on this host.
	ReasonWithdrawn = "withdrawn"
)

const (
	MaxCertBytes = 64 << 10
	MaxKeyBytes  = 16 << 10
)

// Policy is what a candidate must satisfy.
type Policy struct {
	Name  string         // the DNS name the certificate must cover
	Roots *x509.CertPool // nil: the system trust store
	Now   time.Time      // zero: time.Now()
	// MinRemaining refuses a certificate that is about to expire anyway: replacing a good
	// certificate with one that lapses within this window gains nothing. Zero: 1 hour.
	MinRemaining time.Duration
}

// Info describes a validated certificate. It holds nothing secret.
type Info struct {
	Fingerprint string    `json:"fingerprint"` // SHA-256 of the leaf, hex
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Names       []string  `json:"names,omitempty"`
	KeyType     string    `json:"key_type"`
	// ChainFP identifies the certificates after the leaf (R6.4.3): a re-issued intermediate changes it while the leaf stays the same.
	// The manager computes the same value from the same chain. Empty in records written before R6.4.3.
	ChainFP string `json:"chain_fingerprint,omitempty"`
}

// Fingerprint is the SHA-256 of a DER certificate, hex.
func Fingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// ChainFingerprint is the SHA-256 over the ordered hex fingerprints of the certificates after the leaf, hex.
func ChainFingerprint(ders [][]byte) string {
	var b strings.Builder
	for _, d := range ders {
		b.WriteString(Fingerprint(d))
	}
	return Fingerprint([]byte(b.String()))
}

// Validate checks a PEM chain and PEM key against the policy. It returns the loaded pair, the
// certificate's description, and, on failure, a reason word and an error that names no path and
// no key detail.
func Validate(certPEM, keyPEM []byte, p Policy) (*tls.Certificate, Info, string, error) {
	fail := func(reason, msg string) (*tls.Certificate, Info, string, error) {
		return nil, Info{}, reason, errors.New(msg)
	}
	if len(certPEM) > MaxCertBytes || len(keyPEM) > MaxKeyBytes {
		return fail(ReasonTooLarge, "the certificate or key file is larger than any real one")
	}
	if blk, _ := pem.Decode(certPEM); blk == nil || blk.Type != "CERTIFICATE" {
		return fail(ReasonNotPEM, "the certificate file is not a PEM certificate chain")
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return fail(ReasonNotPEM, "the key file is not PEM")
	}
	if _, enc := kb.Headers["DEK-Info"]; enc || kb.Type == "ENCRYPTED PRIVATE KEY" {
		return fail(ReasonEncryptedKey, "the private key is encrypted; the service cannot unlock it")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fail(ReasonKeyMismatch, "the certificate and key do not form a pair")
	}
	if len(pair.Certificate) == 0 {
		return fail(ReasonNotPEM, "no certificate in the chain file")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fail(ReasonUnparsable, "the leaf certificate cannot be parsed")
	}
	pair.Leaf = leaf
	keyType, ok := keyPolicy(leaf)
	if !ok {
		return fail(ReasonWeakKey, "the certificate key is not an accepted type or size (RSA 2048+, ECDSA P-256/P-384/P-521)")
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}
	if now.Before(leaf.NotBefore) {
		return fail(ReasonNotYetValid, "the certificate is not valid yet")
	}
	if now.After(leaf.NotAfter) {
		return fail(ReasonExpired, "the certificate has expired")
	}
	min := p.MinRemaining
	if min == 0 {
		min = time.Hour
	}
	if leaf.NotAfter.Sub(now) < min {
		return fail(ReasonExpiringSoon, "the certificate expires too soon to be worth installing")
	}
	if p.Name == "" || leaf.VerifyHostname(p.Name) != nil {
		return fail(ReasonNameMismatch, "the certificate does not cover the service name")
	}
	inter := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		if c, err := x509.ParseCertificate(der); err == nil {
			inter.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName: p.Name, Roots: p.Roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fail(ReasonUntrustedChain, "the certificate chain does not verify against the trust store")
	}
	return &pair, Info{
		Fingerprint: Fingerprint(pair.Certificate[0]), NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
		Names: append([]string(nil), leaf.DNSNames...), KeyType: keyType, ChainFP: ChainFingerprint(pair.Certificate[1:]),
	}, "", nil
}

func keyPolicy(c *x509.Certificate) (string, bool) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("rsa-%d", k.N.BitLen()), k.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
			return "ecdsa-" + strings.ToLower(k.Curve.Params().Name), true
		}
		return "ecdsa-other", false
	}
	return "other", false
}

// Structural reports whether a PEM pair is a matching certificate and key, without judging
// time, name or trust. The store uses it to recognise an intact last known good generation even
// after the certificate has expired (an expired good is still the best evidence of what served).
func Structural(certPEM, keyPEM []byte) (Info, error) {
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return Info{}, errors.New("not a matching certificate and key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return Info{}, errors.New("unparsable certificate")
	}
	kt, _ := keyPolicy(leaf)
	return Info{Fingerprint: Fingerprint(pair.Certificate[0]), NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
		Names: append([]string(nil), leaf.DNSNames...), KeyType: kt, ChainFP: ChainFingerprint(pair.Certificate[1:])}, nil
}
