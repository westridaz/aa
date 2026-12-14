package dohgw

// Hot reload with last-known-good retention (R5).
//
// HotCerts is a CertSource whose certificate can be replaced while the gateway serves. A
// replacement is validated completely (certstore.Validate: key pair, name, chain, validity,
// key policy) BEFORE it is swapped in; a refused replacement leaves the serving certificate
// untouched and is only recorded. The swap is one atomic pointer store, so a handshake sees
// either the old or the new certificate, never a mixture, and connections that are already
// established are not touched (TLS session keys do not depend on the certificate afterwards).
//
// The replacement arrives from the agent over the control socket (control.go). That is how the
// systemd LoadCredential limitation is resolved: LoadCredential is read once at service start,
// so a renewed file is invisible to a running process; the agent, which is root, validates the
// renewal and pushes it, so the unprivileged process never needs to read a path that changes
// and never gets broader file permissions. At the next start the unit's credentials are the
// agent's last known good store, so a restart can never fall back to an unvalidated file.

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"adguard-admin/agent/internal/certstore"
)

// Reloader is implemented by certificate sources that accept a replacement.
type Reloader interface {
	// Replace validates and installs a certificate. On refusal it returns a reason word and
	// leaves the serving certificate in place.
	Replace(certPEM, keyPEM []byte) (certstore.Info, string, error)
}

// HotCerts is the R5 certificate source.
type HotCerts struct {
	name  string
	roots *x509.CertPool
	now   func() time.Time

	cur     atomic.Pointer[tls.Certificate]
	mu      sync.Mutex // serialises Replace
	reloads int
	reject  string
	lastErr string
}

// NewHotCerts returns a source with no certificate loaded; until one is, the gateway is not ready
// and every handshake fails. roots nil means the system trust store.
func NewHotCerts(tlsName string, roots *x509.CertPool, now func() time.Time) *HotCerts {
	if now == nil {
		now = time.Now
	}
	return &HotCerts{name: tlsName, roots: roots, now: now}
}

// policy is the gateway's own acceptance test, independent of the agent's. A certificate that is
// already serving may be about to expire, so a pushed or stored one only needs to be valid now.
func (h *HotCerts) policy() certstore.Policy {
	return certstore.Policy{Name: h.name, Roots: h.roots, Now: h.now(), MinRemaining: time.Second}
}

// LoadFiles loads the start-up certificate from the files the unit provides (resolved through
// $CREDENTIALS_DIRECTORY). A failure is recorded and returned; the source stays empty.
func (h *HotCerts) LoadFiles(certFile, keyFile string) error {
	certPEM, err := os.ReadFile(resolveCredential(certFile))
	if err != nil {
		h.noteReject(certstore.ReasonUnreadable)
		return errors.New("the certificate file cannot be read")
	}
	keyPEM, err := os.ReadFile(resolveCredential(keyFile))
	if err != nil {
		h.noteReject(certstore.ReasonUnreadable)
		return errors.New("the key file cannot be read")
	}
	_, reason, err := h.Replace(certPEM, keyPEM)
	_ = reason
	return err
}

func (h *HotCerts) noteReject(reason string) {
	h.mu.Lock()
	h.reject = reason
	h.mu.Unlock()
}

// Replace implements Reloader.
func (h *HotCerts) Replace(certPEM, keyPEM []byte) (certstore.Info, string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	pair, info, reason, err := certstore.Validate(certPEM, keyPEM, h.policy())
	if err != nil {
		h.reject = reason
		return certstore.Info{}, reason, err
	}
	if cur := h.cur.Load(); cur != nil {
		if cur.Leaf.Raw != nil && certstore.Fingerprint(cur.Leaf.Raw) == info.Fingerprint {
			h.reject = ""
			return info, "", nil // the same certificate again: nothing to swap
		}
		// Defence in depth against a replayed older certificate while a newer one still serves.
		if h.now().Before(cur.Leaf.NotAfter) && info.NotBefore.Before(cur.Leaf.NotBefore) {
			h.reject = certstore.ReasonOlderThanLive
			return certstore.Info{}, certstore.ReasonOlderThanLive, errors.New("the certificate is older than the one serving")
		}
	}
	h.cur.Store(pair)
	h.reloads++
	h.reject = ""
	return info, "", nil
}

// GetCertificate implements CertSource.
func (h *HotCerts) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	if c := h.cur.Load(); c != nil {
		return c, nil
	}
	return nil, errors.New("no certificate loaded")
}

// Check implements CertSource: an expired serving certificate is not "loaded" for readiness.
func (h *HotCerts) Check(now time.Time) CertState {
	h.mu.Lock()
	reloads, reject := h.reloads, h.reject
	h.mu.Unlock()
	c := h.cur.Load()
	if c == nil {
		reason := "not_loaded"
		if reject != "" {
			reason = reject
		}
		return CertState{Reason: reason, Reloads: reloads, LastReject: reject}
	}
	st := CertState{Loaded: true, NotAfter: c.Leaf.NotAfter, Fingerprint: certstore.Fingerprint(c.Leaf.Raw), Reloads: reloads, LastReject: reject}
	if now.After(c.Leaf.NotAfter) {
		st.Loaded, st.Reason = false, "expired"
	}
	return st
}

// Leaf implements CertSource.
func (h *HotCerts) Leaf() *x509.Certificate {
	if c := h.cur.Load(); c != nil {
		return c.Leaf
	}
	return nil
}
