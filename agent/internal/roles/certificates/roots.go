package certificates

import "crypto/x509"

// rootsHolder lets tests trust a private CA. Production leaves it empty, so the system trust
// store verifies every certificate; nothing in a spec can set it.
type rootsHolder struct{ p *x509.CertPool }

func (h rootsHolder) pool() *x509.CertPool { return h.p }

// SetTestRoots is for tests in this package only.
func (r *Role) setRoots(p *x509.CertPool) { r.roots.p = p }
