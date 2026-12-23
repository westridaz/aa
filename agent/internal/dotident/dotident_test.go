package dotident

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/certstore"
)

const (
	ns   = "unbound.fournine.ltd"
	name = "dns1-3.unbound.fournine.ltd"
)

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func mkCA(t *testing.T, edit func(*x509.Certificate)) authority {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic dot ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(1000 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{ns}, ExcludedIPRanges: []*net.IPNet{IPv4Any, IPv6Any}}
	if edit != nil {
		edit(c)
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := x509.ParseCertificate(der)
	return authority{p, k, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (a authority) sign(t *testing.T, csrPEM []byte, edit func(*x509.Certificate)) []byte {
	t.Helper()
	b, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatal("bad request")
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		DNSNames: []string{name}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if edit != nil {
		edit(c)
	}
	der, err := x509.CreateCertificate(rand.Reader, c, a.cert, csr.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestOnlyACAForOneLocalNamespaceIsAccepted(t *testing.T) {
	if got, err := CheckCA(mkCA(t, nil).cert, time.Now()); err != nil || got != ns {
		t.Fatalf("%q %v", got, err)
	}
	for what, edit := range map[string]func(*x509.Certificate){
		"no constraint":         func(c *x509.Certificate) { c.PermittedDNSDomains, c.PermittedDNSDomainsCritical = nil, false },
		"not critical":          func(c *x509.Certificate) { c.PermittedDNSDomainsCritical = false },
		"two namespaces":        func(c *x509.Certificate) { c.PermittedDNSDomains = append(c.PermittedDNSDomains, "example.com") },
		"a whole domain":        func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"fournine.ltd"} },
		"a top-level domain":    func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"ltd"} },
		"IPv4 allowed":          func(c *x509.Certificate) { c.ExcludedIPRanges = c.ExcludedIPRanges[1:] },
		"IPv6 allowed":          func(c *x509.Certificate) { c.ExcludedIPRanges = c.ExcludedIPRanges[:1] },
		"may issue other CAs":   func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = 1, false },
		"no path length at all": func(c *x509.Certificate) { c.MaxPathLen, c.MaxPathLenZero = -1, false },
		"expired":               func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) },
	} {
		if _, err := CheckCA(mkCA(t, edit).cert, time.Now()); err == nil {
			t.Errorf("%s: accepted", what)
		}
		s := &Store{Dir: t.TempDir()}
		csr, _ := s.CSR(name)
		a := mkCA(t, edit)
		if _, err := s.Install(a.sign(t, csr, nil), a.pem, ""); err == nil || s.Status().State != "none" {
			t.Errorf("%s: installed", what)
		}
	}
}

func TestTheKeyStaysHereAndTheCertificateMustBeForItAndForOneName(t *testing.T) {
	dir := t.TempDir()
	s := &Store{Dir: dir}
	a := mkCA(t, nil)
	csr, err := s.CSR(name)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(csr), "PRIVATE") {
		t.Fatal("the request holds a key")
	}
	if fi, _ := os.Stat(filepath.Join(dir, pendingFile)); fi.Mode().Perm() != 0o600 {
		t.Fatal(fi.Mode())
	}
	uri, _ := url.Parse("spiffe://x")
	for what, edit := range map[string]func(*x509.Certificate){
		"another name":        func(c *x509.Certificate) { c.DNSNames = []string{"dns2-4." + ns} },
		"two names":           func(c *x509.Certificate) { c.DNSNames = append(c.DNSNames, "dns2-4."+ns) },
		"a wildcard":          func(c *x509.Certificate) { c.DNSNames = []string{"*." + ns} },
		"an address":          func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")} },
		"a URI":               func(c *x509.Certificate) { c.URIs = []*url.URL{uri} },
		"for clients":         func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} },
		"already expired":     func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) },
		"expiring in minutes": func(c *x509.Certificate) { c.NotAfter = time.Now().Add(30 * time.Minute) },
	} {
		if _, err := s.Install(a.sign(t, csr, edit), a.pem, ""); err == nil {
			t.Errorf("%s: installed", what)
		}
	}
	other, _ := (&Store{Dir: t.TempDir()}).CSR(name)
	if _, err := s.Install(a.sign(t, other, nil), a.pem, ""); err == nil {
		t.Fatal("a certificate for another host's key was installed")
	}
	if _, err := s.Install(a.sign(t, csr, nil), mkCA(t, nil).pem, ""); err == nil {
		t.Fatal("a certificate from another CA was installed")
	}
	if _, err := s.Install(a.sign(t, csr, nil), a.pem, strings.Repeat("ab", 32)); err == nil || !strings.Contains(err.Error(), "another CA") {
		t.Fatalf("AdGuard Home trusts another CA: %v", err)
	}
	if s.Status().State != "none" {
		t.Fatal("a refusal changed the identity")
	}
	info, err := s.Install(a.sign(t, csr, nil), a.pem, certstore.Fingerprint(a.cert.Raw))
	if err != nil {
		t.Fatal(err)
	}
	st := s.Status()
	if st.State != "valid" || st.Name != name || st.Fingerprint != info.Fingerprint || st.CAFingerprint != certstore.Fingerprint(a.cert.Raw) || st.Namespace != ns || st.DaysLeft < 89 {
		t.Fatalf("%+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, pendingFile)); err == nil {
		t.Fatal("the used request is still open")
	}
	if _, err := s.Install(a.sign(t, csr, nil), a.pem, ""); err == nil {
		t.Fatal("a request was answered twice")
	}
	// a renewal uses a new key, and the current identity stays until it is complete
	csr2, _ := s.CSR(name)
	if s.Status().Fingerprint != info.Fingerprint {
		t.Fatal("asking for a renewal changed the identity")
	}
	k1, _ := os.ReadFile(s.Certs().LiveKeyPath())
	if _, err := s.Install(a.sign(t, csr2, nil), a.pem, ""); err != nil {
		t.Fatal(err)
	}
	if k2, _ := os.ReadFile(s.Certs().LiveKeyPath()); string(k1) == string(k2) {
		t.Fatal("the key was reused")
	}
}

func TestANameOutsideTheNamespaceIsRefused(t *testing.T) {
	a := mkCA(t, nil)
	for _, n := range []string{"dns.fournine.ltd", ns, "a.b." + ns, "xunbound.fournine.ltd"} {
		s := &Store{Dir: t.TempDir()}
		csr, err := s.CSR(n)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Install(a.sign(t, csr, func(c *x509.Certificate) { c.DNSNames = []string{n} }), a.pem, ""); err == nil {
			t.Errorf("%s: installed", n)
		}
	}
	for _, n := range []string{"", "*." + ns, "127.0.0.1", "a b"} {
		if _, err := (&Store{Dir: t.TempDir()}).CSR(n); err == nil {
			t.Errorf("%q: a request was made", n)
		}
	}
}

func TestAnUnusableCAMeansNoRootsNeverTheSystems(t *testing.T) {
	for _, p := range []*x509.CertPool{Roots(nil, time.Now()), Roots(mkCA(t, func(c *x509.Certificate) { c.PermittedDNSDomains = nil }).cert, time.Now())} {
		if p == nil || !p.Equal(x509.NewCertPool()) {
			t.Fatal("not an empty pool")
		}
	}
}
