package imp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"io"
	"os"
	"sort"
	"strings"
	"time"
)

// Reason words. They are what is logged, stored and reported; none carries file contents.
const (
	Unreadable     = "files_unreadable"
	Unstable       = "files_changing"   // they kept changing while being read
	Mismatch       = "pair_mismatch"    // the key does not belong to the certificate
	BadCertificate = "bad_certificate"  //
	BadKey         = "bad_key"          //
	EncryptedKey   = "encrypted_key"    //
	ChainOrder     = "chain_order"      // a certificate is not signed by the next one
	Expired        = "expired"          //
	NotYetValid    = "not_yet_valid"    //
	NoNames        = "no_names"         //
	BadConfig      = "bad_config"       //
	BadToken       = "token_unreadable" //
	TLSFailed      = "tls_not_verified" // the manager's certificate was not accepted
	Unreachable    = "manager_unreachable"
	Unauthorized   = "unauthorized"
	NetRefused     = "network_not_allowed"
	BadAnswer      = "unexpected_answer"
	NotConfined    = "not_confined" // the service has more rights than its unit gives it; nothing was read or sent
)

// Failure is a refusal with a fixed word.
type Failure struct {
	Word string
	Temp bool // trying again soon can help
}

func (f *Failure) Error() string { return f.Word }

func fail(word string) *Failure { return &Failure{Word: word} }
func temp(word string) *Failure { return &Failure{Word: word, Temp: true} }

// Pair is a certificate and key that belong together.
type Pair struct {
	Cert, Key []byte // as in the files
	LeafFP    string // SHA-256 of the leaf
	ChainFP   string // over the certificates after the leaf, computed as the manager does
	Names     []string
	NotBefore time.Time
	NotAfter  time.Time
}

// Same says whether both are the same leaf and the same chain.
func (p *Pair) Same(leaf, chain string) bool { return p.LeafFP == leaf && p.ChainFP == chain }

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, os.ErrInvalid
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// readPair reads both files twice. Only two equal readings count, so a pair that is being replaced is never taken half old, half new.
func readPair(certPath, keyPath string) (cert, key []byte, f *Failure) {
	one := func() ([]byte, []byte, error) {
		c, err := readLimited(certPath, maxFile)
		if err != nil {
			return nil, nil, err
		}
		k, err := readLimited(keyPath, maxFile)
		return c, k, err
	}
	c1, k1, err := one()
	if err != nil {
		return nil, nil, temp(Unreadable)
	}
	c2, k2, err := one()
	if err != nil {
		return nil, nil, temp(Unreadable)
	}
	if !bytes.Equal(c1, c2) || !bytes.Equal(k1, k2) {
		return nil, nil, temp(Unstable)
	}
	return c1, k1, nil
}

// ReadPair reads and checks the pair. Whatever can be explained by a renewal that is being written right now is tried again, up to tries times.
func ReadPair(certPath, keyPath string, now time.Time, tries int, sleep func(time.Duration)) (*Pair, *Failure) {
	var last *Failure
	for i := 0; i < tries; i++ {
		if i > 0 {
			sleep(2 * time.Second)
		}
		c, k, f := readPair(certPath, keyPath)
		if f == nil {
			var p *Pair
			if p, f = Check(c, k, now); f == nil {
				return p, nil
			}
		}
		last = f
		if !f.Temp {
			break
		}
	}
	return nil, last
}

// Check validates a pair by itself. Whether its CA is trusted and its names are allowed is for the manager to decide. Nothing here assumes how
// long a certificate lives.
func Check(certPEM, keyPEM []byte, now time.Time) (*Pair, *Failure) {
	var certs []*x509.Certificate
	for rest := certPEM; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			if strings.Contains(string(rest), "-----BEGIN") {
				return nil, temp(BadCertificate) // cut off in the middle
			}
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, temp(BadCertificate) // a key in the certificate file must not travel as "certificate"
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, temp(BadCertificate)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 || len(certs) > 8 {
		return nil, temp(BadCertificate)
	}
	kb, rest := pem.Decode(keyPEM)
	switch {
	case kb == nil || !strings.HasSuffix(kb.Type, "PRIVATE KEY"):
		return nil, temp(BadKey)
	case kb.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(kb.Headers["Proc-Type"], "ENCRYPTED"):
		return nil, fail(EncryptedKey)
	case strings.Contains(string(rest), "-----BEGIN"):
		return nil, fail(BadKey)
	}
	key, err := parseKey(kb.Bytes)
	if err != nil {
		return nil, temp(BadKey)
	}
	leaf := certs[0]
	if !matches(leaf, key) {
		return nil, temp(Mismatch)
	}
	for i := 1; i < len(certs); i++ {
		if certs[i-1].CheckSignatureFrom(certs[i]) != nil {
			return nil, fail(ChainOrder)
		}
	}
	switch {
	case !now.Before(leaf.NotAfter):
		return nil, fail(Expired)
	case leaf.NotBefore.After(now.Add(5 * time.Minute)):
		return nil, fail(NotYetValid)
	case len(leaf.DNSNames) == 0:
		return nil, fail(NoNames)
	}
	p := &Pair{Cert: certPEM, Key: keyPEM, NotBefore: leaf.NotBefore, NotAfter: leaf.NotAfter}
	sum := sha256.Sum256(leaf.Raw)
	p.LeafFP = hex.EncodeToString(sum[:])
	h := sha256.New()
	for _, c := range certs[1:] {
		s := sha256.Sum256(c.Raw)
		h.Write([]byte(hex.EncodeToString(s[:])))
	}
	p.ChainFP = hex.EncodeToString(h.Sum(nil))
	seen := map[string]bool{}
	for _, n := range leaf.DNSNames {
		if n = strings.TrimSuffix(strings.ToLower(n), "."); !seen[n] {
			seen[n], p.Names = true, append(p.Names, n)
		}
	}
	sort.Strings(p.Names)
	return p, nil
}

func parseKey(der []byte) (any, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	return x509.ParsePKCS1PrivateKey(der)
}

func matches(leaf *x509.Certificate, key any) bool {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return k.PublicKey.Equal(leaf.PublicKey)
	case *ecdsa.PrivateKey:
		return k.PublicKey.Equal(leaf.PublicKey)
	case ed25519.PrivateKey:
		return k.Public().(ed25519.PublicKey).Equal(leaf.PublicKey)
	}
	return false
}
