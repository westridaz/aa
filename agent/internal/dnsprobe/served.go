package dnsprobe

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// ProbeServed is the strict encrypted probe that also says WHICH certificates the endpoint presented (R6.4.3). A delivery is verified by
// what the service really serves, not by what is on disk. proto is dot, doh or doq; the chain and the name are always verified and a real
// DNS question is answered, exactly as in the ordinary probes. roots is nil in production (the system trust store); tests pass a synthetic CA.
func ProbeServed(proto, addr, tlsName string, timeout time.Duration, roots *x509.CertPool) ([]*x509.Certificate, error) {
	var got []*x509.Certificate
	seen := func(cs tls.ConnectionState) error { got = cs.PeerCertificates; return nil }
	var err error
	switch proto {
	case DoT:
		err = probeDoT(addr, tlsName, "", timeout, nil, dotOptions{roots: roots, seen: seen})
	case DoH:
		err = probeDoH(addr, tlsName, "", timeout, nil, dohOptions{roots: roots, seen: seen})
	case DoQ:
		err = probeDoQ(addr, tlsName, "", timeout, nil, doqOptions{roots: roots, seen: seen})
	default:
		return nil, fmt.Errorf("unknown encrypted protocol %q", proto)
	}
	if err != nil {
		return nil, err
	}
	if len(got) == 0 {
		return nil, errors.New("the server presented no certificate")
	}
	return got, nil
}
