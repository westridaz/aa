package dnsprobe

// DNS-over-TLS health probe (RFC 7858): the TCP probe's framing, validation,
// deadline and cleanup, inside a verified TLS session.
//
// What a pass means. A valid response, whatever its response code, proves that
// the endpoint holds a certificate valid for the configured name, completed a
// TLS handshake and speaks DNS framing and parses queries. A SERVFAIL or REFUSED
// establishes transport availability, not that recursive resolution works; the
// response-code policy is deliberately the same as the UDP and TCP probes. A
// stricter, configurable resolver-readiness policy is a separate roadmap item
// (docs/design/resolver-readiness-roadmap.md).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// ALPNDoT is the IANA-registered ALPN token for DNS-over-TLS.
const ALPNDoT = "dot"

// hostLabel is one RFC 1123 label: letters, digits and inner hyphens.
var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidTLSName normalises and validates the name used for SNI and certificate
// verification. It accepts only a plain lower-case DNS name: letters, digits,
// hyphens and dots, at most 253 bytes, labels of at most 63, no IP literal, no
// wildcard, no trailing dot, no port, no whitespace and no quoting or shell
// characters. The result is safe to place in a keepalived command line.
func ValidTLSName(s string) (string, error) {
	name := strings.ToLower(s)
	if name == "" {
		return "", errors.New("the TLS name is empty")
	}
	if len(name) > 253 {
		return "", errors.New("the TLS name is longer than 253 bytes")
	}
	if net.ParseIP(name) != nil {
		return "", errors.New("the TLS name must be a DNS name, not an IP address")
	}
	for _, label := range strings.Split(name, ".") {
		if !hostLabel.MatchString(label) {
			return "", fmt.Errorf("the TLS name has an invalid label %q (letters, digits and hyphens only)", label)
		}
	}
	return name, nil
}

// dotOptions are the knobs tests need; production callers use ProbeDoT, which
// leaves every one at its safe default (system trust store, TLS 1.2 minimum).
type dotOptions struct {
	roots *x509.CertPool                  // nil: the system trust store
	seen  func(tls.ConnectionState) error // called after the normal verification succeeded; nil in the ordinary probes
}

// ProbeDoT checks a DNS-over-TLS endpoint. addr must be an IP literal and port:
// the probe connects to that backend directly and never resolves a name, so it
// does not depend on the DNS service it is checking. tlsName is used for SNI
// and for verifying the certificate.
func ProbeDoT(addr, tlsName, name string, timeout time.Duration, avoid []net.IP) error {
	return probeDoT(addr, tlsName, name, timeout, avoid, dotOptions{})
}

func probeDoT(addr, tlsName, name string, timeout time.Duration, avoid []net.IP, o dotOptions) error {
	if name == "" {
		name = DefaultName
	}
	if timeout <= 0 {
		return errors.New("probe timeout must be positive")
	}
	sni, err := ValidTLSName(tlsName)
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("probe address: %w", err)
	}
	if net.ParseIP(host) == nil {
		return fmt.Errorf("probe address %q must be an IP address: the probe does not resolve names", host)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	d := net.Dialer{}
	if src := sourceAvoiding(addr, avoid); src != nil {
		d.LocalAddr = &net.TCPAddr{IP: src}
	}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	// Closing the raw connection releases everything on every path, including a
	// failed handshake where tls.Conn.Close would not have a session to close.
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	if err := raw.SetDeadline(deadline); err != nil {
		return err
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName:       sni, // SNI and hostname verification, whatever address was dialled
		MinVersion:       tls.VersionTLS12,
		RootCAs:          o.roots, // nil means the system trust store
		VerifyConnection: o.seen,
		// No NextProtos: RFC 7858 needs no ALPN, and offering "dot" makes a server
		// that does not list it refuse the handshake. See checkALPN.
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("TLS handshake with %s (as %s): %w", addr, sni, err)
	}
	defer conn.Close() // close_notify, best effort; the deferred raw.Close is the guarantee
	if err := checkALPN(conn.ConnectionState().NegotiatedProtocol); err != nil {
		return err
	}
	return exchangeFramed(conn, name)
}

// checkALPN separates "no ALPN" from "an incompatible protocol". The probe
// offers no ALPN, so a compliant server negotiates none (accepted: RFC 7858 does
// not define one). A server that nevertheless selects a protocol must select
// "dot"; anything else (h2, http/1.1, doq, ...) means this port is not a DoT
// service and is refused explicitly.
func checkALPN(negotiated string) error {
	switch negotiated {
	case "", ALPNDoT:
		return nil
	}
	return fmt.Errorf("server negotiated the incompatible ALPN protocol %q, not %q", negotiated, ALPNDoT)
}

// ProbeDoTVerified is ProbeDoT with the trust anchors chosen by the caller: nil means the system trust store. It exists so a test
// can trust a synthetic CA; no production path passes anything but nil, and nothing in a spec can reach it. The certificate chain and
// the host name are always verified.
func ProbeDoTVerified(addr, tlsName, name string, timeout time.Duration, roots *x509.CertPool) error {
	return probeDoT(addr, tlsName, name, timeout, nil, dotOptions{roots: roots})
}
