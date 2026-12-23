package dnsprobe

// DNS-over-HTTPS health probe (RFC 8484) for the gateway on each backend.
//
// The director probes each backend's OWN address, never the load-balanced VIP:
// it connects to that address, verifies the certificate for the configured name
// against the system trust store, sends one real DoH query and validates the
// DNS response. It then makes a negative request for an administration path and
// requires a refusal, so a gateway that is up but exposes AdGuard Home's
// management interface does not pass. A pass therefore proves the whole chain
// (TLS, gateway, local AdGuard Home), not that a port is open.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"time"
)

type dohOptions struct {
	roots *x509.CertPool                  // nil: the system trust store
	seen  func(tls.ConnectionState) error // called after the normal verification succeeded; nil in the ordinary probes
}

// DoH is the transport name of the probe; it is deliberately not accepted by
// ParseProto, so no caller can reach it by accident through the plain probes.
const DoH = "doh"

// ProbeDoH checks one DoH endpoint at addr (an IP literal and port).
func ProbeDoH(addr, tlsName, name string, timeout time.Duration, avoid []net.IP) error {
	return probeDoH(addr, tlsName, name, timeout, avoid, dohOptions{})
}

func probeDoH(addr, tlsName, name string, timeout time.Duration, avoid []net.IP, o dohOptions) error {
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
	src := sourceAvoiding(addr, avoid)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{}
			if src != nil {
				d.LocalAddr = &net.TCPAddr{IP: src}
			}
			return d.DialContext(ctx, "tcp", addr) // the URL never chooses the destination
		},
		TLSClientConfig:    &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12, RootCAs: o.roots, VerifyConnection: o.seen},
		ForceAttemptHTTP2:  true,
		DisableKeepAlives:  true,
		DisableCompression: true,
		Proxy:              nil,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return err
	}
	id := binary.BigEndian.Uint16(idb[:])
	query := Query(id, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+sni+"/dns-query", bytes.NewReader(query))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("DoH request to %s (as %s): %w", addr, sni, err)
	}
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, 65536))
	resp.Body.Close()
	if rerr != nil {
		return fmt.Errorf("reading the DoH response: %w", rerr)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the gateway answered HTTP %d, not 200", resp.StatusCode)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/dns-message" {
		return fmt.Errorf("the gateway answered content type %q, not application/dns-message", resp.Header.Get("Content-Type"))
	}
	if err := ValidTCP(body, id, query); err != nil {
		return fmt.Errorf("invalid DNS response: %w", err)
	}
	// Negative check: an administration path must be refused.
	for _, p := range []string{"/control/status", "/"} {
		nreq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+sni+p, nil)
		if err != nil {
			return err
		}
		nreq.URL = &url.URL{Scheme: "https", Host: sni, Path: p}
		nresp, err := client.Do(nreq)
		if err != nil {
			return fmt.Errorf("negative check %s: %w", p, err)
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(nresp.Body, 4096))
		nresp.Body.Close()
		switch nresp.StatusCode {
		case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
		default:
			return fmt.Errorf("the management path %s answered HTTP %d instead of a refusal", p, nresp.StatusCode)
		}
		if nresp.Header.Get("WWW-Authenticate") != "" {
			return fmt.Errorf("the management path %s asks for credentials: the interface is exposed", p)
		}
	}
	return nil
}
