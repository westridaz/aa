package dohgw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// forwarder is the only path to AdGuard Home. It dials one fixed loopback
// address whatever the request says, requests one fixed path, follows no
// redirects, and sends a fixed, minimal header set.
type forwarder struct {
	client  *http.Client
	url     string
	host    string
	timeout time.Duration
}

func newForwarder(up netip.AddrPort, timeout time.Duration) *forwarder {
	fixed := up.String()
	tr := &http.Transport{
		// The target of a request never chooses the destination.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", fixed)
		},
		Proxy:                 nil,
		DisableCompression:    true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     false,
	}
	return &forwarder{
		client: &http.Client{
			Transport:     tr,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		url:     "http://" + fixed + queryPath,
		host:    fixed,
		timeout: timeout,
	}
}

// exchange sends one validated query to AdGuard Home on behalf of client and
// returns the validated response and a sanitised Cache-Control value.
//
// Client identity: AdGuard Home trusts X-Forwarded-For and X-Real-IP only from
// the addresses in its trusted_proxies, which the agent limits to loopback.
// Both are set here from the connection's real peer address (IPVS direct
// routing preserves it); nothing the client sent is carried over, because the
// outbound request is built from scratch.
func (f *forwarder) exchange(ctx context.Context, msg []byte, id int, client netip.Addr) ([]byte, string, error) {
	return f.exchangeURL(ctx, f.url, msg, id, client)
}

// probeURL is the identified readiness path: /dns-query/<ClientID>. Only the gateway's own probe uses it, and the
// id was validated as a DNS label when the configuration was loaded.
func (f *forwarder) probeURL(clientID string) string { return f.url + "/" + clientID }

func (f *forwarder) exchangeURL(ctx context.Context, target string, msg []byte, id int, client netip.Addr) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(msg))
	if err != nil {
		return nil, "", err
	}
	req.Host = f.host
	req.Header.Set("Content-Type", dnsMessageType)
	req.Header.Set("Accept", dnsMessageType)
	req.Header.Set("X-Forwarded-For", client.String())
	req.Header.Set("X-Real-IP", client.String())
	req.Header.Set("User-Agent", "adguard-admin-doh-gateway")
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Never relay an upstream error page: it could be an administration page.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, "", fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMessage+1))
	if err != nil {
		return nil, "", err
	}
	if len(body) > MaxMessage {
		return nil, "", errors.New("upstream response too large")
	}
	if err := ValidateResponse(body, id); err != nil {
		return nil, "", err
	}
	cc := resp.Header.Get("Cache-Control")
	if !maxAgeRE.MatchString(cc) {
		cc = ""
	}
	return body, cc, nil
}
