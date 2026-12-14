package dohgw

// The exposure guard (R3.3). The gateway is client-facing; AdGuard Home's
// management interface must not be reachable through any client-facing address.
// Two independent checks, both run on every readiness cycle:
//
//  1. no management port answers on a client-facing address (a wildcard bind of
//     the web UI or of AdGuard's HTTPS port would, because the VIPs are
//     assigned locally on the backend);
//  2. the gateway's own listeners answer administration paths, including
//     encoded and dot-segment forms, with a refusal and nothing that looks like
//     AdGuard Home. The self-probe verifies the TLS name and the served
//     certificate; it is pinned to the gateway's own leaf and skips nothing.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// AdminProbePaths are requested on the gateway's own listeners. Raw forms are
// sent unmodified (as url.URL.Opaque) so nothing cleans them on the way.
var AdminProbePaths = []string{
	"/",
	"/control/status",
	"/login.html",
	"/install.html",
	"/dns-query/",
	"/dns-query/../control/status",
	"/%2e%2e/control/status",
	"/dns-query%2f..%2fcontrol%2fstatus",
	"//control/status",
	"/control/status;a=b",
}

// Guard holds what the checks need; Dial and Now are replaceable for tests.
type Guard struct {
	ClientAddrs []netip.Addr
	Listen      []netip.AddrPort
	AdminPorts  []int
	mu          sync.Mutex
	TLSName     string
	Leaf        func() *x509.Certificate
	Dial        func(ctx context.Context, network, addr string) (net.Conn, error)
}

// ExposureError is a failed guard; Class is a fixed vocabulary word.
type ExposureError struct{ Class, Detail string }

func (e *ExposureError) Error() string { return e.Class + ": " + e.Detail }

// addAdminPort adds a port to check while the gateway runs (test hook; production sets them at start).
func (g *Guard) addAdminPort(p int) {
	g.mu.Lock()
	g.AdminPorts = append(append([]int(nil), g.AdminPorts...), p)
	g.mu.Unlock()
}

// clone returns an independent guard with the same settings (test helper).
func (g *Guard) clone() Guard {
	return Guard{ClientAddrs: g.ClientAddrs, Listen: g.Listen, AdminPorts: g.adminPorts(), TLSName: g.TLSName, Leaf: g.Leaf, Dial: g.Dial}
}

func (g *Guard) adminPorts() []int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.AdminPorts
}

func (g *Guard) dial(ctx context.Context, addr string) (net.Conn, error) {
	if g.Dial != nil {
		return g.Dial(ctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

// Check runs both checks. A nil error means the guard passed.
func (g *Guard) Check(ctx context.Context) error {
	for _, a := range g.ClientAddrs {
		for _, p := range g.adminPorts() {
			cctx, cancel := context.WithTimeout(ctx, time.Second)
			c, err := g.dial(cctx, net.JoinHostPort(a.String(), strconv.Itoa(p)))
			cancel()
			if err == nil {
				_ = c.Close()
				return &ExposureError{"management_port", fmt.Sprintf("port %d answers on the client-facing address %s", p, a)}
			}
		}
	}
	leaf := g.Leaf()
	if leaf == nil {
		return &ExposureError{"no_certificate", "the self-probe needs the serving certificate"}
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	for _, ap := range g.Listen {
		if err := g.probeListener(ctx, ap, pool); err != nil {
			return err
		}
	}
	return nil
}

func (g *Guard) probeListener(ctx context.Context, ap netip.AddrPort, pool *x509.CertPool) error {
	tr := &http.Transport{
		DialContext: func(c context.Context, network, _ string) (net.Conn, error) { return g.dial(c, ap.String()) },
		TLSClientConfig: &tls.Config{
			ServerName: g.TLSName, RootCAs: pool, MinVersion: tls.VersionTLS12,
		},
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, p := range AdminProbePaths {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, "https://"+g.TLSName+"/", nil)
		if err != nil {
			cancel()
			return &ExposureError{"internal", "cannot build the probe request"}
		}
		req.URL = &url.URL{Scheme: "https", Host: g.TLSName, Opaque: "//" + g.TLSName + p}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			return &ExposureError{"listener", "the gateway listener " + ap.String() + " did not complete a verified request"}
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		resp.Body.Close()
		cancel()
		switch resp.StatusCode {
		case http.StatusBadRequest, http.StatusNotFound, http.StatusMethodNotAllowed:
		default:
			return &ExposureError{"admin_path", fmt.Sprintf("%s answered %d on %s", p, resp.StatusCode, ap)}
		}
		if resp.Header.Get("WWW-Authenticate") != "" || resp.Header.Get("Set-Cookie") != "" ||
			strings.Contains(strings.ToLower(string(body)), "adguard") {
			return &ExposureError{"admin_path", p + " looks like the management interface on " + ap.String()}
		}
	}
	return nil
}
