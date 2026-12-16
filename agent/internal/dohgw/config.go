package dohgw

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"adguard-admin/agent/internal/dnsprobe"
)

// Limits bound what one gateway process may consume. Zero values take the
// defaults below; every field has a hard ceiling so a bad spec cannot lift them
// into "unlimited".
type Limits struct {
	MaxHeaderBytes   int `json:"max_header_bytes,omitempty"`
	MaxConns         int `json:"max_conns,omitempty"`
	MaxConnsPerIP    int `json:"max_conns_per_ip,omitempty"`
	MaxInflight      int `json:"max_inflight,omitempty"`
	MaxStreams       int `json:"max_streams,omitempty"`
	HeaderTimeoutS   int `json:"header_timeout_s,omitempty"`
	ReadTimeoutS     int `json:"read_timeout_s,omitempty"`
	WriteTimeoutS    int `json:"write_timeout_s,omitempty"`
	IdleTimeoutS     int `json:"idle_timeout_s,omitempty"`
	UpstreamTimeoutS int `json:"upstream_timeout_s,omitempty"`
}

func (l Limits) withDefaults() (Limits, error) {
	def := func(v *int, d, max int, name string) error {
		if *v == 0 {
			*v = d
		}
		if *v < 1 || *v > max {
			return fmt.Errorf("%s must be between 1 and %d", name, max)
		}
		return nil
	}
	for _, f := range []struct {
		v    *int
		d, m int
		name string
	}{
		{&l.MaxHeaderBytes, 8192, 65536, "max_header_bytes"},
		{&l.MaxConns, 1024, 16384, "max_conns"},
		{&l.MaxConnsPerIP, 64, 1024, "max_conns_per_ip"},
		{&l.MaxInflight, 256, 4096, "max_inflight"},
		{&l.MaxStreams, 32, 250, "max_streams"},
		{&l.HeaderTimeoutS, 5, 30, "header_timeout_s"},
		{&l.ReadTimeoutS, 10, 60, "read_timeout_s"},
		{&l.WriteTimeoutS, 10, 60, "write_timeout_s"},
		{&l.IdleTimeoutS, 30, 300, "idle_timeout_s"},
		{&l.UpstreamTimeoutS, 4, 30, "upstream_timeout_s"},
	} {
		if err := def(f.v, f.d, f.m, f.name); err != nil {
			return l, err
		}
	}
	if l.MaxConnsPerIP > l.MaxConns {
		return l, errors.New("max_conns_per_ip exceeds max_conns")
	}
	return l, nil
}

// Config is the gateway's configuration file.
type Config struct {
	// Listen are explicit "ip:port" addresses, one per client-facing address
	// (the VIPs and, for the direct-node health probe, the backend's own
	// address). A wildcard address is refused: it would conflict with AdGuard
	// Home's own listeners and would expose the gateway on every interface.
	Listen []string `json:"listen"`
	// TLSName is the name the certificate must cover and the only Host the
	// gateway answers to.
	TLSName  string `json:"tls_name"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	// Upstream is AdGuard Home's DNS-over-HTTP endpoint on loopback, for example
	// http://127.0.0.1:3000. Only a loopback IP literal is accepted, and only
	// the fixed path /dns-query is ever requested.
	Upstream string `json:"upstream"`
	// AdminPorts are the AdGuard Home management ports (web UI, its HTTPS
	// port, the first-run wizard port) that must not answer on any
	// client-facing address.
	AdminPorts []int `json:"admin_ports"`
	// StatusFile receives the gateway's readiness as JSON, atomically.
	StatusFile string `json:"status_file,omitempty"`
	// ControlSocket is the unix socket on which the agent (root) pushes renewed certificates (R5).
	// Only uid 0 may use it. Empty disables hot reload: the certificate is then fixed at start.
	ControlSocket string `json:"control_socket,omitempty"`
	Limits        Limits `json:"limits,omitempty"`
	// ProbeClientID is the AdGuard Home ClientID the readiness probe identifies itself with (R6.2.7): the probe is
	// sent to /dns-query/<id> so AdGuard Home can tell it apart from client traffic. Empty keeps the unidentified
	// probe. Genuine client queries never carry it.
	ProbeClientID string `json:"probe_client_id,omitempty"`

	// allowLoopbackListen exists for tests only: nothing in a file can set it.
	allowLoopbackListen bool
}

// Parsed is a validated configuration.
type Parsed struct {
	Config
	ListenAddrs []netip.AddrPort
	UpstreamAP  netip.AddrPort
	Lim         Limits
}

// ParseConfig validates a configuration file strictly.
func ParseConfig(raw []byte) (*Parsed, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("invalid gateway configuration: %w", err)
	}
	return c.Validate()
}

// Validate checks a configuration and resolves its addresses.
func (c Config) Validate() (*Parsed, error) {
	p := &Parsed{Config: c}
	if len(c.Listen) == 0 {
		return nil, errors.New("listen needs at least one address")
	}
	seen := map[netip.AddrPort]bool{}
	for _, l := range c.Listen {
		ap, err := netip.ParseAddrPort(l)
		if err != nil {
			return nil, fmt.Errorf("listen %q: %w (use ip:port, [ipv6]:port)", l, err)
		}
		if ap.Addr().IsUnspecified() {
			return nil, fmt.Errorf("listen %q: a wildcard address is not allowed; list the client-facing addresses", l)
		}
		if ap.Addr().Is4In6() {
			return nil, fmt.Errorf("listen %q: use the plain IPv4 form", l)
		}
		if (ap.Addr().IsLoopback() && !c.allowLoopbackListen) || ap.Addr().IsMulticast() {
			return nil, fmt.Errorf("listen %q: a client-facing address cannot be loopback or multicast", l)
		}
		if ap.Port() == 0 {
			return nil, fmt.Errorf("listen %q: port 0", l)
		}
		if seen[ap] {
			return nil, fmt.Errorf("listen %q is listed twice", l)
		}
		seen[ap] = true
		p.ListenAddrs = append(p.ListenAddrs, ap)
	}
	name, err := dnsprobe.ValidTLSName(c.TLSName)
	if err != nil {
		return nil, fmt.Errorf("tls_name: %w", err)
	}
	p.TLSName = name
	if c.CertFile == "" || c.KeyFile == "" {
		return nil, errors.New("cert_file and key_file are required")
	}
	for _, f := range []string{c.CertFile, c.KeyFile} {
		if strings.ContainsAny(f, "\x00\n\r") {
			return nil, errors.New("certificate path has control characters")
		}
	}
	u, err := url.Parse(c.Upstream)
	if err != nil || u.Scheme != "http" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("upstream %q must be http://<loopback ip>:<port>", c.Upstream)
	}
	host, port := u.Hostname(), u.Port()
	ip, perr := netip.ParseAddr(host)
	pn, nerr := strconv.Atoi(port)
	if perr != nil || nerr != nil || !ip.IsLoopback() || pn < 1 || pn > 65535 {
		return nil, fmt.Errorf("upstream %q must be a loopback IP literal with a port: the gateway never forwards anywhere else", c.Upstream)
	}
	p.UpstreamAP = netip.AddrPortFrom(ip, uint16(pn))
	if c.ControlSocket != "" {
		if !filepath.IsAbs(c.ControlSocket) || len(c.ControlSocket) > 100 || strings.ContainsAny(c.ControlSocket, "\x00\n\r") || filepath.Clean(c.ControlSocket) != c.ControlSocket {
			return nil, errors.New("control_socket must be a clean absolute path of at most 100 characters")
		}
	}
	for _, port := range c.AdminPorts {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("admin port %d out of range", port)
		}
		for _, ap := range p.ListenAddrs {
			if int(ap.Port()) == port {
				return nil, fmt.Errorf("listen port %d is also an AdGuard Home management port", port)
			}
		}
	}
	if len(c.AdminPorts) == 0 {
		return nil, errors.New("admin_ports must list the AdGuard Home management ports to guard")
	}
	if c.ProbeClientID != "" {
		if err := ValidProbeClientID(c.ProbeClientID); err != nil {
			return nil, fmt.Errorf("probe_client_id: %w", err)
		}
	}
	if p.Lim, err = c.Limits.withDefaults(); err != nil {
		return nil, err
	}
	return p, nil
}

var probeIDRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidProbeClientID accepts what AdGuard Home accepts as a ClientID path element: a lower-case DNS label.
// Anything else would be refused by AdGuard Home or alter the request path.
func ValidProbeClientID(id string) error {
	if !probeIDRE.MatchString(id) {
		return errors.New("must be a lower-case label of letters, digits and hyphens, at most 63 characters, not starting or ending with a hyphen")
	}
	return nil
}

// durations
func (l Limits) header() time.Duration   { return time.Duration(l.HeaderTimeoutS) * time.Second }
func (l Limits) read() time.Duration     { return time.Duration(l.ReadTimeoutS) * time.Second }
func (l Limits) write() time.Duration    { return time.Duration(l.WriteTimeoutS) * time.Second }
func (l Limits) idle() time.Duration     { return time.Duration(l.IdleTimeoutS) * time.Second }
func (l Limits) upstream() time.Duration { return time.Duration(l.UpstreamTimeoutS) * time.Second }

// hostOnly strips an optional port from a Host header value.
func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}
