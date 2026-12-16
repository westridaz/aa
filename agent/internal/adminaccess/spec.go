// Package adminaccess is the managed AdGuard Home administration forwarder (R6.2.4).
//
// It is one small listener set inside the agent, not a second reverse proxy product. A listener binds ONE
// explicit address and port, accepts connections only from explicitly trusted networks, and forwards HTTP to
// a fixed upstream:
//
//	direct listener  a backend's own LAN address  ->  AdGuard Home on loopback (127.0.0.1:<web_port>)
//	vip listener     a director's VIP address     ->  the SELECTED backend's direct listener
//
// The VIP path never enters the kernel IPVS tables, so a management failure cannot remove a healthy DNS
// virtual service, and it never uses the DoH gateway or the client-facing DNS listeners. The backend can tell
// the two paths apart without guessing: a VIP-routed request arrives from the director's address (a proxied
// connection), a direct one from the operator's own.
package adminaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Capability is listed in the agent's /v1/info once this code is present.
const Capability = "admin-access.v1"

// CapabilityV2 is listed once this build can serve managed HTTPS identities, require client certificates on the
// internal hop and redirect HTTP to HTTPS (R6.2.6). The manager never sends those features to an agent without it.
const CapabilityV2 = "admin-access.v2"

const (
	KindDirect = "direct" // backend address -> loopback AdGuard Home
	KindVIP    = "vip"    // director VIP address -> the selected backend's direct listener
	// KindRedirect answers every request with a redirect to the https listener it names. It never forwards anything.
	KindRedirect = "redirect"

	// Certificate sources of an https listener.
	CertLegacy     = ""           // the spec's cert_file/key_file (the agent's encrypted-DNS certificate generation)
	CertManagement = "management" // the managed server identity (management CA, IP and DNS names the manager authorized)
	CertHop        = "hop"        // the hop-server identity; clients must present a hop-client identity (mutual TLS)
	MaxListeners   = 8
)

// ReservedPorts are never usable for administration: DNS, DoT/DoQ, DoH, the AdGuard Home installer and default
// UI port, the agent's own API and its alternatives. The agent adds its configured port at run time.
var ReservedPorts = map[int]string{
	22: "SSH", 53: "DNS", 80: "HTTP", 443: "DoH/HTTPS", 784: "DoQ (alternative)", 853: "DoT/DoQ", 3000: "AdGuard Home's own interface (loopback only)",
	5443: "DoH/DoQ (AdGuard Home)", 8053: "DNS (alternative)", 8443: "the agent API", 8853: "DoQ (alternative)",
}

// Listener is one administration endpoint.
type Listener struct {
	Name            string   `json:"name"`
	Kind            string   `json:"kind"`
	Bind            string   `json:"bind"`
	Port            int      `json:"port"`
	Scheme          string   `json:"scheme"` // http or https (https needs the managed certificate)
	Trusted         []string `json:"trusted"`
	Upstream        string   `json:"upstream"`                    // host:port
	UpstreamScheme  string   `json:"upstream_scheme,omitempty"`   // http (default) or https
	UpstreamTLSName string   `json:"upstream_tls_name,omitempty"` // verified name for an https upstream
	// UpstreamSource pins the local address a vip listener dials the backend from, so the backend can trust that one
	// address (the director's own) and nothing else. Only for vip listeners; same family as the upstream.
	UpstreamSource string `json:"upstream_source,omitempty"`

	// R6.2.6. Cert chooses the identity an https listener presents (see CertLegacy, CertManagement, CertHop).
	Cert string `json:"cert,omitempty"`
	// HopClients are the only client identities (aa-mgmt-hop://zone/<zone>/director/<agent>) a CertHop listener accepts.
	// A valid certificate of the hop CA that is not in this list opens nothing.
	HopClients []string `json:"hop_clients,omitempty"`
	// UpstreamMTLS makes a vip listener reach the backend over mutual TLS only: the backend must present
	// UpstreamIdentity under the hop CA, and this host presents its hop-client identity. There is no http fallback.
	UpstreamMTLS     bool   `json:"upstream_mtls,omitempty"`
	UpstreamIdentity string `json:"upstream_identity,omitempty"` // aa-mgmt-hop://backend/<agent id>
	// RedirectTo is, for a redirect listener, the NAME of the https listener of this spec that requests are sent to. The
	// destination is built from that listener's own address and port, never from the request.
	RedirectTo string `json:"redirect_to,omitempty"`
}

// Spec is the desired state. Disabled means no listener at all.
type Spec struct {
	Enabled   bool       `json:"enabled"`
	Listeners []Listener `json:"listeners"`
	CertFile  string     `json:"cert_file,omitempty"`
	KeyFile   string     `json:"key_file,omitempty"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// ParseSpec decodes strictly: an unknown field is an error, never ignored.
func ParseSpec(raw []byte) (*Spec, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var s Spec
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("invalid admin_access spec: %w", err)
	}
	if dec.More() {
		return nil, errors.New("invalid admin_access spec: trailing data")
	}
	return &s, nil
}

// Validate refuses anything that could expose administration implicitly. extraReserved adds the agent's own
// configured port.
func (s *Spec) Validate(extraReserved ...int) error {
	if !s.Enabled {
		if len(s.Listeners) > 0 {
			return errors.New("a disabled admin_access spec must not list listeners")
		}
		return nil
	}
	if len(s.Listeners) == 0 {
		return errors.New("listeners: at least one is required when enabled")
	}
	if len(s.Listeners) > MaxListeners {
		return fmt.Errorf("listeners: at most %d", MaxListeners)
	}
	reserved := map[int]string{}
	for p, w := range ReservedPorts {
		reserved[p] = w
	}
	for _, p := range extraReserved {
		reserved[p] = "the agent API"
	}
	names := map[string]bool{}
	ends := map[string]bool{}
	for i := range s.Listeners {
		l := &s.Listeners[i]
		if !nameRE.MatchString(l.Name) {
			return fmt.Errorf("listeners[%d].name: lowercase letters, digits and dashes only", i)
		}
		if names[l.Name] {
			return fmt.Errorf("listeners: duplicate name %q", l.Name)
		}
		names[l.Name] = true
		if l.Kind != KindDirect && l.Kind != KindVIP && l.Kind != KindRedirect {
			return fmt.Errorf("%s: kind must be %q, %q or %q", l.Name, KindDirect, KindVIP, KindRedirect)
		}
		ip, err := netip.ParseAddr(l.Bind)
		if err != nil || ip.Zone() != "" {
			return fmt.Errorf("%s: bind must be one explicit IP address (a wildcard or a name is refused)", l.Name)
		}
		if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalMulticast() {
			return fmt.Errorf("%s: bind %s is not an explicit unicast address (wildcard, loopback and multicast are refused)", l.Name, l.Bind)
		}
		if why, bad := reserved[l.Port]; bad {
			return fmt.Errorf("%s: port %d is reserved for %s", l.Name, l.Port, why)
		}
		if l.Port < 1024 || l.Port > 65535 {
			return fmt.Errorf("%s: port must be 1024-65535", l.Name)
		}
		key := net.JoinHostPort(ip.String(), fmt.Sprint(l.Port))
		if ends[key] {
			return fmt.Errorf("%s: %s is used by another listener of this spec", l.Name, key)
		}
		ends[key] = true
		if l.Scheme != "http" && l.Scheme != "https" {
			return fmt.Errorf("%s: scheme must be http or https", l.Name)
		}
		if err := validateTLS(s, l); err != nil {
			return err
		}
		if len(l.Trusted) == 0 {
			return fmt.Errorf("%s: trusted networks are required: administration is never open to everyone", l.Name)
		}
		for _, c := range l.Trusted {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return fmt.Errorf("%s: trusted %q is not a CIDR network", l.Name, c)
			}
			if p.Bits() == 0 {
				return fmt.Errorf("%s: trusted %q would allow every address; list the actual management networks", l.Name, c)
			}
		}
		if l.Kind == KindRedirect {
			if err := validateRedirect(s, l, ip); err != nil {
				return err
			}
			continue
		}
		if err := validateUpstream(l, ip); err != nil {
			return err
		}
	}
	return nil
}

func validateTLS(s *Spec, l *Listener) error {
	switch l.Cert {
	case CertLegacy:
		if l.Scheme == "https" && (s.CertFile == "" || s.KeyFile == "") {
			return fmt.Errorf("%s: https needs cert_file and key_file (the managed certificate)", l.Name)
		}
	case CertManagement:
		if l.Scheme != "https" || l.Kind == KindRedirect {
			return fmt.Errorf("%s: cert %q is for an https administration listener", l.Name, l.Cert)
		}
	case CertHop:
		if l.Scheme != "https" || l.Kind != KindDirect {
			return fmt.Errorf("%s: cert %q is for the https hop listener of a backend", l.Name, l.Cert)
		}
		if len(l.HopClients) == 0 {
			return fmt.Errorf("%s: a hop listener needs hop_clients: the director identities allowed to use it", l.Name)
		}
	default:
		return fmt.Errorf("%s: cert must be empty, %q or %q", l.Name, CertManagement, CertHop)
	}
	if l.Cert != CertHop && len(l.HopClients) > 0 {
		return fmt.Errorf("%s: hop_clients only applies to a hop listener", l.Name)
	}
	for _, id := range l.HopClients {
		if !strings.HasPrefix(id, "aa-mgmt-hop://zone/") || strings.ContainsAny(id, " \t\r\n") {
			return fmt.Errorf("%s: hop_clients entry %q is not a director identity (aa-mgmt-hop://zone/<zone>/director/<agent>)", l.Name, id)
		}
	}
	return nil
}

func validateRedirect(s *Spec, l *Listener, bind netip.Addr) error {
	if l.Scheme != "http" {
		return fmt.Errorf("%s: a redirect listener is plain http by definition (it only answers with a redirect)", l.Name)
	}
	if l.Upstream != "" || l.UpstreamScheme != "" || l.UpstreamTLSName != "" || l.UpstreamSource != "" || l.UpstreamMTLS || l.Cert != "" {
		return fmt.Errorf("%s: a redirect listener forwards nothing and has no upstream or certificate", l.Name)
	}
	var tgt *Listener
	for i := range s.Listeners {
		if s.Listeners[i].Name == l.RedirectTo {
			tgt = &s.Listeners[i]
		}
	}
	if tgt == nil {
		return fmt.Errorf("%s: redirect_to must name an https listener of this specification", l.Name)
	}
	if tgt.Scheme != "https" || tgt.Kind == KindRedirect || tgt.Cert == CertHop {
		return fmt.Errorf("%s: redirect_to %q is not an https administration listener", l.Name, l.RedirectTo)
	}
	if tgt.Bind != l.Bind {
		return fmt.Errorf("%s: the redirect listener and its https target must use the same address (%s vs %s)", l.Name, l.Bind, tgt.Bind)
	}
	return nil
}

func validateUpstream(l *Listener, bind netip.Addr) error {
	if l.RedirectTo != "" {
		return fmt.Errorf("%s: redirect_to only applies to a redirect listener", l.Name)
	}
	host, port, err := net.SplitHostPort(l.Upstream)
	if err != nil {
		return fmt.Errorf("%s: upstream must be host:port", l.Name)
	}
	up, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%s: upstream host must be an IP address", l.Name)
	}
	var pn int
	if _, err := fmt.Sscanf(port, "%d", &pn); err != nil || pn < 1 || pn > 65535 {
		return fmt.Errorf("%s: upstream port is invalid", l.Name)
	}
	switch l.Kind {
	case KindDirect:
		if !up.IsLoopback() {
			return fmt.Errorf("%s: a direct listener forwards to AdGuard Home on loopback only (%s is not loopback)", l.Name, host)
		}
	case KindVIP:
		if up.IsLoopback() || up.IsUnspecified() || up.IsMulticast() {
			return fmt.Errorf("%s: a vip listener forwards to the selected backend's address, not %s", l.Name, host)
		}
		if up == bind {
			return fmt.Errorf("%s: the upstream must not be the listener's own address", l.Name)
		}
	}
	if l.UpstreamSource != "" {
		if l.Kind != KindVIP {
			return fmt.Errorf("%s: upstream_source only applies to a vip listener", l.Name)
		}
		src, err := netip.ParseAddr(l.UpstreamSource)
		if err != nil || src.IsUnspecified() || src.IsLoopback() || src.Is4() != up.Is4() {
			return fmt.Errorf("%s: upstream_source must be an explicit unicast address of the upstream's family", l.Name)
		}
	}
	if l.UpstreamMTLS {
		if l.Kind != KindVIP {
			return fmt.Errorf("%s: upstream_mtls only applies to a vip listener", l.Name)
		}
		if l.UpstreamScheme != "https" {
			return fmt.Errorf("%s: upstream_mtls needs upstream_scheme https (there is no plaintext fallback)", l.Name)
		}
		if n, err := netip.ParseAddr(l.UpstreamTLSName); err != nil || n != up {
			return fmt.Errorf("%s: with upstream_mtls the verified name must be the backend's own IP address (%s)", l.Name, host)
		}
		if !strings.HasPrefix(l.UpstreamIdentity, "aa-mgmt-hop://backend/") {
			return fmt.Errorf("%s: upstream_identity must be the backend's hop identity (aa-mgmt-hop://backend/<agent>)", l.Name)
		}
	} else if l.UpstreamIdentity != "" {
		return fmt.Errorf("%s: upstream_identity only applies with upstream_mtls", l.Name)
	}
	switch l.UpstreamScheme {
	case "", "http":
		if l.UpstreamTLSName != "" {
			return fmt.Errorf("%s: upstream_tls_name only applies to an https upstream", l.Name)
		}
	case "https":
		if strings.TrimSpace(l.UpstreamTLSName) == "" {
			return fmt.Errorf("%s: an https upstream needs upstream_tls_name (the certificate name is always verified)", l.Name)
		}
	default:
		return fmt.Errorf("%s: upstream_scheme must be http or https", l.Name)
	}
	return nil
}

// Endpoint renders the URL of a listener the way an operator opens it.
func (l *Listener) Endpoint() string {
	return l.Scheme + "://" + net.JoinHostPort(l.Bind, fmt.Sprint(l.Port))
}

// Sorted returns the listeners in name order (deterministic hashes and status).
func (s *Spec) Sorted() []Listener {
	out := append([]Listener(nil), s.Listeners...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
