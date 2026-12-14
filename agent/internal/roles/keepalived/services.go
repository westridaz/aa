package keepalived

// The explicit virtual-service model (`ipvs.services`).
//
// The legacy model builds every virtual service from ports x protocols, which
// cannot say "TCP 443, TCP 853 and UDP 853 but not UDP 443". The explicit model
// lists the services. It is selected by the presence of `ipvs.services`:
//
//	absent    legacy: ipvs.ports x ipvs.protocols (the default, unchanged)
//	null      rejected: ambiguous, send a list or omit the key
//	[]        valid: explicitly no virtual services (the VIPs stay up, nothing is balanced)
//	[ ... ]   exactly these services
//
// With `services` present, `ports` and `protocols` must be absent.
//
// In direct routing the kernel cannot remap ports, so a virtual service and its
// real servers share one port: an explicit service renders its real servers on
// the service port and ignores the backend's own `port`.

import (
	"adguard-admin/agent/internal/activation"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"adguard-admin/agent/internal/capabilities"
	"adguard-admin/agent/internal/dnsprobe"
)

// IPVSService is one virtual service of the explicit model.
type IPVSService struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`  // dns, dot, doh or doq
	Proto string `json:"proto"` // udp or tcp
	Port  int    `json:"port"`
	// TLSName is the DNS name used for SNI and certificate verification when a
	// dot service is health-checked. Required for dot, refused for other kinds.
	// The probe connects to the backend IP and never resolves this name.
	TLSName string `json:"tls_name,omitempty"`
	// Enabled false keeps the entry in the specification but renders nothing for
	// it: no virtual server, and so nothing left behind in the kernel table.
	Enabled bool `json:"enabled"`
}

// kindRule says what a service kind may be.
type kindRule struct {
	protos     []string
	fixedPort  int    // 0: any port
	encrypted  bool   // not available yet, see kindAvailable
	capability string // the capability a spec using this kind must declare ("" for plain DNS)
	rank       int    // canonical render order
}

var kinds = map[string]kindRule{
	"dns": {protos: []string{"udp", "tcp"}, fixedPort: 53, rank: 0},
	"doh": {protos: []string{"tcp"}, encrypted: true, capability: capabilities.IPVSDoHV1, rank: 1},
	"dot": {protos: []string{"tcp"}, encrypted: true, capability: capabilities.IPVSDoTProbeV1, rank: 2},
	"doq": {protos: []string{"udp"}, fixedPort: 853, encrypted: true, capability: capabilities.IPVSDoQV1, rank: 3},
}

// encryptedKindsAvailable gates dot, doh and doq. They are modelled, validated
// and rendered, but a production agent refuses them: they have no health probe
// yet (the plain DNS probe says nothing about TLS or QUIC) and the DoH gateway
// that keeps AdGuard's administration interface off the VIP does not exist.
// Only tests switch this on. The checkpoint that delivers the probes and the
// gateway is the one that changes the default.
var encryptedKindsAvailable = false

// dotAvailable lifts the lock for the dot kind alone (R2). It is false in every
// production build, so DoT is implemented and tested but refused on a real host;
// doh and doq stay refused even when it is true. Only tests switch it on.
var dotAvailable = false

// dohAvailable lifts the lock for the doh kind alone (R3). It is false in every
// production build: the gateway, its probe and its renderer exist, but R5 (certificate
// hot reload, validation and last-known-good retention) is not delivered, so a real
// host still refuses DoH. dot and doq stay refused even when it is true. Only tests
// switch it on.
var dohAvailable = false

// doqAvailable lifts the lock for the doq kind alone (R4). It is false in every
// production build: the native DoQ probe, renderer and validation exist, but the
// live qualification of DoQ through IPVS (and R5's live certificate acceptance)
// is open, so a real host still refuses DoQ. dot and doh stay refused even when
// it is true, and it lifts neither of their locks. Only tests switch it on.
var doqAvailable = false

// kindAvailable says whether this build may apply a service of this kind. Each
// encrypted kind is gated on its own: lifting DoT does not lift DoH or DoQ.
func kindAvailable(kind string) bool {
	if !kinds[kind].encrypted {
		return true
	}
	return encryptedKindsAvailable || (kind == "dot" && dotAvailable) || (kind == "doh" && dohAvailable) || (kind == "doq" && doqAvailable) || (kinds[kind].encrypted && activation.Authorized(kind))
}

func init() {
	// The effective capability list includes each encrypted kind only while its own lock
	// or an operator authorization allows it.
	capabilities.RegisterDynamic(func() []string {
		var out []string
		for kind, rule := range kinds {
			if rule.encrypted && kindAvailable(kind) {
				out = append(out, rule.capability)
			}
		}
		return out
	})
}

// capabilityAvailable says whether this build lists the capability: the one of
// each encrypted kind follows that kind's own lock.
func capabilityAvailable(name string) bool {
	for kind, rule := range kinds {
		if rule.capability == name {
			return kindAvailable(kind)
		}
	}
	return false
}

var serviceIDRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// rawService is the wire form; Enabled is a pointer so "absent" means true.
type rawService struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Proto   string `json:"proto"`
	Port    int    `json:"port"`
	TLSName string `json:"tls_name"`
	Enabled *bool  `json:"enabled"`
}

// parseServices validates the `ipvs.services` value. present is false when the
// key was absent; the caller then keeps the legacy model.
func parseServices(raw json.RawMessage) (list []IPVSService, present bool, err error) {
	if len(raw) == 0 {
		return nil, false, nil
	}
	if string(bytes.TrimSpace(raw)) == "null" {
		return nil, true, errors.New("ipvs.services is null: send a list of services, or omit it to use ipvs.ports and ipvs.protocols")
	}
	var in []rawService
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, true, fmt.Errorf("ipvs.services must be a list of {id, kind, proto, port, enabled}: %w", err)
	}
	ids := map[string]bool{}
	slots := map[string]string{} // "proto port" -> id
	list = []IPVSService{}
	for i, s := range in {
		where := fmt.Sprintf("ipvs.services[%d]", i)
		if !serviceIDRE.MatchString(s.ID) {
			return nil, true, fmt.Errorf("%s: id %q must match [a-z][a-z0-9-]{0,31}", where, s.ID)
		}
		if ids[s.ID] {
			return nil, true, fmt.Errorf("%s: service id %q is duplicated", where, s.ID)
		}
		ids[s.ID] = true
		rule, ok := kinds[s.Kind]
		if !ok {
			return nil, true, fmt.Errorf("%s (%s): unsupported service kind %q (supported: dns, dot, doh, doq)", where, s.ID, s.Kind)
		}
		proto := strings.ToLower(s.Proto)
		if !protocols[proto] {
			return nil, true, fmt.Errorf("%s (%s): proto %q must be udp or tcp", where, s.ID, s.Proto)
		}
		okProto := false
		for _, p := range rule.protos {
			okProto = okProto || p == proto
		}
		if !okProto {
			return nil, true, fmt.Errorf("%s (%s): kind %s runs over %s, not %s", where, s.ID, s.Kind, strings.Join(rule.protos, " or "), proto)
		}
		if s.Port < 1 || s.Port > 65535 {
			return nil, true, fmt.Errorf("%s (%s): port %d is not a port", where, s.ID, s.Port)
		}
		if rule.fixedPort != 0 && s.Port != rule.fixedPort {
			if s.Kind == "dns" {
				return nil, true, fmt.Errorf("%s (%s): plain DNS stays on port %d", where, s.ID, rule.fixedPort)
			}
			return nil, true, fmt.Errorf("%s (%s): native DoQ stays on UDP port %d (RFC 9250)", where, s.ID, rule.fixedPort)
		}
		slot := fmt.Sprintf("%s %d", proto, s.Port)
		if other, clash := slots[slot]; clash {
			return nil, true, fmt.Errorf("%s (%s): %s port %d is already used by service %q", where, s.ID, strings.ToUpper(proto), s.Port, other)
		}
		slots[slot] = s.ID
		if rule.encrypted && !kindAvailable(s.Kind) {
			return nil, true, fmt.Errorf("%s (%s): %s services are not available in this agent build (encrypted DNS services are locked until the activation requirements are met)", where, s.ID, s.Kind)
		}
		tlsName := ""
		switch {
		case s.Kind == "dot":
			var err error
			if tlsName, err = dnsprobe.ValidTLSName(s.TLSName); err != nil {
				return nil, true, fmt.Errorf("%s (%s): tls_name: %w", where, s.ID, err)
			}
		case (s.Kind == "doh" || s.Kind == "doq") && s.TLSName != "":
			// Optional for doh and doq: with a name the service gets its native probe
			// (the DoH gateway probe, or the DoQ probe against the backend); without one
			// it keeps failing closed, because an endpoint cannot be verified unnamed.
			var err error
			if tlsName, err = dnsprobe.ValidTLSName(s.TLSName); err != nil {
				return nil, true, fmt.Errorf("%s (%s): tls_name: %w", where, s.ID, err)
			}
		case s.TLSName != "":
			return nil, true, fmt.Errorf("%s (%s): tls_name only applies to dot, doh and doq services", where, s.ID)
		}
		enabled := s.Enabled == nil || *s.Enabled
		list = append(list, IPVSService{ID: s.ID, Kind: s.Kind, Proto: proto, Port: s.Port, TLSName: tlsName, Enabled: enabled})
	}
	return list, true, nil
}

// checkRequires refuses a requirement this build does not know, and a spec
// that uses the explicit model without declaring it.
func checkRequires(requires []string, explicit bool, needed []string) error {
	declared := map[string]bool{}
	for _, c := range requires {
		// The DoT probe capability exists only while the encrypted lock is lifted (tests).
		if !capabilitySupported(c) {
			return fmt.Errorf("this agent does not support the required capability %q (it supports: %s)", c, strings.Join(capabilities.Supported(), ", "))
		}
		declared[c] = true
	}
	if explicit && !declared[capabilities.IPVSServicesV1] {
		return fmt.Errorf("ipvs.services needs requires: [%q]", capabilities.IPVSServicesV1)
	}
	for _, c := range needed {
		if !declared[c] {
			return fmt.Errorf("this service kind needs requires: [%q]", c)
		}
	}
	return nil
}

// ipvsSvc is one virtual service as the renderer and the drain code see it,
// whichever model produced it.
type ipvsSvc struct {
	id       string
	kind     string
	tlsName  string
	proto    string
	port     int
	explicit bool
}

// realPort is the port of a real server of this service. Legacy services use
// the backend's own port (the control plane sets it to the service port);
// explicit services always use the service port.
func (s ipvsSvc) realPort(be IPVSBackend) int {
	if s.explicit {
		return s.port
	}
	return be.Port
}

// services lists the virtual services in render order: ports x protocols as
// given for the legacy model, and for the explicit model a canonical order
// (kind, protocol, port, id) so a reordered list renders the same file.
func (v *IPVSSpec) services() []ipvsSvc {
	var out []ipvsSvc
	if !v.Explicit {
		for _, port := range v.Ports {
			for _, proto := range v.Protocols {
				out = append(out, ipvsSvc{kind: "dns", proto: proto, port: port})
			}
		}
		return out
	}
	for _, s := range v.Services {
		if s.Enabled {
			out = append(out, ipvsSvc{id: s.ID, kind: s.Kind, proto: s.Proto, port: s.Port, tlsName: s.TLSName, explicit: true})
		}
	}
	protoRank := map[string]int{"udp": 0, "tcp": 1}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if kinds[a.kind].rank != kinds[b.kind].rank {
			return kinds[a.kind].rank < kinds[b.kind].rank
		}
		if a.proto != b.proto {
			return protoRank[a.proto] < protoRank[b.proto]
		}
		if a.port != b.port {
			return a.port < b.port
		}
		return a.id < b.id
	})
	return out
}

// ServiceIDs lists the ids of the enabled explicit services in render order,
// or nil for the legacy model.
func (v *IPVSSpec) ServiceIDs() []string {
	if v == nil || !v.Explicit {
		return nil
	}
	ids := []string{}
	for _, s := range v.services() {
		ids = append(ids, s.id)
	}
	return ids
}

// statusPorts are the real-server ports whose counters feed a backend's status.
func (v *IPVSSpec) statusPorts(be IPVSBackend) []int {
	if !v.Explicit {
		return []int{be.Port}
	}
	seen := map[int]bool{}
	var ports []int
	for _, svc := range v.services() {
		if svc.kind == "dns" && !seen[svc.port] {
			seen[svc.port] = true
			ports = append(ports, svc.port)
		}
	}
	return ports
}

// countsForStatus says whether a kernel virtual service on this VIP port is
// one the status reports. Legacy: all of them. Explicit: plain DNS only.
func (v *IPVSSpec) countsForStatus(port string) bool {
	if !v.Explicit {
		return true
	}
	for _, svc := range v.services() {
		if svc.kind == "dns" && strconv.Itoa(svc.port) == port {
			return true
		}
	}
	return false
}
