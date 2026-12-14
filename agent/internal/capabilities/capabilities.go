// Package capabilities names the optional features of the agent protocol that
// this build can apply. The control plane reads the list from /v1/info and
// sends a specification that needs a feature only to an agent that lists it:
// the agent version says which code is installed, not which features a spec
// may rely on, so it is never used as proof of compatibility.
//
// A specification states what it needs in its `requires` list. The agent
// refuses, before storing anything, a specification that requires a capability
// it does not list, so the last working configuration is never replaced by one
// this build cannot apply.
package capabilities

import "sort"

const (
	// IPVSServicesV1 is the explicit `ipvs.services` model of the keepalived
	// role: one entry per virtual service (kind, protocol, port) instead of
	// the ports x protocols product.
	IPVSServicesV1 = "ipvs.services.v1"

	// IPVSDoTProbeV1 names the native DNS-over-TLS health probe and the
	// `tls_name` field of a dot service. It is deliberately NOT in supported:
	// encrypted services are locked in production builds, so no agent advertises
	// it, and the control plane therefore never sends a spec that needs it. Only
	// tests, which lift the lock, treat it as available.
	IPVSDoTProbeV1 = "ipvs.dot-probe.v1"

	// IPVSDoHV1 and IPVSDoQV1 are the capabilities of the DoH and DoQ service
	// kinds. They are independent of the DoT one: an agent that implements DoT
	// does not thereby list, or satisfy a requirement for, DoH or DoQ. No build
	// supports either yet, so no agent lists them and a spec needing one is never sent.
	IPVSDoHV1 = "ipvs.doh.v1"
	IPVSDoQV1 = "ipvs.doq.v1"
)

// supported is what this build can apply. A capability is added here in the
// same change that implements it, never earlier.
var supported = map[string]bool{
	IPVSServicesV1: true,
}

// Supported lists the capabilities of this build, sorted.
func Supported() []string {
	out := make([]string, 0, len(supported))
	for c := range supported {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Has reports whether this build supports the capability.
func Has(name string) bool { return supported[name] }
