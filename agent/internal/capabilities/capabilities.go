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

	// AdminAccessV1 is the managed AdGuard Home administration forwarder (R6.2.4). It is off until a specification
	// enables it, so it is listed as effective (like the activation-gated kinds) rather than in `supported`.
	AdminAccessV1 = "admin-access.v1"

	// AdminAccessV2 adds managed HTTPS identities (management CA, IP SANs), mutual TLS on the director-to-backend hop and the
	// optional HTTP-to-HTTPS redirect listener (R6.2.6). The manager sends none of those to an agent that does not list it.
	AdminAccessV2 = "admin-access.v2"

	// DoHProbeIdentityV1 lets the DoH gateway's readiness probe identify itself to AdGuard Home with a ClientID (R6.2.7).
	// The manager sends the probe_client_id field only to an agent that lists it.
	DoHProbeIdentityV1 = "doh-probe-identity.v1"

	// ResolverUnboundDiscoveryV1 is the read-only discovery of an existing Unbound installation (R6.3 C1): GET /v1/resolver/unbound.
	// It observes and changes nothing, so it is always on; it is not a managed Unbound role and does not imply one.
	ResolverUnboundDiscoveryV1 = "resolver.unbound.discovery.v1"

	// ResolverUnboundInstallV1 is the managed installation of a native Unbound on a fresh host (R6.3 C2). The code is always present, but
	// it acts only on a spec that carries the operator's approval of an exact plan, so it is listed as effective like the other gated
	// roles; the manager sends it nothing unless the operator approved.
	ResolverUnboundInstallV1 = "resolver.unbound.install.v1"

	// ResolverUnboundAdoptV1 is the adoption of an EXISTING, operator-managed Unbound (R6.3 C3): explicit preview, apply, rollback and
	// release actions under /v1/unbound/adopt. Nothing converges and nothing acts without an approval bound to a fresh preview, so the
	// code is always present and the capability is always listed; the manager offers nothing the operator did not approve.
	ResolverUnboundAdoptV1 = "resolver.unbound.adopt.v1"

	// ResolverUnboundConfigV1 is the managed configuration lifecycle of an Unbound this agent owns (R6.3 C4): a read-only configuration
	// document, previews, asynchronous approved changes and operation records under /v1/unbound/config. It never acts on its own and
	// refuses anything that is not an agent-owned file, so it is always present and always listed.
	ResolverUnboundConfigV1 = "resolver.unbound.config.v1"

	// ResolverUnboundUpstreamProofV1 is the fresh, read-only proof asked for before AdGuard Home is pointed at a managed Unbound (R6.3 C5-R1):
	// GET /v1/unbound/upstream-proof. It runs the installation's verification now (configuration, sockets, recursive resolution, DNSSEC)
	// and lists every forward-zone and stub-zone of the configuration files. It changes nothing and takes no input.
	ResolverUnboundUpstreamProofV1 = "resolver.unbound.upstream_proof.v1"

	// ResolverUnboundDoTV2 is the local DNS-over-TLS listener of a managed Unbound (R6.3 C6): PUT/GET /v1/unbound-dot. Listing it says the
	// build contains the code; it does not say DoT is authorized (the operator's "dot" grant) or ready, and a build that lists it still
	// refuses an enabled spec without the grant.
	//
	// R6.4.4: v2 replaces v1. A v1 build copied the public certificate for Unbound; the manager no longer offers DoT on such a build.
	ResolverUnboundDoTV2 = "resolver.unbound.dot.v2"

	// ResolverUnboundLifecycleV1 is the operator-controlled lifecycle of a managed Unbound (R6.3 C7): the update check, an update of the Unbound
	// packages only, release, removal of the managed configuration and uninstall, each as a preview and an approval bound to its hash:
	// GET /v1/unbound/lifecycle and the POST/GET routes below it. Nothing in it runs from convergence.
	ResolverUnboundLifecycleV1 = "resolver.unbound.lifecycle.v1"
)

func init() {
	RegisterDynamic(func() []string {
		return []string{AdminAccessV1, AdminAccessV2, DoHProbeIdentityV1, ResolverUnboundDiscoveryV1, ResolverUnboundInstallV1, ResolverUnboundAdoptV1, ResolverUnboundConfigV1, ResolverUnboundUpstreamProofV1, ResolverUnboundDoTV2, ResolverUnboundLifecycleV1}
	})
}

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

// Artifact lists everything this binary contains the code for, whether or not
// the operator has authorized it. It is what the control plane uses to decide
// whether an upgrade is needed; it is NOT what makes a spec acceptable (that is
// Effective) and it never activates anything (R6.3).
func Artifact() []string {
	out := []string{IPVSServicesV1, IPVSDoTProbeV1, IPVSDoHV1, IPVSDoQV1, AdminAccessV1, ResolverUnboundDiscoveryV1, ResolverUnboundInstallV1, ResolverUnboundAdoptV1, ResolverUnboundConfigV1, ResolverUnboundUpstreamProofV1, ResolverUnboundDoTV2, ResolverUnboundLifecycleV1}
	sort.Strings(out)
	return out
}

var dynamic []func() []string

// RegisterDynamic adds a provider of capabilities that are in force only while
// something outside the build allows them (an operator authorization).
func RegisterDynamic(f func() []string) { dynamic = append(dynamic, f) }

// Effective is what this agent will apply right now: the always-on capabilities
// plus those currently authorized. This is what /v1/info lists as `capabilities`.
func Effective() []string {
	set := map[string]bool{}
	for c := range supported {
		set[c] = true
	}
	for _, f := range dynamic {
		for _, c := range f() {
			set[c] = true
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
