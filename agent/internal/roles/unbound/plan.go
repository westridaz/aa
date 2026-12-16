package unbound

import (
	"fmt"
	"strings"
)

// Tier says what kind of environment a platform was shown to work in. Container evidence is never presented as a real host.
type Tier string

const (
	TierRealVM    Tier = "real_vm"    // a real kernel and systemd (a virtual machine)
	TierContainer Tier = "container"  // a systemd or plain container
	TierNone      Tier = "unverified" // nothing
)

// Support is one row of the managed-installation matrix. Managed installation is allowed only where Managed is true; every other
// platform is refused by the agent, whatever the manager sends.
type Support struct {
	Platform Platform
	Managed  bool
	Tier     Tier   // the strongest environment the platform was shown to work in (only TierRealVM may be Managed)
	Evidence string // which test established it
}

// Matrix is the agent's authority on where it installs Unbound. It is filled only from workflow results (see the C2 document).
var Matrix = []Support{
	rowQEMU("ubuntu", "26.04"),
	rowQEMU("ubuntu", "24.04"),
	rowQEMU("ubuntu", "22.04"),
	rowQEMU("debian", "13"),
	rowQEMU("debian", "12"),
}

// rowQEMU is a platform shown to work end to end in a QEMU guest with its own kernel and systemd, including a real reboot: fresh
// install to ready, refusals, interrupted-install recovery, rollback, valid and invalid DNSSEC against a local signed zone, and
// persistence across a reboot (workflow c2-unbound-live, job "qemu"). Only amd64 was run; every other architecture is refused.
func rowQEMU(id, version string) Support {
	return Support{Platform: Platform{ID: id, Version: version, Arch: "amd64"}, Managed: true, Tier: TierRealVM,
		Evidence: "c2-unbound-live: QEMU guest (own kernel and systemd), full suite and real reboot, amd64"}
}

// SupportFor finds the row for a platform.
func SupportFor(p Platform) (Support, bool) {
	for _, s := range Matrix {
		if s.Platform == p {
			return s, true
		}
	}
	return Support{Platform: p}, false
}

// Refusal is one reason the installation will not start. Nothing has been changed when a refusal is reported.
type Refusal struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

func (r Refusal) String() string { return r.Code + ": " + r.Detail }

// Refusals lists every reason this host is not a fresh, supported, safe target. Empty means go.
func Refusals(f Facts, s Settings) []Refusal {
	var r []Refusal
	add := func(code, format string, a ...any) { r = append(r, Refusal{code, fmt.Sprintf(format, a...)}) }
	if f.LoadBalancer {
		add("load_balancer", "this host runs a load-balancer role; Unbound is not installed on dedicated load balancers")
	}
	if sup, ok := SupportFor(f.Platform); !ok || !sup.Managed || sup.Tier != TierRealVM {
		add("unsupported_platform", "managed installation is not qualified on %s (%s)", f.Platform, f.PrettyName)
	}
	if !f.Systemd {
		add("no_systemd", "systemd is not the init system of this host")
	}
	if !f.HasApt {
		add("no_apt", "apt and dpkg are required")
	}
	if len(f.Existing) > 0 {
		add("existing_unbound", "an Unbound is already present (%s); a fresh installation never overwrites or adopts one", strings.Join(f.Existing, ", "))
	}
	if len(f.Conflicts) > 0 {
		add("port_conflict", "needed ports are already in use: %s", strings.Join(f.Conflicts, ", "))
	}
	if len(f.Resolvconf) > 0 {
		add("resolvconf_present", "%s is installed; Unbound's resolvconf integration could redirect the host's resolver, so installation is refused", strings.Join(f.Resolvconf, ", "))
	}
	if f.AptInsecure {
		add("unauthenticated_apt", "apt is configured to accept unauthenticated packages; installation needs authenticated repositories")
	}
	if f.Audit != "" {
		add("dpkg_inconsistent", "dpkg reports packages in an inconsistent state; repair them first (dpkg --configure -a): %s", firstLine(f.Audit))
	}
	if f.IPv6Loopback == false && s.IPv6 == "on" {
		add("no_ipv6", "ipv6 was set to on but ::1 is not available on this host")
	}
	if f.VarFreeMiB > 0 && f.VarFreeMiB < 300 {
		add("disk", "only %d MiB free on /var; at least 300 MiB are needed", f.VarFreeMiB)
	}
	if err := ValidateSettings(s, f.MemTotalMiB, f.CPUs); err != nil {
		add("settings", "%v", err)
	}
	return r
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// ListenIPv6 resolves "auto" against the host.
func ListenIPv6(s Settings, f Facts) bool {
	switch s.IPv6 {
	case "on":
		return true
	case "off":
		return false
	}
	return f.IPv6Loopback
}
