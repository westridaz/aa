// Package unbound is the managed Unbound role, R6.3 C2: safe installation of a native Unbound resolver on a FRESH host.
//
// It installs the distribution packages by unpack-then-configure (so the service never starts before its loopback-only
// configuration exists), writes one agent-owned configuration fragment, starts the service and then proves each fact separately
// (package, configuration, process, sockets, trust anchor, resolution, DNSSEC) before it says "ready".
//
// What it deliberately does not do (later checkpoints): adopt or edit an existing Unbound, edit settings after installation, manage
// certificates or DoT, change AdGuard Home upstreams, update or remove packages. An existing Unbound is a refusal, never an
// overwrite.
package unbound

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"adguard-admin/agent/internal/capabilities"
)

// Capability is what a spec must require and the manager must see before it sends one.
const Capability = capabilities.ResolverUnboundInstallV1

// Defaults of a new installation (the reference profile of TEST-DNS is 128/256 MiB; it is NOT an unconditional default).
const (
	DefaultPort    = 5335
	DefaultThreads = 2
	MaxThreads     = 16
	MinCacheMiB    = 8
	MaxCacheMiB    = 4096
)

// Settings are the initial settings of a fresh installation. Everything else is fixed by the role.
type Settings struct {
	Threads     int    `json:"threads"`
	MsgCacheMiB int    `json:"msg_cache_mib"`
	RRsetMiB    int    `json:"rrset_cache_mib"`
	IPv6        string `json:"ipv6"` // auto | on | off
	Port        int    `json:"port"`
}

// Verify names the domains used to prove resolution and DNSSEC. They must be a validly signed name and a deliberately broken one.
type Verify struct {
	Signed string `json:"signed"`
	Bogus  string `json:"bogus"`
}

// Approval is the operator's approval of one plan; it binds a hash of the plan, so a spec cannot be changed after approval.
type Approval struct {
	PlanHash   string `json:"plan_hash"`
	ApprovedBy string `json:"approved_by"`
	ApprovedAt string `json:"approved_at"`
}

// Spec is the desired state.
type Spec struct {
	Enabled  bool      `json:"enabled"`
	Requires []string  `json:"requires"`
	Approval *Approval `json:"approval,omitempty"`
	Settings Settings  `json:"settings"`
	Verify   Verify    `json:"verify"`
}

// DefaultVerify are domains C0 showed to behave as expected on the real root (valid answer with AD; SERVFAIL for the broken one).
var DefaultVerify = Verify{Signed: "cloudflare.com", Bogus: "dnssec-failed.org"}

var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// PlanHash is the canonical hash of everything the operator approves. Python (the manager) computes the same string.
func PlanHash(s Settings, v Verify) string {
	line := fmt.Sprintf("unbound-install-v1|threads=%d|msg=%d|rrset=%d|ipv6=%s|port=%d|signed=%s|bogus=%s",
		s.Threads, s.MsgCacheMiB, s.RRsetMiB, s.IPv6, s.Port, v.Signed, v.Bogus)
	sum := sha256.Sum256([]byte(line))
	return hex.EncodeToString(sum[:])
}

// reserved ports an Unbound must not take: DNS, DoT, DoH, DoQ, the Unbound control port and ports other roles use.
var reservedPorts = map[int]bool{53: true, 80: true, 443: true, 784: true, 853: true, 3000: true, 8053: true, 8443: true, 8535: true, 8953: true}

// Normalize fills defaults for fields the caller left at zero (memory-aware cache sizes need the host, so the caller passes MemTotal).
func Normalize(in Settings, memTotalMiB int) Settings {
	if in.Threads == 0 {
		in.Threads = DefaultThreads
	}
	if in.Port == 0 {
		in.Port = DefaultPort
	}
	if in.IPv6 == "" {
		in.IPv6 = "auto"
	}
	if in.MsgCacheMiB == 0 && in.RRsetMiB == 0 {
		in.MsgCacheMiB, in.RRsetMiB = DefaultCaches(memTotalMiB)
	}
	return in
}

// DefaultCaches is the memory-aware profile: the message cache is 1/32 of RAM rounded down to a power of two between 16 and 128 MiB,
// the RRset cache twice that. A 4 GiB host gets the 128/256 MiB reference profile; a 1 GiB host 32/64.
func DefaultCaches(memTotalMiB int) (msg, rrset int) {
	msg = 16
	for msg*2 <= memTotalMiB/32 && msg < 128 {
		msg *= 2
	}
	return msg, msg * 2
}

// ValidateSettings rejects unsafe or unsupported values. memTotalMiB is 0 when unknown (the host check then runs at preflight).
func ValidateSettings(s Settings, memTotalMiB, cpus int) error {
	if s.Threads < 1 || s.Threads > MaxThreads {
		return fmt.Errorf("threads must be 1 to %d", MaxThreads)
	}
	if cpus > 0 && s.Threads > 2*cpus {
		return fmt.Errorf("threads %d is more than twice the %d CPUs of this host", s.Threads, cpus)
	}
	if s.Port < 1024 || s.Port > 65535 || reservedPorts[s.Port] {
		return fmt.Errorf("port %d is not allowed (use 1024 to 65535 and not a port another service uses)", s.Port)
	}
	if s.MsgCacheMiB < MinCacheMiB || s.MsgCacheMiB > MaxCacheMiB || s.RRsetMiB < MinCacheMiB || s.RRsetMiB > MaxCacheMiB {
		return fmt.Errorf("cache sizes must be %d to %d MiB", MinCacheMiB, MaxCacheMiB)
	}
	switch s.IPv6 {
	case "auto", "on", "off":
	default:
		return errors.New(`ipv6 must be "auto", "on" or "off"`)
	}
	if memTotalMiB > 0 {
		// Unbound's real use is about twice the configured caches (hash tables, slabs); the pair must fit in a quarter of the RAM.
		if need := 2 * (s.MsgCacheMiB + s.RRsetMiB); need > memTotalMiB/2 {
			return fmt.Errorf("caches of %d + %d MiB can use about %d MiB, more than half of this host's %d MiB of memory", s.MsgCacheMiB, s.RRsetMiB, need, memTotalMiB)
		}
	}
	return nil
}

// ValidateVerify checks the probe names are plain public host names.
func ValidateVerify(v Verify) error {
	for _, n := range []string{v.Signed, v.Bogus} {
		if len(n) > 253 || !hostRe.MatchString(n) {
			return fmt.Errorf("%q is not a valid host name", n)
		}
	}
	if v.Signed == v.Bogus {
		return errors.New("the signed and the bogus probe names must differ")
	}
	return nil
}

// Decode validates a raw spec. It does not look at the host, except through memTotal/cpus the role passes for the cache check.
func decode(raw []byte, memTotalMiB, cpus int) (*Spec, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	s := &Spec{}
	if err := dec.Decode(s); err != nil {
		return nil, fmt.Errorf("invalid unbound spec: %w", err)
	}
	if !s.Enabled {
		return s, nil
	}
	has := false
	for _, r := range s.Requires {
		if r == Capability {
			has = true
		}
	}
	if !has {
		return nil, fmt.Errorf("the spec must require %s", Capability)
	}
	if s.Verify == (Verify{}) {
		s.Verify = DefaultVerify
	}
	if err := ValidateVerify(s.Verify); err != nil {
		return nil, err
	}
	s.Settings = Normalize(s.Settings, memTotalMiB)
	if err := ValidateSettings(s.Settings, memTotalMiB, cpus); err != nil {
		return nil, err
	}
	a := s.Approval
	if a == nil || a.ApprovedBy == "" || strings.TrimSpace(a.ApprovedAt) == "" {
		return nil, errors.New("installation needs the operator's approval (approval.approved_by, approval.approved_at)")
	}
	if want := PlanHash(s.Settings, s.Verify); a.PlanHash != want {
		return nil, errors.New("the approval does not match the plan: the settings changed after they were approved")
	}
	return s, nil
}
