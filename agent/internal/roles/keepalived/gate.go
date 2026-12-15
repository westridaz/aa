package keepalived

// The encrypted-service gate (R1).
//
// A director that does not serve every service the zone requires must never hold
// the VIPs. The agent that renders the configuration cannot be the only thing
// enforcing that: an older binary, or one that crashed, does not run the newer
// agent's checks. So the guarantee lives in the configuration itself, where
// keepalived enforces it whatever happens to the agent:
//
//   - a zone with an enabled encrypted service gets a vrrp_script, `chk_services`,
//     tracked by every VRRP instance (IPv4 and IPv6) with weight 0 and init_fail:
//     a failing check puts the instance into FAULT, so the director cannot own the
//     VIP at all (see renderGateScript for why a priority penalty is not enough);
//   - the script is `adguard-admin-agent verify-services`: it reads the active
//     keepalived.conf, which declares what it requires in its own header, and
//     fails unless this binary supports every required capability and the kernel's
//     IPVS table holds every virtual service the file defines;
//   - an older agent binary has no `verify-services` command and exits non-zero,
//     and a missing binary fails too, so a downgraded director is kept out of MASTER by
//     construction instead of by a check it cannot run.
//
// The files this reads are the same ones keepalived runs, so there is no second
// source of truth that could drift from the configuration.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/capabilities"
	"adguard-admin/agent/internal/config"
)

const (
	// requiresHeader is the comment that makes a configuration declare what it needs.
	requiresHeader = "# adguard-admin-requires:"
	// gateScript is the vrrp_script name.
	gateScript = "chk_services"
)

// capabilitySupported is what this build can apply. The encrypted bundle is
// listed only while the encrypted lock is lifted, exactly like the DoT probe.
func capabilitySupported(name string) bool {
	return capabilities.Has(name) || capabilityAvailable(name)
}

// neededCapabilities lists, sorted, the capability each listed service kind needs.
// Each encrypted kind has its own, so a spec with only DoT never requires (and a
// DoT agent never satisfies) the DoH or DoQ capability.
func neededCapabilities(list []IPVSService) []string {
	set := map[string]bool{}
	for _, svc := range list {
		if c := kinds[svc.Kind].capability; c != "" {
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

// needsServiceGate reports whether the services include an enabled encrypted one.
func (v *IPVSSpec) needsServiceGate() bool {
	if v == nil || !v.Explicit {
		return false
	}
	for _, svc := range v.services() {
		if kinds[svc.kind].encrypted {
			return true
		}
	}
	return false
}

// gateRequires is the capability list written into the configuration header.
func gateRequires(s *Spec) []string {
	set := map[string]bool{capabilities.IPVSServicesV1: true}
	// The header states what the enabled services need, not what the spec declared, so a
	// disabled service and a removed one render the same file.
	if s.IPVSOn() {
		for _, svc := range s.IPVS.services() {
			if c := kinds[svc.kind].capability; c != "" {
				set[c] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// renderGateScript is the vrrp_script block.
//
// Eligibility, not preference. keepalived.conf(5): with weight 0 (the default) a
// failing tracked script puts every instance that tracks it into FAULT after `fall`
// failures, and it leaves FAULT after `rise` successes; a negative weight would only
// lower the priority, which is not a guarantee (the only or every director failing
// would still elect a MASTER). A FAULT instance never owns a VIP. `init_fail` starts
// the script as failed, so a started, restarted or rebooted director is ineligible
// until the check has actually passed. The block therefore carries no `weight` line
// and the tracking entries carry none either.
//
// Ordering: the check reads the active file and the kernel IPVS table only. The IPVS
// table is programmed by keepalived's checker from the virtual_server blocks and does
// not depend on VRRP state, so VRRP readiness depends on IPVS programming and never
// the other way round.
func renderGateScript(b *strings.Builder) {
	fmt.Fprintf(b, "vrrp_script %s {\n  script \"%s verify-services\"\n  interval 2\n  timeout 5\n  fall 3\n  rise 2\n  init_fail\n}\n", gateScript, ProbeBinary)
}

// renderTrack writes the track_script block of a VRRP instance.
func renderTrack(b *strings.Builder, s *Spec) {
	var names []string
	if s.CheckDNS != "" {
		names = append(names, "chk_dns")
	}
	if s.IPVSOn() && s.IPVS.needsServiceGate() {
		names = append(names, gateScript)
	}
	if len(names) == 0 {
		return
	}
	b.WriteString("  track_script {\n")
	for _, n := range names {
		fmt.Fprintf(b, "    %s\n", n)
	}
	b.WriteString("  }\n")
}

// requiresOf reads the capabilities a configuration declares in its header.
func requiresOf(conf string) []string {
	sc := bufio.NewScanner(strings.NewReader(conf))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, requiresHeader) {
			return strings.Fields(strings.TrimPrefix(line, requiresHeader))
		}
	}
	return nil
}

// ActiveRequires lists the capabilities the active keepalived configuration declares it needs.
// An unreadable or absent file needs nothing. The self-updater uses it to refuse a candidate
// binary that cannot apply the configured services (an unsupported downgrade).
func ActiveRequires(confPath string) []string {
	raw, err := os.ReadFile(confPath)
	if err != nil {
		return nil
	}
	return requiresOf(string(raw))
}

// ServiceProblems says what keeps a director from serving the configuration's
// required services: an unsupported capability, a configuration that cannot be
// read, or a virtual service that is not programmed in the kernel. Empty means
// complete. listing is the output of `ipvsadm -Ln`.
func ServiceProblems(conf, listing string, supported func(string) bool) []string {
	var problems []string
	for _, c := range requiresOf(conf) {
		if !supported(c) {
			if inArtifact(c) {
				// The build contains it; what is missing is a valid operator authorization right now.
				problems = append(problems, "the required capability "+c+" is not authorized: no valid, unexpired operator authorization in the activation store")
			} else {
				problems = append(problems, "this agent build does not support the required capability "+c)
			}
		}
	}
	model, err := parseConf(conf)
	if err != nil {
		return append(problems, "cannot read the configuration: "+err.Error())
	}
	kernel := map[string]*ipvsService{}
	parseListing(listing, "plain", kernel)
	for _, v := range model.VS {
		key := v.Proto + " " + net.JoinHostPort(v.VIP, strconv.Itoa(v.Port))
		if _, ok := kernel[key]; !ok {
			problems = append(problems, "virtual service "+key+" is not programmed")
		}
	}
	sort.Strings(problems)
	return problems
}

// VerifyServicesCLI is `adguard-admin-agent verify-services [--conf path]`, the
// body of the chk_services script. It returns nil only when the required service
// set is complete on this host right now.
//
// keepalived runs it as a separate process, so nothing the long-running agent
// holds in memory exists here. The operator's authorization is read from the
// persisted store (--state-dir, default the agent's state directory) before any
// capability is evaluated; a missing, expired, revoked, malformed or untrusted
// store authorizes nothing, so a configuration that needs an encrypted protocol
// fails (hard FAULT) while a plain-DNS configuration is unaffected.
func VerifyServicesCLI(args []string) error {
	conf := ConfPath
	state := os.Getenv("AGENT_STATE_DIR")
	if state == "" {
		state = config.DefaultStateDir
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--state-dir":
			if i+1 >= len(args) {
				return errors.New("--state-dir needs a path")
			}
			state = args[i+1]
			i++
		case "--conf":
			if i+1 >= len(args) {
				return errors.New("--conf needs a path")
			}
			conf = args[i+1]
			i++
		default:
			return fmt.Errorf("unknown argument %q", args[i])
		}
	}
	raw, err := os.ReadFile(conf)
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", conf, err)
	}
	// The persisted authorization, loaded fresh in this process. A failure to load leaves the set
	// empty (nothing authorized) and is reported only when the configuration needs an encrypted kind.
	st := &activation.Store{Path: activation.PathIn(config.Dirs{State: state})}
	loadErr := st.Load()
	activation.Install(st)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ipv := exec.CommandContext(ctx, "ipvsadm", "-Ln")
	ipv.WaitDelay = time.Second // a hung ipvsadm (or one that leaves a child holding the pipe) cannot outlive keepalived's script timeout
	out, err := ipv.Output()
	if err != nil {
		return fmt.Errorf("cannot read the IPVS table: %w", err)
	}
	problems := ServiceProblems(string(raw), string(out), capabilitySupported)
	if loadErr != nil && needsEncrypted(string(raw)) {
		problems = append(problems, "the operator authorization store cannot be trusted: "+loadErr.Error())
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// inArtifact reports whether this binary contains the capability at all.
func inArtifact(c string) bool {
	for _, a := range capabilities.Artifact() {
		if a == c {
			return true
		}
	}
	return false
}

// needsEncrypted reports whether the configuration declares an encrypted-protocol capability,
// the only thing the operator authorization decides. A plain-DNS configuration is judged
// without it, so a damaged store never takes plain DNS down.
func needsEncrypted(conf string) bool {
	for _, c := range requiresOf(conf) {
		for _, k := range kinds {
			if k.encrypted && k.capability == c {
				return true
			}
		}
	}
	return false
}
