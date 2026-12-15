package keepalived

// R6.2 runtime evidence. The status the control plane reads used to carry one signal about the
// service gate, produced INSIDE the long-running agent process, which holds the operator
// authorization in memory. Keepalived runs the gate in a different process, so the in-process
// answer could be "verified" while the process that decides VRRP eligibility was failing: a
// director sat in FAULT with no VIPs while the manager showed everything green.
//
// The evidence reported here is therefore gathered the way keepalived gathers it:
//   - eligibility is the result of running `verify-services` as a separate process, the same
//     command, the same configuration file and the same state directory the track script uses;
//   - VIP ownership is read from the interfaces, per address family;
//   - the VRRP state is DERIVED from those two facts and the unit state. keepalived exposes no
//     query interface the agent can use without changing its configuration, so the source is
//     reported as "derived" and must never be presented as a keepalived reading.
//
// Nothing here changes the rendered configuration or the gate.

import (
	"context"
	"os"
	"strings"
	"time"
)

const eligibilityTimeout = 5 * time.Second // keepalived's own script timeout

// StandaloneEligibility runs the production gate as a separate process.
// state is "eligible", "ineligible" or "unknown" (the gate could not be run at all).
func (r *Role) StandaloneEligibility(ctx context.Context) (state, reason string) {
	bin := ProbeBinary
	if p, err := r.Host.R.LookPath(bin); err == nil {
		bin = p
	} else if exe, err2 := os.Executable(); err2 == nil && !strings.Contains(exe, "go-build") {
		bin = exe
	} else {
		return "unknown", "the agent executable the track script runs was not found"
	}
	cctx, cancel := context.WithTimeout(ctx, eligibilityTimeout)
	defer cancel()
	args := []string{"verify-services", "--conf", r.ConfPath}
	if r.Dirs.State != "" {
		args = append(args, "--state-dir", r.Dirs.State)
	}
	_, errOut, err := r.Host.R.Run(cctx, bin, args...)
	if err == nil {
		return "eligible", ""
	}
	msg := strings.TrimSpace(string(errOut))
	if msg == "" {
		msg = err.Error()
	}
	if cctx.Err() != nil {
		return "ineligible", "the standalone verification did not finish within " + eligibilityTimeout.String()
	}
	return "ineligible", msg
}

// runtimeEvidence builds the status.runtime object.
func (r *Role) runtimeEvidence(ctx context.Context, s *Spec) map[string]any {
	now := time.Now()
	if r.Now != nil {
		now = r.Now()
	}
	active := r.serviceActive(ctx)
	fam := map[string]any{}
	owned, configured := 0, 0
	for name, vip := range map[string]string{"ipv4": s.VIP, "ipv6": s.VIP6} {
		if vip == "" {
			fam[name] = map[string]any{"configured": false, "owner": false}
			continue
		}
		configured++
		o := r.VIPOwner(vip)
		if o {
			owned++
		}
		fam[name] = map[string]any{"configured": true, "owner": o}
	}
	elig, why := "unknown", "keepalived is not running"
	if active {
		elig, why = r.StandaloneEligibility(ctx)
	}
	vrrp := "unknown"
	switch {
	case !active:
		vrrp = "stopped"
	case elig == "ineligible":
		vrrp = "fault" // the track script fails: the group is held in FAULT and releases its VIPs
	case elig == "unknown":
		vrrp = "unknown"
	case configured > 0 && owned == configured:
		vrrp = "master"
	case owned == 0:
		vrrp = "backup"
	default:
		vrrp = "inconsistent" // eligible, owns one family and not the other
	}
	return map[string]any{
		"checked_at":        now.UTC().Format(time.RFC3339),
		"keepalived_active": active,
		"vip":               fam,
		"eligibility":       map[string]any{"state": elig, "reason": why, "source": "standalone-process"},
		"vrrp_state":        vrrp,
		"vrrp_state_source": "derived",
	}
}
