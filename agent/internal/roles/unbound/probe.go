package unbound

import (
	"context"
	"errors"
)

// Probe is the fresh, read-only proof asked for before AdGuard Home is pointed at this Unbound (R6.3 C5-R1). It is not the cached report of
// the background check: configuration validity, the processes and sockets, a real recursive answer and DNSSEC validation (a signed name
// that must validate and a bogus name that must fail) are all checked now, by the same Verify the installation uses, with the network
// checks on. It changes nothing on the host.
type Probe struct {
	Report    Report     `json:"report"`
	Listeners []Listener `json:"listeners"`
}

// ErrNotInstalled says there is no ready managed installation to prove anything about.
var ErrNotInstalled = errors.New("there is no ready managed Unbound installation on this host")

func (r *Role) Probe(ctx context.Context, spec *Spec) (Probe, error) {
	if spec == nil || !spec.Enabled {
		return Probe{}, ErrNotInstalled
	}
	rec, err := LoadRecord(r.StateDir)
	if err != nil {
		return Probe{}, err
	}
	if rec == nil || rec.Phase != PhaseReady {
		return Probe{}, ErrNotInstalled
	}
	rep := r.Env.Verify(ctx, spec, rec, true)
	r.remember(rep)
	var ls []Listener
	if all, err := r.Env.listeners(ctx); err == nil {
		for _, l := range all {
			if l.Process == "unbound" {
				ls = append(ls, l)
			}
		}
	}
	if ls == nil {
		ls = []Listener{}
	}
	return Probe{Report: rep, Listeners: ls}, nil
}
