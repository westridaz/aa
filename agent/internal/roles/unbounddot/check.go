package unbounddot

import (
	"context"
	"fmt"
	"time"
)

// Check measures the DoT service NOW and changes nothing: the installed certificate (read from the files Unbound is configured with),
// whether plain DNS really resolves, whether the DoT listener completes a strict TLS handshake for the configured name, and whether the
// effective Unbound configuration is still what this role installed. The manager asks for it before it lets AdGuard Home use the listener;
// the remembered status of the last converge is never accepted for that.
func (r *Role) Check(ctx context.Context) statusBody {
	trust := r.trust(ctx)
	r.set(func(b *statusBody) { b.Trust = trust })
	r.mu.Lock()
	b := r.last
	r.mu.Unlock()
	now := r.Env.now()
	b.CheckedAt, b.Live = now, true
	b.Listening, b.PlainOK, b.EffectiveOK, b.Cert, b.Problems = false, false, false, nil, nil
	bad := func(format string, a ...any) { b.Problems = append(b.Problems, fmt.Sprintf(format, a...)) }

	inst := r.installed()
	if inst == nil {
		bad("no DoT certificate is installed for Unbound on this host")
		return b
	}
	days := int(inst.Info.NotAfter.Sub(now).Hours() / 24)
	b.Cert = &certBody{Fingerprint: inst.Info.Fingerprint, NotAfter: inst.Info.NotAfter, DaysLeft: days}
	expired := !inst.Info.NotAfter.After(now)
	if expired {
		bad("the installed certificate expired on %s", inst.Info.NotAfter.UTC().Format(time.RFC3339))
	}
	rec, _ := r.loadRecord()
	name := b.TLSName
	if rec != nil && rec.TLSName != "" {
		name = rec.TLSName
	}
	b.TLSName = name
	plain, err := r.plainPort(ctx)
	if err != nil {
		bad("%v", err)
		return b
	}
	b.PlainPort = plain
	if err := r.plainResolves(ctx, plain); err != nil {
		bad("%v", err)
	} else {
		b.PlainOK = true
	}
	if err := r.effectiveCheck(ctx, r.Env.path(MainConf), inst.GenDir+"/fullchain.pem", inst.GenDir+"/privkey.pem"); err != nil {
		bad("%v", err)
	} else {
		b.EffectiveOK = true
	}
	if name == "" {
		bad("the DoT name is not known")
	} else if err := r.verifyDoT(ctx, &Spec{TLSName: name}); err != nil {
		bad("%v", err)
	} else {
		b.Listening = true
	}
	if len(b.Problems) == 0 && b.State == "" {
		b.State = "ready"
	}
	return b
}
