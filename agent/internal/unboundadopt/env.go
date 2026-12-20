package unboundadopt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles/unbound"
	"adguard-admin/agent/internal/unbounddisc"
)

// Env is everything adoption depends on, so tests can run it against a prepared directory and scripted commands.
type Env struct {
	// Root is prefixed to every file path (tests); empty means the real file system.
	Root string
	// R runs the few commands adoption needs: unbound-checkconf, systemctl reload/show/is-active.
	R execx.Runner
	// StateDir holds the adoption record, the backups and the last-known-good copy (root-only).
	StateDir string
	// Discover observes the host (read-only); nil runs the real discovery with R.
	Discover func(ctx context.Context) unbounddisc.Observation
	// Query sends one DNS query for the probes; nil uses a real query.
	Query unbound.QueryFunc
	// Sleep and Now are replaced by tests.
	Sleep func(time.Duration)
	Now   func() time.Time
	// Window is how long the instance is watched after a reload; Poll is the interval.
	Window, Poll time.Duration
	// OperationBudget bounds one mutating action and RecoveryBudget the restoration that follows a failed one (zero: the defaults).
	OperationBudget, RecoveryBudget time.Duration
	// IsLoadBalancer refuses adoption on a load balancer.
	IsLoadBalancer func() bool
	// Arch is reported by discovery.
	Arch string
	// NoRecover makes Config purely read-only: it does not settle interrupted operations (used while another action holds the host).
	NoRecover bool
}

func (e Env) fs(p string) string {
	if e.Root == "" || e.Root == "/" {
		return p
	}
	return filepath.Join(e.Root, p)
}

func (e Env) unfs(p string) string {
	if e.Root == "" || e.Root == "/" {
		return p
	}
	return strings.TrimPrefix(p, filepath.Clean(e.Root))
}

func (e Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e Env) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	time.Sleep(d)
}

// Budgets of a mutating action (apply, rollback, release). They are generous bounds, not tuned waits: the worst case of one verification is about
// two minutes plus discovery, and an apply can need capture + verification + a verified rollback (see docs/design/live-test/c8-image/r2/budget.py).
const (
	defaultOperationBudget = 15 * time.Minute
	defaultRecoveryBudget  = 5 * time.Minute
)

func (e Env) operationBudget() time.Duration {
	if e.OperationBudget > 0 {
		return e.OperationBudget
	}
	return defaultOperationBudget
}

func (e Env) recoveryBudget() time.Duration {
	if e.RecoveryBudget > 0 {
		return e.RecoveryBudget
	}
	return defaultRecoveryBudget
}

// operationContext detaches an approved mutation from the caller's cancellation (an HTTP client that went away) but never from time: the result
// is bounded by the operation budget. Values of the parent (none are used here) are kept.
func (e Env) operationContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), e.operationBudget())
}

// recoveryContext is a second, separate budget for restoring the operator's state, derived from nothing that can already be expired or cancelled.
func (e Env) recoveryContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(parent), e.recoveryBudget())
}

func (e Env) window() time.Duration {
	if e.Window > 0 {
		return e.Window
	}
	return 12 * time.Second
}

func (e Env) poll() time.Duration {
	if e.Poll > 0 {
		return e.Poll
	}
	return 2 * time.Second
}

func (e Env) query() unbound.QueryFunc {
	if e.Query != nil {
		return e.Query
	}
	return unbound.RealQuery
}

func (e Env) discover(ctx context.Context) unbounddisc.Observation {
	if e.Discover != nil {
		return e.Discover(ctx)
	}
	return unbounddisc.Discover(ctx, unbounddisc.Env{Root: e.Root, Run: unbounddisc.Checked{Inner: e.R}, Arch: e.Arch})
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func canonJSON(v any) string { b, _ := json.Marshal(v); return sha(b) }

// operatorHash covers every configuration file the operator owns (all but the fragment): what an approval must still match.
func (e Env) operatorHash() (string, []ConfigFile, []string) {
	files, issues := e.walk()
	type fh struct{ P, H string }
	var l []fh
	for _, f := range files {
		if isOwnedPath(f.Path) {
			continue
		}
		l = append(l, fh{f.Path, sha([]byte(f.Text))})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].P < l[j].P })
	return canonJSON(struct {
		F []fh
		I []string
	}{l, issues}), files, issues
}

// isOwnedPath: the files this agent owns (the adopted fragment, the managed installation's file). They are never part of the operator's
// hash or of the rollback record's manifest of operator files.
func isOwnedPath(p string) bool { return p == FragmentPath || p == ManagedFragmentPath }

// writeAtomic writes through a temp file in the same directory and renames it into place.
func writeAtomic(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".adopt-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(b); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

var (
	// ErrStale: the host or the preview changed since the approval was bound to it.
	ErrStale = errors.New("stale: the host or the preview changed since the approval; run the preview again")
	// ErrRefused: the adoption is not allowed on this host as it is.
	ErrRefused = errors.New("refused")
)
