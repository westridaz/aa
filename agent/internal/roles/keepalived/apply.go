package keepalived

// Safe application of a keepalived configuration.
//
// A rendered file is never written over the active one until keepalived itself
// has accepted it, and a change is never reported as converged until the kernel
// shows what the file says. The stages, and what each one means:
//
//	accepted   the control plane's spec was decoded and stored (roles.Manager.Put)
//	validated  `keepalived --config-test` accepted the candidate file
//	applied    the file replaced the active one and reload/restart/start returned
//	verified   the runtime state matches the file (service, IPVS table, drains)
//	committed  the verified file became the last known good (lkg)
//
// Any failure after "validated" restores the last known good file, applies it
// the same way and verifies it too. A rollback that cannot be verified is a
// critical error and is never reported as success.
//
// Durable state lives in Dirs.Keepalived():
//
//	txn.json     journal of the transaction in progress (removed on commit)
//	lkg.conf     the last verified configuration; lkg.json has its checksum
//	prev.conf    the active file as it was when a transaction began, used as the
//	             rollback target only when no lkg exists yet
//	failed.json  the candidate that last failed, with a retry backoff
//
// The journal makes an agent restart in the middle of a transaction safe: the
// next converge sees an unfinished journal and rolls back before doing anything
// else.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Transaction phases written to the journal.
const (
	phaseValidated      = "validated"       // candidate accepted by keepalived, active file untouched
	phaseReplaced       = "replaced"        // candidate is now the active file
	phaseApplied        = "applied"         // reload/restart/start returned success
	phaseRollingBack    = "rolling_back"    // restoring the last known good
	phaseRollbackFailed = "rollback_failed" // restoration could not be verified: critical
)

type txnRecord struct {
	ID        string `json:"id"`
	Phase     string `json:"phase"`
	Class     string `json:"class"`
	Candidate string `json:"candidate_sha"`
	Previous  string `json:"previous_sha"`
	Started   string `json:"started"`
	Reason    string `json:"reason,omitempty"`
}

type failureMemo struct {
	Candidate string `json:"candidate_sha"`
	Count     int    `json:"count"`
	LastAt    string `json:"last_at"`
	RetryAt   string `json:"retry_at"`
	Reason    string `json:"reason"`
}

// configTxnStatus is what Status reports under "config_transaction".
type configTxnStatus struct {
	Result    string `json:"result"` // verified, unchanged, rejected, rolled_back, rollback_failed
	Class     string `json:"class,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Candidate string `json:"candidate_sha,omitempty"`
	LastGood  string `json:"last_good_sha,omitempty"`
	Failures  int    `json:"failures,omitempty"`
	RetryAt   string `json:"retry_at,omitempty"`
	At        string `json:"at"`
}

// Errors the control plane and tests tell apart.
var (
	errValidationUnavailable = errors.New("configuration validation is unavailable")
	errValidationUnsupported = errors.New("this keepalived does not support --config-test")
)

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func (r *Role) kdir() string                { return r.Dirs.Keepalived() }
func (r *Role) journalPath() string         { return filepath.Join(r.kdir(), "txn.json") }
func (r *Role) lkgPath() string             { return filepath.Join(r.kdir(), "lkg.conf") }
func (r *Role) lkgMetaPath() string         { return filepath.Join(r.kdir(), "lkg.json") }
func (r *Role) prevPath() string            { return filepath.Join(r.kdir(), "prev.conf") }
func (r *Role) failedPath() string          { return filepath.Join(r.kdir(), "failed.json") }
func (r *Role) sleep(d time.Duration)       { r.Sleep(d) }
func (r *Role) setTxn(s configTxnStatus)    { r.mu.Lock(); r.txn = &s; r.mu.Unlock() }
func (r *Role) txnStatus() *configTxnStatus { r.mu.Lock(); defer r.mu.Unlock(); return r.txn }

func (r *Role) saveJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFileDurable(path, raw, 0o600)
}

// writeFileDurable is an atomic write that also flushes the file and its
// directory, so a crash leaves either the old or the new content, never a mix.
func writeFileDurable(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error { tmp.Close(); os.Remove(name); return err }
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(mode); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ---- candidate and validation -------------------------------------------------

// writeCandidate puts the candidate in a private file next to the active one
// (same filesystem, so the later rename is atomic), with the active file's mode
// and owner. The name is unpredictable and created exclusively with mode 0600.
func (r *Role) writeCandidate(candidate string, like os.FileInfo) (string, error) {
	dir := filepath.Dir(r.ConfPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".candidate-*")
	if err != nil {
		return "", fmt.Errorf("creating the candidate file: %w", err)
	}
	name := f.Name()
	fail := func(err error) (string, error) { f.Close(); os.Remove(name); return "", err }
	if _, err := f.WriteString(candidate); err != nil {
		return fail(err)
	}
	mode := os.FileMode(0o600)
	if like != nil {
		mode = like.Mode().Perm()
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if like != nil {
		if st, ok := like.Sys().(*syscall.Stat_t); ok {
			if err := f.Chown(int(st.Uid), int(st.Gid)); err != nil && (int(st.Uid) != os.Getuid() || int(st.Gid) != os.Getgid()) {
				return fail(fmt.Errorf("cannot preserve the owner of %s: %w", r.ConfPath, err))
			}
		}
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

var authPassRE = regexp.MustCompile(`(?i)(auth_pass\s+)\S+`)

// redact makes validator output safe to store and show: the candidate path is
// replaced, the VRRP password (and any auth_pass line) is masked, and the text
// is cut to a few short lines.
func redact(out string, secrets ...string) string {
	for _, s := range secrets {
		if s != "" {
			out = strings.ReplaceAll(out, s, "***")
		}
	}
	out = authPassRE.ReplaceAllString(out, "${1}***")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) > 6 {
		lines = append(lines[:6], "...")
	}
	for i, l := range lines {
		if len(l) > 300 {
			lines[i] = l[:300] + "..."
		}
	}
	return strings.Join(lines, "\n")
}

// validate asks the installed keepalived to check the candidate file. It never
// reports success without having run the check: a missing binary, an old
// keepalived without --config-test, a timeout and a permission failure are all
// refusals to apply.
func (r *Role) validate(ctx context.Context, path string, secrets ...string) error {
	if _, err := r.Host.R.LookPath("keepalived"); err != nil {
		return fmt.Errorf("%w: the keepalived executable was not found", errValidationUnavailable)
	}
	vctx, cancel := context.WithTimeout(ctx, r.ValidateTimeout)
	defer cancel()
	stdout, stderr, err := r.Host.R.Run(vctx, "keepalived", "--use-file="+path, "--config-test")
	if err == nil {
		return nil
	}
	out := redact(strings.ReplaceAll(string(stderr)+"\n"+string(stdout), path, "<candidate>"), secrets...)
	low := strings.ToLower(out + " " + err.Error())
	switch {
	case errors.Is(vctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("%w: keepalived --config-test did not finish within %s", errValidationUnavailable, r.ValidateTimeout)
	case strings.Contains(low, "unrecognized option") || strings.Contains(low, "invalid option") ||
		strings.Contains(low, "unknown option") || strings.Contains(low, "illegal option"):
		return fmt.Errorf("%w (an old keepalived): %s", errValidationUnsupported, firstLine(out))
	case strings.Contains(low, "permission denied") || strings.Contains(low, "operation not permitted"):
		return fmt.Errorf("%w: permission denied running keepalived --config-test", errValidationUnavailable)
	}
	return fmt.Errorf("keepalived rejected the configuration: %s", out)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// ---- service operations -------------------------------------------------------

func (r *Role) serviceActive(ctx context.Context) bool {
	_, _, err := r.Host.R.Run(ctx, "systemctl", "is-active", "--quiet", UnitName)
	return err == nil
}

// run performs the systemd operation for a class. There is no fallback between
// them: a failed reload is reported as a failed reload.
func (r *Role) run(ctx context.Context, kind changeKind) error {
	var args []string
	switch kind {
	case changeReload:
		args = []string{"reload", UnitName}
	case changeRestart:
		args = []string{"restart", UnitName}
	case changeStart:
		args = []string{"enable", "--now", UnitName}
	default:
		return fmt.Errorf("no systemd operation for %q", kind)
	}
	_, _, err := r.Host.R.Run(ctx, "systemctl", args...)
	if err != nil {
		return fmt.Errorf("systemctl %s: %w", args[0], err)
	}
	return nil
}

// ---- runtime verification ------------------------------------------------------

type verifyOptions struct {
	spec      *Spec
	ownerKept bool // a reload must not lose a VIP this host owned
	// drains re-applies the administrative drains on each attempt first: keepalived
	// programs the IPVS table asynchronously after a reload, so the first attempts
	// may find nothing to drain yet.
	drains bool
}

// verifyOnce compares the runtime with what the configuration text promises.
// It returns every problem found (empty when the runtime matches).
func (r *Role) verifyOnce(ctx context.Context, conf string, o verifyOptions) []string {
	var problems []string
	if !r.serviceActive(ctx) {
		return []string{"keepalived is not active"}
	}
	if o.drains && o.spec != nil && o.spec.IPVSOn() {
		if err := r.reapplyDrains(ctx, o.spec); err != nil {
			problems = append(problems, "administrative drains are not applied yet: "+firstLine(err.Error()))
		}
	}
	model, err := parseConf(conf)
	if err != nil {
		return []string{"cannot read the configuration to verify it: " + err.Error()}
	}
	if len(model.VS) > 0 || (o.spec != nil && o.spec.IPVSOn()) {
		if _, err := r.Host.R.LookPath("ipvsadm"); err != nil {
			return []string{"cannot verify the IPVS table: ipvsadm is not installed"}
		}
		out, _, err := r.Host.R.Run(ctx, "ipvsadm", "-Ln")
		if err != nil {
			return []string{"cannot read the IPVS table: " + err.Error()}
		}
		kernel := map[string]*ipvsService{}
		parseListing(string(out), "plain", kernel)
		problems = append(problems, r.compareTable(model, kernel, o.spec)...)
	}
	if o.ownerKept && o.spec != nil && o.spec.VIP != "" && !r.VIPOwner(o.spec.VIP) {
		problems = append(problems, "this director owned the IPv4 VIP before the reload and no longer does")
	}
	if o.ownerKept && o.spec != nil && o.spec.VIP6 != "" && !r.VIPOwner(o.spec.VIP6) {
		problems = append(problems, "this director owned the IPv6 VIP before the reload and no longer does")
	}
	return problems
}

func (r *Role) compareTable(model *confModel, kernel map[string]*ipvsService, spec *Spec) []string {
	var problems []string
	drainedAddr := map[string]bool{}
	if spec != nil && spec.IPVS != nil {
		r.mu.Lock()
		for _, be := range spec.IPVS.Backends {
			if r.drained[be.Name] {
				drainedAddr[be.Address] = true
				drainedAddr[be.Address6] = true
			}
		}
		r.mu.Unlock()
	}
	expected := map[string]bool{}
	vips := map[string]bool{}
	for _, v := range model.VS {
		vips[v.VIP] = true
		key := v.Proto + " " + net.JoinHostPort(v.VIP, strconv.Itoa(v.Port))
		expected[key] = true
		svc, ok := kernel[key]
		if !ok {
			problems = append(problems, "virtual service "+key+" is not programmed")
			continue
		}
		if svc.Sched != "" && svc.Sched != v.Sched {
			problems = append(problems, fmt.Sprintf("%s uses scheduler %s, expected %s", key, svc.Sched, v.Sched))
		}
		want := map[string]confReal{}
		for _, rs := range v.Reals {
			want[net.JoinHostPort(rs.Addr, strconv.Itoa(rs.Port))] = rs
		}
		for addr, rs := range want {
			d, ok := svc.Dests[addr]
			if !ok {
				problems = append(problems, fmt.Sprintf("%s lacks real server %s", key, addr))
				continue
			}
			if v.Method == "DR" && d.Forward != "" && d.Forward != "Route" {
				problems = append(problems, fmt.Sprintf("%s -> %s forwards with %s, expected direct routing", key, addr, d.Forward))
			}
			switch {
			case drainedAddr[rs.Addr] && d.Weight != 0:
				problems = append(problems, fmt.Sprintf("%s -> %s is drained but has weight %d", key, addr, d.Weight))
			case !drainedAddr[rs.Addr] && d.Weight != rs.Weight && d.Weight != 0:
				// Weight 0 is allowed: a failed health check legitimately takes it to 0.
				problems = append(problems, fmt.Sprintf("%s -> %s has weight %d, expected %d (or 0 while unhealthy)", key, addr, d.Weight, rs.Weight))
			}
		}
		for addr := range svc.Dests {
			if _, ok := want[addr]; !ok {
				problems = append(problems, fmt.Sprintf("%s still has real server %s that the configuration removed", key, addr))
			}
		}
	}
	for key, svc := range kernel {
		host, _, err := net.SplitHostPort(svc.Addr)
		if err == nil && vips[host] && !expected[key] {
			problems = append(problems, "stale virtual service "+key+" is still programmed")
		}
	}
	sortStrings(problems)
	return problems
}

// verify polls until the runtime matches or the bound expires; keepalived
// applies a reload asynchronously.
func (r *Role) verify(ctx context.Context, conf string, o verifyOptions) error {
	deadline := r.Now().Add(r.VerifyTimeout)
	var problems []string
	for {
		problems = r.verifyOnce(ctx, conf, o)
		if len(problems) == 0 {
			return nil
		}
		if !r.Now().Before(deadline) || ctx.Err() != nil {
			break
		}
		r.sleep(r.VerifyInterval)
	}
	return fmt.Errorf("runtime verification failed after %s: %s", r.VerifyTimeout, strings.Join(problems, "; "))
}

// ---- failure memo (no restart or reload storms) ---------------------------------

func (r *Role) readMemo() *failureMemo {
	raw, err := os.ReadFile(r.failedPath())
	if err != nil {
		return nil
	}
	var m failureMemo
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return &m
}

func (r *Role) backoff(count int) time.Duration {
	d := r.BackoffBase
	for i := 1; i < count && d < r.BackoffMax; i++ {
		d *= 2
	}
	if d > r.BackoffMax {
		d = r.BackoffMax
	}
	return d
}

func (r *Role) recordFailure(candidate, reason string) *failureMemo {
	m := r.readMemo()
	if m == nil || m.Candidate != candidate {
		m = &failureMemo{Candidate: candidate}
	}
	m.Count++
	now := r.Now()
	m.LastAt = now.UTC().Format(time.RFC3339)
	m.RetryAt = now.Add(r.backoff(m.Count)).UTC().Format(time.RFC3339)
	m.Reason = reason
	_ = r.saveJSON(r.failedPath(), m)
	return m
}

func (r *Role) clearMemo() { _ = os.Remove(r.failedPath()) }

// ---- last known good ------------------------------------------------------------

func (r *Role) readLKG() ([]byte, bool) {
	raw, err := os.ReadFile(r.lkgPath())
	if err != nil {
		return nil, false
	}
	var meta struct {
		SHA string `json:"sha"`
	}
	if m, err := os.ReadFile(r.lkgMetaPath()); err == nil && json.Unmarshal(m, &meta) == nil && meta.SHA != "" && meta.SHA != sha(raw) {
		return nil, false // damaged: never roll back to a file that does not match its record
	}
	return raw, true
}

// lkgMeta is the record kept next to the last known good. Services is the
// explicit-model service ids the file was verified to serve: it is what
// survives an agent restart or a reboot, and is believed again only after the
// runtime has been checked against the file (see verifiedServices).
type lkgMeta struct {
	SHA      string   `json:"sha"`
	At       string   `json:"at"`
	Services []string `json:"services,omitempty"`
}

func (r *Role) commitLKG(conf []byte, services []string) error {
	if err := writeFileDurable(r.lkgPath(), conf, 0o600); err != nil {
		return err
	}
	return r.saveJSON(r.lkgMetaPath(), lkgMeta{SHA: sha(conf), At: r.Now().UTC().Format(time.RFC3339), Services: services})
}

// readLKGMeta returns the record when it belongs to the stored last known good.
func (r *Role) readLKGMeta() (lkgMeta, []byte, bool) {
	conf, ok := r.readLKG()
	if !ok {
		return lkgMeta{}, nil, false
	}
	var m lkgMeta
	raw, err := os.ReadFile(r.lkgMetaPath())
	if err != nil || json.Unmarshal(raw, &m) != nil || m.SHA != sha(conf) {
		return lkgMeta{}, nil, false
	}
	return m, conf, true
}

// verifiedServices returns the services recorded with the last known good, but
// only when the file the host is running is that very file and the kernel table
// matches it right now. After a restart, a reboot or any drift the answer is
// therefore "none, and here is why", never the remembered value.
func (r *Role) verifiedServices(ctx context.Context) ([]string, string) {
	m, conf, ok := r.readLKGMeta()
	if !ok {
		return nil, "no verified configuration is recorded"
	}
	active, err := os.ReadFile(r.ConfPath)
	if err != nil || string(active) != string(conf) {
		return nil, "the active configuration is not the last known good"
	}
	if problems := r.verifyOnce(ctx, string(conf), verifyOptions{}); len(problems) > 0 {
		return nil, "the runtime does not match the last known good: " + strings.Join(problems, "; ")
	}
	return append([]string{}, m.Services...), ""
}

// ---- the transaction -------------------------------------------------------------

// applyConfig makes candidate the running configuration, or leaves the host on
// the last known good and returns an error. Called with txMu held.
func (r *Role) applyConfig(ctx context.Context, s *Spec, candidate string, report func(state, message string)) error {
	if r.Dirs.State == "" {
		return errors.New("the keepalived role has no state directory: refusing to apply a configuration without a journal")
	}
	if err := os.MkdirAll(r.kdir(), 0o755); err != nil {
		return err
	}
	if err := r.recoverInterrupted(ctx, s, report); err != nil {
		return err
	}
	candSHA := sha([]byte(candidate))
	secrets := []string{s.AuthPass}

	var active *string
	activeInfo, statErr := os.Stat(r.ConfPath)
	var activeBytes []byte
	if statErr == nil {
		b, err := os.ReadFile(r.ConfPath)
		if err != nil {
			return fmt.Errorf("reading the active configuration: %w", err)
		}
		activeBytes = b
		str := string(b)
		active = &str
	}
	isActive := r.serviceActive(ctx)

	change, err := classify(active, candidate)
	if err != nil {
		r.recordFailure(candSHA, err.Error())
		r.setTxn(configTxnStatus{Result: "rejected", Detail: err.Error(), Candidate: short(candSHA), At: r.Now().UTC().Format(time.RFC3339)})
		return fmt.Errorf("configuration change cannot be classified safely, nothing was changed: %w", err)
	}

	if change.Kind == changeIdentical {
		if isActive {
			// Nothing to apply, nothing restarted.
			// An identical file is not proof that the host serves it: after a reboot or a
			// crash keepalived can be active with an empty table. The runtime is checked
			// (bounded, like any apply); if it does not match, this is not a convergence.
			// When it matches nothing is touched, not even a drain.
			if len(r.verifyOnce(ctx, candidate, verifyOptions{spec: s})) > 0 {
				if err := r.verify(ctx, candidate, verifyOptions{spec: s, drains: true}); err != nil {
					r.setTxn(configTxnStatus{Result: "unverified", Detail: firstLine(err.Error()), Candidate: short(candSHA), At: r.Now().UTC().Format(time.RFC3339)})
					return fmt.Errorf("the configuration is already active but the runtime does not match it, so it is not reported as applied: %w", err)
				}
			}
			if m, lkg, ok := r.readLKGMeta(); !ok || string(lkg) != candidate || !sameStrings(m.Services, s.IPVS.ServiceIDs()) {
				_ = r.commitLKG([]byte(candidate), s.IPVS.ServiceIDs())
			}
			r.clearMemo()
			r.setTxn(configTxnStatus{Result: "unchanged", Candidate: short(candSHA), LastGood: short(candSHA), At: r.Now().UTC().Format(time.RFC3339)})
			return nil
		}
		change = configChange{Kind: changeStart, Detail: "the configuration is unchanged but keepalived is not running"}
	}

	if m := r.readMemo(); m != nil && m.Candidate == candSHA {
		if retry, err := time.Parse(time.RFC3339, m.RetryAt); err == nil && r.Now().Before(retry) {
			return fmt.Errorf("this configuration failed %d time(s) (%s); not retrying until %s", m.Count, m.Reason, m.RetryAt)
		}
	}

	// 1. Validate the candidate; the active file is untouched until this passes.
	tmp, err := r.writeCandidate(candidate, activeInfo)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // a leftover is removed on every path; a renamed file no longer exists under this name
	if err := r.validate(ctx, tmp, secrets...); err != nil {
		memo := r.recordFailure(candSHA, "validation: "+firstLine(err.Error()))
		r.setTxn(configTxnStatus{Result: "rejected", Class: string(change.Kind), Detail: firstLine(err.Error()), Candidate: short(candSHA),
			Failures: memo.Count, RetryAt: memo.RetryAt, At: r.Now().UTC().Format(time.RFC3339)})
		return fmt.Errorf("candidate configuration rejected, the active configuration was not changed: %w", err)
	}

	// 2. Decide the rollback target and journal the transaction.
	target, hasTarget := r.readLKG()
	if !hasTarget && activeBytes != nil {
		if err := writeFileDurable(r.prevPath(), activeBytes, 0o600); err != nil {
			return fmt.Errorf("saving the previous configuration: %w", err)
		}
		target, hasTarget = activeBytes, true
	}
	rec := txnRecord{ID: candSHA[:8] + "-" + strconv.FormatInt(r.Now().UnixNano(), 36), Phase: phaseValidated, Class: string(change.Kind),
		Candidate: candSHA, Started: r.Now().UTC().Format(time.RFC3339)}
	if activeBytes != nil {
		rec.Previous = sha(activeBytes)
	}
	if err := r.saveJSON(r.journalPath(), rec); err != nil {
		return fmt.Errorf("writing the transaction journal: %w", err)
	}
	ownedBefore := (s.VIP != "" && r.VIPOwner(s.VIP)) || (s.VIP6 != "" && r.VIPOwner(s.VIP6))

	fail := func(stage string, cause error) error {
		return r.failAndRollback(ctx, s, rec, target, hasTarget, stage, cause, change)
	}

	// 3. Replace atomically, then 4. apply with the classified operation.
	if err := os.Rename(tmp, r.ConfPath); err != nil {
		return fail("replace", err) // the rename failed, so the active file is still the old one
	}
	_ = syncDir(filepath.Dir(r.ConfPath))
	rec.Phase = phaseReplaced
	_ = r.saveJSON(r.journalPath(), rec)
	report("installing", fmt.Sprintf("applying a validated configuration (%s)", change.Kind))
	if err := r.run(ctx, change.Kind); err != nil {
		return fail("apply", err)
	}
	rec.Phase = phaseApplied
	_ = r.saveJSON(r.journalPath(), rec)

	// 5. Verify the runtime, re-applying administrative drains as part of it.
	if err := r.verify(ctx, candidate, verifyOptions{spec: s, drains: true, ownerKept: ownedBefore && change.Kind == changeReload}); err != nil {
		return fail("verify", err)
	}

	// 6. Commit: only now does the candidate become the last known good.
	if err := r.commitLKG([]byte(candidate), s.IPVS.ServiceIDs()); err != nil {
		return fail("commit", fmt.Errorf("recording the last known good: %w", err))
	}
	_ = os.Remove(r.journalPath())
	_ = os.Remove(r.prevPath())
	r.clearMemo()
	r.setTxn(configTxnStatus{Result: "verified", Class: string(change.Kind), Detail: change.Detail, Candidate: short(candSHA), LastGood: short(candSHA), At: r.Now().UTC().Format(time.RFC3339)})
	return nil
}

// failAndRollback restores the rollback target and verifies it. It always
// returns an error: a failed transaction is never a successful convergence.
func (r *Role) failAndRollback(ctx context.Context, s *Spec, rec txnRecord, target []byte, hasTarget bool, stage string, cause error, change configChange) error {
	rec.Phase, rec.Reason = phaseRollingBack, stage+": "+firstLine(cause.Error())
	_ = r.saveJSON(r.journalPath(), rec)
	memo := r.recordFailure(rec.Candidate, rec.Reason)
	rbErr := r.rollbackTo(ctx, s, target, hasTarget, change.Kind)
	at := r.Now().UTC().Format(time.RFC3339)
	if rbErr != nil {
		rec.Phase = phaseRollbackFailed
		_ = r.saveJSON(r.journalPath(), rec)
		r.setTxn(configTxnStatus{Result: "rollback_failed", Class: rec.Class, Detail: rbErr.Error(), Candidate: short(rec.Candidate), Failures: memo.Count, RetryAt: memo.RetryAt, At: at})
		return fmt.Errorf("CRITICAL: configuration %s failed (%v) and the rollback to the last known good also failed: %v", stage, cause, rbErr)
	}
	_ = os.Remove(r.journalPath())
	_ = os.Remove(r.prevPath())
	last := ""
	if hasTarget {
		last = short(sha(target))
	}
	r.setTxn(configTxnStatus{Result: "rolled_back", Class: rec.Class, Detail: rec.Reason, Candidate: short(rec.Candidate), LastGood: last, Failures: memo.Count, RetryAt: memo.RetryAt, At: at})
	return fmt.Errorf("configuration %s failed and was rolled back to the last known good: %w", stage, cause)
}

// rollbackTo restores target as the active file, applies it and verifies it.
// With no target (a failed first install) the file is removed and keepalived
// stopped. A reload-class failure is first rolled back with a reload; if that
// cannot be verified the rollback escalates to a restart, and says so.
func (r *Role) rollbackTo(ctx context.Context, s *Spec, target []byte, hasTarget bool, kind changeKind) error {
	if !hasTarget {
		_ = os.Remove(r.ConfPath)
		if _, _, err := r.Host.R.Run(ctx, "systemctl", "stop", UnitName); err != nil {
			return fmt.Errorf("there was no previous configuration and stopping keepalived failed: %w", err)
		}
		return nil
	}
	info, _ := os.Stat(r.ConfPath)
	tmp, err := r.writeCandidate(string(target), info)
	if err != nil {
		return fmt.Errorf("preparing the previous configuration: %w", err)
	}
	defer os.Remove(tmp)
	if err := os.Rename(tmp, r.ConfPath); err != nil {
		return fmt.Errorf("restoring the previous configuration: %w", err)
	}
	_ = syncDir(filepath.Dir(r.ConfPath))
	if got, err := os.ReadFile(r.ConfPath); err != nil || string(got) != string(target) {
		return errors.New("the restored file does not match the last known good")
	}
	ops := []changeKind{kind}
	if kind == changeReload {
		ops = []changeKind{changeReload, changeRestart} // explicit escalation, reported below
	}
	var last error
	for i, op := range ops {
		if op == changeStart && r.serviceActive(ctx) {
			op = changeRestart
		}
		if err := r.run(ctx, op); err != nil {
			last = err
			continue
		}
		if err := r.verify(ctx, string(target), verifyOptions{spec: s, drains: true}); err != nil {
			last = err
			continue
		}
		if i > 0 {
			r.Logger.Printf("keepalived: rollback needed a restart after the reload rollback could not be verified")
		}
		return nil
	}
	return fmt.Errorf("the previous configuration could not be applied and verified: %w", last)
}

// recoverInterrupted finishes a transaction the agent did not (a crash, a
// restart, a power loss). The state it can find, by journal phase:
//
//	validated      the active file was never replaced: drop the journal
//	replaced,      the candidate may be active but was never verified: roll back
//	applied        to the last known good (or the saved previous file)
//	rolling_back,  a rollback did not finish or did not verify: do it again
//	rollback_failed
//
// It runs before any new candidate is considered.
func (r *Role) recoverInterrupted(ctx context.Context, s *Spec, report func(state, message string)) error {
	r.cleanStaleCandidates()
	raw, err := os.ReadFile(r.journalPath())
	if err != nil {
		return nil
	}
	var rec txnRecord
	if json.Unmarshal(raw, &rec) != nil {
		// A journal that cannot be read means the phase is unknown: treat the active
		// file as unverified and restore the last known good if there is one.
		rec = txnRecord{Phase: phaseReplaced, Class: string(changeRestart)}
	}
	if rec.Phase == phaseValidated {
		_ = os.Remove(r.journalPath())
		return nil
	}
	report("installing", "recovering from an interrupted configuration change")
	target, has := r.readLKG()
	if !has {
		if b, err := os.ReadFile(r.prevPath()); err == nil {
			target, has = b, true
		}
	}
	kind := changeKind(rec.Class)
	if kind != changeReload && kind != changeRestart && kind != changeStart {
		kind = changeRestart
	}
	if err := r.rollbackTo(ctx, s, target, has, kind); err != nil {
		rec.Phase = phaseRollbackFailed
		_ = r.saveJSON(r.journalPath(), rec)
		r.setTxn(configTxnStatus{Result: "rollback_failed", Class: rec.Class, Detail: err.Error(), At: r.Now().UTC().Format(time.RFC3339)})
		return fmt.Errorf("CRITICAL: recovering from an interrupted configuration change failed: %w", err)
	}
	_ = os.Remove(r.journalPath())
	_ = os.Remove(r.prevPath())
	return nil
}

func (r *Role) cleanStaleCandidates() {
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(r.ConfPath), ".candidate-*"))
	for _, m := range matches {
		_ = os.Remove(m)
	}
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
