// Package aghtrust makes a native AdGuard Home, and nothing else on the host, trust the private DoT CA (R6.4.4).
//
// AdGuard Home has no CA setting for an upstream: it uses the system roots, which it reads once per process. So the CA is put in a directory
// of its own and AdGuard Home's unit gets SSL_CERT_DIR with the usual directories first and that one last. The host's trust store is not
// touched, AdGuard Home keeps every public root it had, and the new CA counts only after a restart.
//
// A change is a separate, approved step: preview, then apply with the preview's hash. Apply proves plain DNS before, restarts AdGuard Home
// once, proves that the running process has the setting and that plain DNS answers again, and otherwise puts everything back, restarts
// again and says whether that was proved. An interrupted change is put back when the agent starts.
package aghtrust

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/dotident"
	"adguard-admin/agent/internal/execx"
)

const (
	Dir        = "/etc/adguard-admin-dot-trust"
	DropInName = "20-adguard-admin-dot-trust.conf"
	Marker     = "# Written by adguard-admin-agent (R6.4.4): AdGuard Home, and only AdGuard Home, also trusts the private DoT CA."
	// usual are the directories Go reads when SSL_CERT_DIR is not set; the bundle files are read in any case.
	usual = "/etc/ssl/certs:/etc/pki/tls/certs"
	// exclusive is a directory that, when it holds a certificate, makes AdGuard Home ignore every other root.
	exclusive = "/opt/etc/ssl/certs"
)

// Outcome words.
const (
	Done       = "done"
	RolledBack = "rolled_back" // put back, and proved
	Unproven   = "unproven"    // put back, but not proved: look at this host now
)

// Last is the result of the last change.
type Last struct {
	Action  string    `json:"action"`
	Outcome string    `json:"outcome"`
	Reason  string    `json:"reason,omitempty"`
	At      time.Time `json:"at"`
}

// Status is measured on every call.
type Status struct {
	Supported     bool     `json:"supported"`
	Reasons       []string `json:"reasons,omitempty"` // why trust cannot be managed here
	Installed     bool     `json:"installed"`         // the setting and the CA file are in place
	Active        bool     `json:"active"`            // the running AdGuard Home process was started with them
	CAFingerprint string   `json:"ca_fingerprint,omitempty"`
	PlainDNS      bool     `json:"plain_dns_ok"`
	Busy          bool     `json:"busy"`
	Last          *Last    `json:"last,omitempty"`
}

// Plan is what a change would do. Its hash is what the operator approves.
type Plan struct {
	Action        string   `json:"action"` // install | remove
	CAFingerprint string   `json:"ca_fingerprint,omitempty"`
	Namespace     string   `json:"namespace,omitempty"`
	File          string   `json:"file"`
	Before        string   `json:"before"`
	After         string   `json:"after"`
	Restart       bool     `json:"restart"` // always true: AdGuard Home is restarted once
	Refusals      []string `json:"refusals,omitempty"`
	Hash          string   `json:"hash"`
}

// Env is the host. Tests replace the parts.
type Env struct {
	Root      string // "" is /
	Run       execx.Runner
	Unit      string // AdGuardHome
	StatePath string
	// Native says whether this agent manages AdGuard Home as a systemd service here, and if not, why.
	Native func() (bool, string)
	// CA is the CA of this host's DoT identity, or nil.
	CA func() *x509.Certificate
	// Allowed is the operator's dot grant.
	Allowed func() bool
	// UsesDoT says whether AdGuard Home's own configuration names the local DoT listener.
	UsesDoT func() (bool, error)
	// PlainDNS proves AdGuard Home answers plain DNS; resolved says whether the answer was a real one.
	PlainDNS func(ctx context.Context) (resolved bool, err error)
	Sleep    func(time.Duration)
	Now      func() time.Time
	Tries    int // how often plain DNS is tried after a restart (once a second); 0 is 45

	mu   sync.Mutex
	busy bool
	bmu  sync.Mutex
}

type journal struct {
	Open    bool   `json:"open"`
	Action  string `json:"action,omitempty"`
	Before  string `json:"before"`
	Had     bool   `json:"had"`
	NewDir  string `json:"new_dir,omitempty"`
	Resolve bool   `json:"resolved_before"`
	Last    *Last  `json:"last,omitempty"`
}

func (e *Env) path(p string) string { return filepath.Join("/", e.Root, p) }
func (e *Env) dropIn() string       { return "/etc/systemd/system/" + e.Unit + ".service.d/" + DropInName }
func (e *Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}
func (e *Env) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (e *Env) load() journal {
	var j journal
	if b, err := os.ReadFile(e.StatePath); err == nil {
		_ = json.Unmarshal(b, &j)
	}
	return j
}
func (e *Env) save(j journal) error {
	b, _ := json.Marshal(j)
	if err := os.MkdirAll(filepath.Dir(e.StatePath), 0o700); err != nil {
		return err
	}
	return config.WriteFileAtomic(e.StatePath, b, 0o600)
}

func caDir(fp string) string { return Dir + "/ca-" + fp[:16] }
func value(fp string) string { return usual + ":" + caDir(fp) }
func render(fp string) string {
	return Marker + "\n[Service]\nEnvironment=\"SSL_CERT_DIR=" + value(fp) + "\"\n"
}

var dirRe = regexp.MustCompile(regexp.QuoteMeta(Dir) + `/ca-([0-9a-f]{16})"`)

func (e *Env) read() (string, bool) {
	b, err := os.ReadFile(e.path(e.dropIn()))
	return string(b), err == nil
}

// installedFP is the CA fingerprint the drop-in on disk names, checked against the CA file; "" when either is missing or not ours.
func (e *Env) installedFP() string {
	b, ok := e.read()
	m := dirRe.FindStringSubmatch(b)
	if !ok || m == nil {
		return ""
	}
	raw, err := os.ReadFile(e.path(Dir + "/ca-" + m[1] + "/ca.pem"))
	if err != nil {
		return ""
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return ""
	}
	fp := certstore.Fingerprint(blk.Bytes)
	if fp[:16] != m[1] || b != render(fp) {
		return ""
	}
	return fp
}

// processEnv reads the environment the running AdGuard Home was started with.
func (e *Env) processEnv(ctx context.Context) (map[string]string, error) {
	pid, err := e.MainPID(ctx)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(e.path("/proc/" + strconv.Itoa(pid) + "/environ"))
	if err != nil {
		return nil, errors.New("the environment of the AdGuard Home process cannot be read")
	}
	out := map[string]string{}
	for _, kv := range strings.Split(string(b), "\x00") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[k] = v
		}
	}
	return out, nil
}

// MainPID is the process id of the running service.
func (e *Env) MainPID(ctx context.Context) (int, error) {
	out, _, err := e.Run.Run(ctx, "systemctl", "show", "-p", "MainPID", "--value", e.Unit)
	pid, perr := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || perr != nil || pid <= 0 {
		return 0, errors.New("AdGuard Home is not running as a service")
	}
	return pid, nil
}

func (e *Env) unsupported(ctx context.Context) []string {
	if ok, why := e.Native(); !ok {
		return []string{why}
	}
	var out []string
	if ents, _ := os.ReadDir(e.path(exclusive)); len(ents) > 0 {
		out = append(out, exclusive+" exists; AdGuard Home then ignores every other root certificate")
	}
	env, err := e.processEnv(ctx)
	if err != nil {
		return append(out, err.Error())
	}
	if env["SSL_CERT_FILE"] != "" {
		out = append(out, "AdGuard Home already runs with its own SSL_CERT_FILE setting")
	}
	if v := env["SSL_CERT_DIR"]; v != "" && !strings.HasPrefix(v, usual+":"+Dir+"/ca-") {
		out = append(out, "AdGuard Home already runs with its own SSL_CERT_DIR setting")
	}
	if b, ok := e.read(); ok && !strings.HasPrefix(b, Marker) {
		out = append(out, "a file named like the trust setting exists and was not written by this agent")
	}
	return out
}

// Status measures; it changes nothing.
func (e *Env) Status(ctx context.Context) Status {
	st := Status{Reasons: e.unsupported(ctx), CAFingerprint: e.installedFP(), Last: e.load().Last, Busy: e.isBusy()}
	st.Supported, st.Installed = len(st.Reasons) == 0, st.CAFingerprint != ""
	if env, err := e.processEnv(ctx); err == nil && st.Installed {
		st.Active = env["SSL_CERT_DIR"] == value(st.CAFingerprint)
	}
	if ok, _ := e.Native(); ok {
		_, err := e.PlainDNS(ctx)
		st.PlainDNS = err == nil
	}
	return st
}

// TrustedCA is the fingerprint of the CA AdGuard Home is set to trust, or "".
func (e *Env) TrustedCA() string { return e.installedFP() }

func (e *Env) isBusy() bool {
	e.bmu.Lock()
	defer e.bmu.Unlock()
	return e.busy
}
func (e *Env) setBusy(b bool) {
	e.bmu.Lock()
	e.busy = b
	e.bmu.Unlock()
}

// Preview says exactly what a change would do and what forbids it. It changes nothing.
func (e *Env) Preview(ctx context.Context, action string) (Plan, error) {
	p := Plan{Action: action, File: e.dropIn(), Restart: true}
	p.Before, _ = e.read()
	switch action {
	case "install":
		p.Refusals = e.unsupported(ctx)
		if !e.Allowed() {
			p.Refusals = append(p.Refusals, "DNS-over-TLS is not authorized on this host")
		}
		ca := e.CA()
		if ca == nil {
			p.Refusals = append(p.Refusals, "this host has no DoT certificate of its own yet")
			break
		}
		ns, err := dotident.CheckCA(ca, e.now())
		if err != nil {
			p.Refusals = append(p.Refusals, "the DoT CA was refused: "+err.Error())
			break
		}
		p.CAFingerprint, p.Namespace = certstore.Fingerprint(ca.Raw), ns
		p.After = render(p.CAFingerprint)
		if st := e.installedFP(); st == p.CAFingerprint {
			if env, err := e.processEnv(ctx); err == nil && env["SSL_CERT_DIR"] == value(st) {
				p.Refusals = append(p.Refusals, "AdGuard Home already trusts this CA")
			}
		}
	case "remove":
		if ok, why := e.Native(); !ok {
			p.Refusals = append(p.Refusals, why)
		}
		if p.Before == "" {
			p.Refusals = append(p.Refusals, "there is no trust setting to remove")
		} else if !strings.HasPrefix(p.Before, Marker) {
			p.Refusals = append(p.Refusals, "the trust setting was not written by this agent")
		}
		if uses, err := e.UsesDoT(); err != nil {
			p.Refusals = append(p.Refusals, "AdGuard Home's configuration cannot be read")
		} else if uses {
			p.Refusals = append(p.Refusals, "AdGuard Home still uses the local DoT listener; withdraw that upstream first")
		}
	default:
		return p, errors.New("action must be install or remove")
	}
	b, _ := json.Marshal([]string{p.Action, p.CAFingerprint, p.File, p.Before, p.After})
	h := sha256.Sum256(b)
	p.Hash = hex.EncodeToString(h[:])
	return p, nil
}

func (e *Env) restart(ctx context.Context) error {
	if _, _, err := e.Run.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemd did not read the setting: %v", err)
	}
	if _, _, err := e.Run.Run(ctx, "systemctl", "restart", e.Unit); err != nil {
		return fmt.Errorf("AdGuard Home did not restart: %v", err)
	}
	return nil
}

func (e *Env) waitPlain(ctx context.Context, needResolve bool) error {
	n := e.Tries
	if n == 0 {
		n = 45
	}
	var last error
	for i := 0; i < n; i++ {
		resolved, err := e.PlainDNS(ctx)
		if err == nil && (resolved || !needResolve) {
			return nil
		}
		if err == nil {
			err = errors.New("AdGuard Home answers but no longer resolves")
		}
		last = err
		e.sleep(time.Second)
	}
	return fmt.Errorf("plain DNS on AdGuard Home was not proved: %v", last)
}

// writeSetting makes the drop-in hold exactly b, or be absent.
func (e *Env) writeSetting(b string, present bool) error {
	p := e.path(e.dropIn())
	if !present {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return config.WriteFileAtomic(p, []byte(b), 0o644)
}

// Apply does one approved change. The hash must be the one of a preview that still holds.
func (e *Env) Apply(ctx context.Context, action, hash string) (Last, error) {
	if !e.mu.TryLock() {
		return Last{}, errors.New("a trust change is already running on this host")
	}
	defer e.mu.Unlock()
	e.setBusy(true)
	defer e.setBusy(false)
	p, err := e.Preview(ctx, action)
	if err != nil {
		return Last{}, err
	}
	if len(p.Refusals) > 0 {
		return Last{}, errors.New(strings.Join(p.Refusals, "; "))
	}
	if hash != p.Hash {
		return Last{}, errors.New("the host changed since the preview; preview again")
	}
	resolved, err := e.PlainDNS(ctx)
	if err != nil {
		return Last{}, fmt.Errorf("AdGuard Home does not answer plain DNS now, so nothing was changed: %v", err)
	}
	j := e.load()
	if j.Open {
		return Last{}, errors.New("an earlier trust change is not settled yet")
	}
	j = journal{Open: true, Action: action, Before: p.Before, Had: p.Before != "", Resolve: resolved, Last: j.Last}
	if action == "install" {
		j.NewDir = caDir(p.CAFingerprint)
	}
	if err := e.save(j); err != nil {
		return Last{}, err
	}
	why := e.change(ctx, p, resolved)
	if why == nil {
		return e.settle(j, Last{Action: action, Outcome: Done, At: e.now().UTC()})
	}
	return e.undo(ctx, j, why.Error())
}

func (e *Env) change(ctx context.Context, p Plan, resolved bool) error {
	if p.Action == "install" {
		ca := e.CA()
		if ca == nil || certstore.Fingerprint(ca.Raw) != p.CAFingerprint {
			return errors.New("the CA changed")
		}
		d := e.path(caDir(p.CAFingerprint))
		for _, m := range []string{e.path(Dir), d} { // public, and readable whatever user AdGuard Home runs as
			if err := os.MkdirAll(m, 0o755); err != nil {
				return err
			}
			if err := os.Chmod(m, 0o755); err != nil {
				return err
			}
		}
		if err := config.WriteFileAtomic(filepath.Join(d, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o644); err != nil {
			return err
		}
	}
	if err := e.writeSetting(p.After, p.Action == "install"); err != nil {
		return err
	}
	if err := e.restart(ctx); err != nil {
		return err
	}
	if err := e.waitPlain(ctx, resolved); err != nil {
		return err
	}
	env, err := e.processEnv(ctx)
	if err != nil {
		return err
	}
	if p.Action == "install" && env["SSL_CERT_DIR"] != value(p.CAFingerprint) {
		return errors.New("the running AdGuard Home does not have the trust setting")
	}
	if p.Action == "remove" && strings.Contains(env["SSL_CERT_DIR"], Dir) {
		return errors.New("the running AdGuard Home still has the trust setting")
	}
	return nil
}

// undo puts the previous setting back and proves it.
func (e *Env) undo(ctx context.Context, j journal, why string) (Last, error) {
	l := Last{Action: j.Action, Outcome: RolledBack, Reason: why, At: e.now().UTC()}
	err := e.writeSetting(j.Before, j.Had)
	if err == nil {
		err = e.restart(ctx)
	}
	if err == nil {
		err = e.waitPlain(ctx, j.Resolve)
	}
	if b, ok := e.read(); err == nil && (ok != j.Had || b != j.Before) {
		err = errors.New("the setting on disk is not the previous one")
	}
	if err != nil {
		l.Outcome, l.Reason = Unproven, why+"; and the return to the previous setting was not proved: "+err.Error()
	}
	return e.settle(j, l)
}

func (e *Env) settle(j journal, l Last) (Last, error) {
	keep := ""
	if fp := e.installedFP(); fp != "" {
		keep = "ca-" + fp[:16]
	}
	if ents, err := os.ReadDir(e.path(Dir)); err == nil {
		for _, d := range ents {
			if d.Name() != keep && strings.HasPrefix(d.Name(), "ca-") {
				_ = os.RemoveAll(filepath.Join(e.path(Dir), d.Name()))
			}
		}
		if keep == "" {
			_ = os.Remove(e.path(Dir))
		}
	}
	return l, e.save(journal{Last: &l})
}

// Recover puts back a change that was interrupted by the end of the agent.
func (e *Env) Recover(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	j := e.load()
	if !j.Open {
		return
	}
	e.setBusy(true)
	defer e.setBusy(false)
	_, _ = e.undo(ctx, j, "the agent stopped during the change")
}
