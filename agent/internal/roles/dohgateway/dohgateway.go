// Package dohgateway converges the restricted DoH gateway on a DNS backend: a hardened
// systemd unit that runs `adguard-admin-agent doh-gateway run`, its configuration, and the
// rollback to the last configuration that became ready.
//
// The role is locked: a production build refuses an enabled spec (Available is false) until
// R5 delivers certificate hot reload, validation and last-known-good certificate retention.
// A disabled spec is always accepted and removes the gateway, so a downgrade can clean up.
//
// Converge is a transaction:
//
//  1. the listener plan must be safe (the admin interface is not on a client-facing address);
//  2. the candidate configuration is written beside the live one and checked by
//     `doh-gateway check` (strict parse, certificate loaded and valid for the name);
//  3. the live configuration is kept as the last known good, the candidate replaces it;
//  4. the unit is (re)started and the gateway's own status file must report "ready", fresh
//     since the restart: a TCP port that listens is not enough;
//  5. on any failure the last known good configuration is restored and restarted; with none,
//     the gateway is stopped and removed. The error is returned either way.
package dohgateway

import (
	"adguard-admin/agent/internal/activation"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"adguard-admin/agent/internal/certstore"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/dnsprobe"
	"adguard-admin/agent/internal/dohgw"
	"adguard-admin/agent/internal/listeners"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/services"
)

const (
	Binary     = "/usr/local/bin/adguard-admin-agent"
	UnitName   = "adguard-admin-doh-gateway.service"
	UnitPath   = "/etc/systemd/system/" + UnitName
	ConfigDir  = "/etc/adguard-admin-doh-gateway"
	StatusPath = "/run/adguard-admin-doh-gateway/status.json"
	// ControlSocket is where the agent pushes renewed certificates to the running gateway (R5).
	ControlSocket = "/run/adguard-admin-doh-gateway/control.sock"
	// DefaultStoreDir is the agent's certificate store; the gateway's credentials are its LIVE
	// generation, never the receiver's raw files, so a restart can only ever load a certificate
	// the agent has already validated.
	DefaultStoreDir = config.DefaultStateDir + "/certs"
)

// Available says whether this build may run the gateway. False in every production
// build; only tests switch it on.
var Available = false

// Spec is the desired state.
type Spec struct {
	Enabled   bool     `json:"enabled"`
	TLSName   string   `json:"tls_name"`
	Addresses []string `json:"addresses"` // client-facing: VIPs on lo and the backend's own addresses
	Port      int      `json:"port"`
	WebBind   string   `json:"web_bind"` // AdGuard Home's admin bind; must be loopback
	WebPort   int      `json:"web_port"`
	CertFile  string   `json:"cert_file,omitempty"`
	KeyFile   string   `json:"key_file,omitempty"`
	// ProbeClientID makes the gateway's readiness probe identify itself to AdGuard Home (R6.2.7). The manager sets
	// it only once the matching persistent client exists. Empty keeps the unidentified probe.
	ProbeClientID string `json:"probe_client_id,omitempty"`
}

// Role implements roles.Role.
type Role struct {
	Host       services.Host
	ConfigDir  string
	UnitPath   string
	StatusPath string
	Timeout    time.Duration
	Interval   time.Duration
	Now        func() time.Time
	Sleep      func(time.Duration)
	StoreDir   string // the certificate store whose live generation the unit loads; default DefaultStoreDir
	// Inputs adds what lies outside this role to its failure fingerprint (the state of AdGuard Home's
	// DoH policy, wired by the agent), so a held failure is tried again when that changes.
	Inputs func() string
}

func (r *Role) store() string {
	if r.StoreDir != "" {
		return r.StoreDir
	}
	return DefaultStoreDir
}

func (r *Role) liveCert() string { return filepath.Join(r.store(), "live", certstore.CertFile) }
func (r *Role) liveKey() string  { return filepath.Join(r.store(), "live", certstore.KeyFile) }

// New builds a role with production defaults.
func New(h services.Host) *Role {
	return &Role{Host: h, ConfigDir: ConfigDir, UnitPath: UnitPath, StatusPath: StatusPath,
		Timeout: 40 * time.Second, Interval: 500 * time.Millisecond, Now: time.Now, Sleep: time.Sleep}
}

func (r *Role) Name() string { return "doh_gateway" }

func (r *Role) confPath() string { return filepath.Join(r.ConfigDir, "config.json") }
func (r *Role) lkgPath() string  { return filepath.Join(r.ConfigDir, "config.json.lkg") }

// Decode validates a spec. It never touches the host.
func (r *Role) Decode(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	s := &Spec{Enabled: true, Port: 443, WebBind: "127.0.0.1", WebPort: 3000, CertFile: r.liveCert(), KeyFile: r.liveKey()}
	var in Spec
	in = *s
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid doh_gateway spec: %w", err)
	}
	*s = in
	if !s.Enabled {
		return &Spec{Enabled: false}, nil
	}
	if !Available && !activation.Authorized("doh") {
		return nil, errors.New("the DoH gateway is not available in this agent build (encrypted DNS services are locked until the activation requirements are met)")
	}
	if _, err := dnsprobe.ValidTLSName(s.TLSName); err != nil {
		return nil, fmt.Errorf("tls_name: %w", err)
	}
	if s.Port < 1 || s.Port > 65535 || s.WebPort < 1 || s.WebPort > 65535 {
		return nil, errors.New("port and web_port must be 1-65535")
	}
	if len(s.Addresses) == 0 {
		return nil, errors.New("addresses: at least one client-facing address is required")
	}
	seen := map[string]bool{}
	for i, a := range s.Addresses {
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.Zone() != "" {
			return nil, fmt.Errorf("addresses[%d] %q must be a unicast IP address", i, a)
		}
		s.Addresses[i] = ip.String()
		if seen[s.Addresses[i]] {
			return nil, fmt.Errorf("addresses[%d] %q is duplicated", i, a)
		}
		seen[s.Addresses[i]] = true
	}
	sort.Strings(s.Addresses)
	if ip, err := netip.ParseAddr(s.WebBind); err != nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("web_bind %q must be a loopback address: the gateway forwards to it and no client-facing address may answer the admin interface", s.WebBind)
	}
	if s.ProbeClientID != "" {
		if err := dohgw.ValidProbeClientID(s.ProbeClientID); err != nil {
			return nil, fmt.Errorf("probe_client_id: %w", err)
		}
	}
	if err := r.plan(s).Err(); err != nil {
		return nil, err
	}
	for _, p := range []string{s.CertFile, s.KeyFile} {
		if !filepath.IsAbs(p) || strings.ContainsAny(p, "\n\r\"\\ ") {
			return nil, fmt.Errorf("credential path %q must be an absolute path without spaces or quotes", p)
		}
	}
	return s, nil
}

func (r *Role) plan(s *Spec) listeners.Plan {
	var client []netip.Addr
	for _, a := range s.Addresses {
		client = append(client, netip.MustParseAddr(a))
	}
	return listeners.Plan{ClientAddrs: client, GatewayPort: s.Port, GatewayOn: true,
		AdminAddr: netip.MustParseAddr(s.WebBind), AdminPort: s.WebPort, DNSBinds: client, DNSPort: 53}
}

// config renders the gateway's own configuration.
func (r *Role) config(s *Spec) ([]byte, error) {
	c := dohgw.Config{TLSName: s.TLSName, CertFile: s.CertFile, KeyFile: s.KeyFile,
		Upstream: "http://" + net.JoinHostPort(s.WebBind, fmt.Sprint(s.WebPort)),
		// 3000 is also the first-run wizard port: nothing management-related may answer on a client address.
		AdminPorts: adminPorts(s), StatusFile: r.StatusPath, ControlSocket: ControlSocket, ProbeClientID: s.ProbeClientID}
	for _, a := range s.Addresses {
		c.Listen = append(c.Listen, net.JoinHostPort(a, fmt.Sprint(s.Port)))
	}
	if _, err := c.Validate(); err != nil {
		return nil, err
	}
	return json.MarshalIndent(c, "", "  ")
}

func adminPorts(s *Spec) []int {
	ports := []int{s.WebPort}
	if s.WebPort != 3000 {
		ports = append(ports, 3000)
	}
	return ports
}

// Unit renders the systemd unit. Everything the gateway does not need is denied.
func Unit(s *Spec) string {
	return fmt.Sprintf(`# generated by adguard-admin-agent: restricted DoH gateway
[Unit]
Description=adguard-admin restricted DoH gateway
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
ExecStart=%s doh-gateway run --config %s/config.json
DynamicUser=yes
RuntimeDirectory=adguard-admin-doh-gateway
RuntimeDirectoryMode=0755
LoadCredential=%s:%s
LoadCredential=%s:%s
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
UMask=0077
LimitNOFILE=4096
TasksMax=256
MemoryMax=256M
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, Binary, ConfigDir, filepath.Base(s.CertFile), s.CertFile, filepath.Base(s.KeyFile), s.KeyFile)
}

func hash(b ...[]byte) string {
	h := sha256.New()
	for _, x := range b {
		h.Write(x)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Converge brings the host to the spec.
func (r *Role) Converge(ctx context.Context, spec any, _ string, report roles.Reporter) (roles.Outcome, error) {
	s := spec.(*Spec)
	if !s.Enabled {
		return roles.Outcome{Enabled: false}, r.remove(ctx)
	}
	if err := r.plan(s).Err(); err != nil {
		return roles.Outcome{}, roles.Deterministic(roles.ClassPolicy, ScopeGateway, err)
	}
	conf, err := r.config(s)
	if err != nil {
		return roles.Outcome{}, err
	}
	unit := []byte(Unit(s))
	oldConf, _ := os.ReadFile(r.confPath())
	oldUnit, _ := os.ReadFile(r.UnitPath)
	if bytes.Equal(oldConf, conf) && bytes.Equal(oldUnit, unit) {
		if st, err := r.readStatus(time.Time{}); err == nil && st.State == "ready" && r.active(ctx) {
			return roles.Outcome{Enabled: true, Version: hash(conf, unit)}, nil
		}
	}
	// 2. check the candidate before anything live changes.
	if err := os.MkdirAll(r.ConfigDir, 0o755); err != nil {
		return roles.Outcome{}, err
	}
	cand := filepath.Join(r.ConfigDir, "config.json.new")
	if err := config.WriteFileAtomic(cand, conf, 0o644); err != nil {
		return roles.Outcome{}, err
	}
	defer os.Remove(cand)
	report("configuring", "checking the DoH gateway configuration and certificate")
	if _, errOut, err := r.Host.R.Run(ctx, Binary, "doh-gateway", "check", "--config", cand); err != nil {
		class := roles.ClassPolicy
		if strings.Contains(strings.ToLower(firstLine(err, errOut)), "certificate") {
			class = roles.ClassCertificate
		}
		return roles.Outcome{}, roles.Deterministic(class, ScopeGateway, fmt.Errorf("the candidate gateway configuration was refused (nothing changed): %s", firstLine(err, errOut)))
	}
	// 3. keep the last known good, then replace.
	hadGood := len(oldConf) > 0 && len(oldUnit) > 0
	if hadGood {
		if err := config.WriteFileAtomic(r.lkgPath(), oldConf, 0o644); err != nil {
			return roles.Outcome{}, err
		}
	}
	if err := config.WriteFileAtomic(r.confPath(), conf, 0o644); err != nil {
		return roles.Outcome{}, err
	}
	if err := config.WriteFileAtomic(r.UnitPath, unit, 0o644); err != nil {
		return roles.Outcome{}, err
	}
	// 4. restart and require a fresh "ready".
	report("starting", "starting the DoH gateway")
	if err := r.restart(ctx); err != nil {
		return roles.Outcome{}, r.rollback(ctx, hadGood, oldConf, oldUnit, err)
	}
	if err := r.waitReady(ctx); err != nil {
		return roles.Outcome{}, r.rollback(ctx, hadGood, oldConf, oldUnit, err)
	}
	return roles.Outcome{Enabled: true, Version: hash(conf, unit)}, nil
}

func (r *Role) restart(ctx context.Context) error {
	if _, e, err := r.Host.R.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload: %s", firstLine(err, e))
	}
	if _, e, err := r.Host.R.Run(ctx, "systemctl", "enable", UnitName); err != nil {
		return fmt.Errorf("systemctl enable: %s", firstLine(err, e))
	}
	_ = os.Remove(r.StatusPath) // a stale "ready" must never satisfy the new start
	if _, e, err := r.Host.R.Run(ctx, "systemctl", "restart", UnitName); err != nil {
		return fmt.Errorf("systemctl restart: %s", firstLine(err, e))
	}
	return nil
}

func (r *Role) active(ctx context.Context) bool {
	_, _, err := r.Host.R.Run(ctx, "systemctl", "is-active", "--quiet", UnitName)
	return err == nil
}

func (r *Role) readStatus(notBefore time.Time) (*dohgw.Status, error) {
	raw, err := os.ReadFile(r.StatusPath)
	if err != nil {
		return nil, err
	}
	var st dohgw.Status
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if !notBefore.IsZero() && st.UpdatedAt.Before(notBefore) {
		return nil, errors.New("stale gateway status")
	}
	if time.Since(st.UpdatedAt) > 2*time.Minute && notBefore.IsZero() {
		return nil, errors.New("stale gateway status")
	}
	return &st, nil
}

// waitReady requires the gateway's own status file, written after the restart, to say ready.
func (r *Role) waitReady(ctx context.Context) error {
	start := r.Now().Add(-time.Second)
	deadline := r.Now().Add(r.Timeout)
	last := "no status yet"
	for {
		if st, err := r.readStatus(start); err == nil {
			if st.State == "ready" {
				return nil
			}
			last = st.State + " (" + strings.Join(st.Reasons, ",") + ")"
		}
		if !r.active(ctx) {
			last = "the unit is not active; " + last
		}
		if r.Now().After(deadline) {
			return fmt.Errorf("the DoH gateway did not become ready: %s", last)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		r.Sleep(r.Interval)
	}
}

// rollback restores the last known good configuration, or removes the gateway when
// there was none. The returned error carries the original cause.
func (r *Role) rollback(ctx context.Context, hadGood bool, oldConf, oldUnit []byte, cause error) error {
	if !hadGood {
		if err := r.remove(ctx); err != nil {
			return fmt.Errorf("%w (and removing the failed gateway: %v)", cause, err)
		}
		return roles.Deterministic(roles.ClassRejected, ScopeGateway, fmt.Errorf("%w; the failed gateway was removed; it will not be created again until the desired state, AdGuard Home's DoH policy or the certificate changes, or you retry", cause))
	}
	if err := config.WriteFileAtomic(r.confPath(), oldConf, 0o644); err != nil {
		return fmt.Errorf("%w (and restoring the configuration: %v)", cause, err)
	}
	if err := config.WriteFileAtomic(r.UnitPath, oldUnit, 0o644); err != nil {
		return fmt.Errorf("%w (and restoring the unit: %v)", cause, err)
	}
	if err := r.restart(ctx); err != nil {
		return fmt.Errorf("%w (and restarting the last known good: %v)", cause, err)
	}
	if err := r.waitReady(ctx); err != nil {
		return fmt.Errorf("%w (the last known good did not become ready either: %v)", cause, err)
	}
	return roles.Deterministic(roles.ClassRejected, ScopeGateway, fmt.Errorf("%w; the last known good configuration was restored; the new one will not be tried again until the desired state, AdGuard Home's DoH policy or the certificate changes, or you retry", cause))
}

func (r *Role) remove(ctx context.Context) error {
	_, _, _ = r.Host.R.Run(ctx, "systemctl", "disable", "--now", UnitName)
	var first error
	for _, p := range []string{r.UnitPath, r.confPath(), r.lkgPath(), r.StatusPath} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) && first == nil {
			first = err
		}
	}
	_, _, _ = r.Host.R.Run(ctx, "systemctl", "daemon-reload")
	return first
}

func firstLine(err error, stderr []byte) string {
	msg := strings.TrimSpace(string(stderr))
	if msg == "" {
		msg = err.Error()
	}
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i]
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

// statusBody is what the role reports.
type statusBody struct {
	Available bool `json:"available"`
	// Authorized is the run-time activation of the "doh" protocol, separate from the compile-time Available flag.
	Authorized bool     `json:"authorized"`
	Unit       string   `json:"unit"`
	Active     bool     `json:"active"`
	Ready      bool     `json:"ready"`
	State      string   `json:"state,omitempty"`
	Reasons    []string `json:"reasons,omitempty"`
	Listening  []string `json:"listening,omitempty"`
	CertState  string   `json:"certificate,omitempty"`
	// Probe is the readiness probe's identity state (R6.2.7), as the gateway reports it.
	Probe *dohgw.ProbeStatus `json:"probe,omitempty"`
	// Message is the last converge's error, Retry the held failure (R6.2.2).
	Message string           `json:"message,omitempty"`
	Retry   *roles.RetryInfo `json:"retry,omitempty"`
}

// ScopeGateway marks a held failure of the gateway itself.
const ScopeGateway = "doh_gateway"

// Fingerprint is what a held failure of this role depends on (roles.Fingerprinter).
func (r *Role) Fingerprint(ctx context.Context, spec any) string {
	s, _ := spec.(*Spec)
	if s == nil {
		return ""
	}
	h := sha256.New()
	if conf, err := r.config(s); err == nil {
		h.Write(conf)
	}
	h.Write([]byte(Unit(s)))
	if fi, err := os.Stat(r.liveCert()); err == nil {
		fmt.Fprintf(h, "cert=%d/%d", fi.Size(), fi.ModTime().UnixNano())
	}
	if r.Inputs != nil {
		h.Write([]byte(r.Inputs()))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Status renders the role's status body.
func (r *Role) Status(ctx context.Context, _ any, c roles.Common) (any, error) {
	b := statusBody{Available: Available, Authorized: activation.Authorized("doh"), Unit: UnitName, Active: r.active(ctx), Retry: c.Retry}
	if c.State == "error" {
		b.Message = c.Message
	}
	if st, err := r.readStatus(time.Time{}); err == nil {
		b.State, b.Reasons, b.Listening, b.Ready = st.State, st.Reasons, st.Listening, st.State == "ready" && b.Active
		b.Probe = st.Probe
	}
	return b, nil
}
