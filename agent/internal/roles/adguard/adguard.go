// Package adguard converges an AdGuard Home install (container or native) to
// the control plane's spec, runs its first-run wizard and reports its state.
package adguard

import (
	"adguard-admin/agent/internal/activation"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"adguard-admin/agent/internal/aghyaml"
	"adguard-admin/agent/internal/dnsprobe"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/services"
)

const (
	ContainerName = "adguardhome"
	UnitName      = "AdGuardHome"
	DefaultImage  = "adguard/adguardhome:latest"
	// InstallScriptURL is AdGuard's official native installer.
	InstallScriptURL = "https://raw.githubusercontent.com/AdguardTeam/AdGuardHome/master/scripts/install.sh"
	labelManaged     = "adguard-admin.managed"
	labelHash        = "adguard-admin.spec-hash"
)

// Spec is the desired state for this role.
type Spec struct {
	Enabled       bool     `json:"enabled"`
	InstallMethod string   `json:"install_method"`
	Image         string   `json:"image"`
	WebBind       string   `json:"web_bind"`
	WebPort       int      `json:"web_port"`
	DNSBind       []string `json:"dns_bind"`
	explicitBinds bool     // set by Converge when DNSBind was derived from a wildcard because of the resolver stub
	planNote      string   // why the binds are explicit; said only when a pass really acts (a pass that changes nothing publishes no state)
	DNSPort       int      `json:"dns_port"`
	AdminUsername string   `json:"admin_username"`
	AdminPassword string   `json:"admin_password"`
	// AdminPasswordHash is the bcrypt hash of AdminPassword, sent once the
	// operator has chosen their own password. When AdGuard rejects the login
	// the agent writes it into AdGuardHome.yaml and restarts AdGuard.
	AdminPasswordHash string `json:"admin_password_hash,omitempty"`
	// Network is the container's network mode: "host" (default) or "bridge".
	// Host networking is the default because a published port is a DNAT rule
	// in PREROUTING, which runs before IPVS's LOCAL_IN hook: on a director
	// that also runs AdGuard in a bridged container, packets to the VIP are
	// rewritten to the container before IPVS can see them, so the owner answers
	// everything itself and nothing is balanced. It also needs Docker's
	// userland proxy to reach a loopback-published port.
	Network string `json:"network"`
	// DoHBackend prepares AdGuard Home to sit behind the restricted DoH gateway
	// (tls.allow_unencrypted_doh, loopback in dns.trusted_proxies, no tls.port_https, admin
	// on loopback). It is refused by every production build; see DoHBackendAvailable.
	DoHBackend bool `json:"doh_backend,omitempty"`
	// TLS points AdGuard Home's DoT and DoQ at the agent's certificate store (R5). Refused by every
	// production build; see EncryptedListenersAvailable.
	TLS *TLSListeners `json:"tls_listeners,omitempty"`
}

// EncryptedListenersAvailable says whether this build may configure AdGuard Home's DoT and DoQ
// listeners. False in every production build; only tests switch it on.
var EncryptedListenersAvailable = false

// TLSListeners is the encrypted listener request.
type TLSListeners struct {
	ServerName string `json:"server_name"`
	StoreDir   string `json:"store_dir"`          // the agent's certificate store (its live generation is used)
	DoTPort    int    `json:"dot_port,omitempty"` // default 853
	DoQPort    int    `json:"doq_port,omitempty"` // 0 = off; default off
}

func (t *TLSListeners) settings() aghyaml.EncryptedSettings {
	return aghyaml.EncryptedSettings{ServerName: t.ServerName,
		CertPath: filepath.Join(t.StoreDir, "live", "fullchain.pem"), KeyPath: filepath.Join(t.StoreDir, "live", "privkey.pem"),
		DoTPort: t.DoTPort, DoQPort: t.DoQPort}
}

// DoHBackendAvailable says whether this build may prepare AdGuard Home for the DoH
// gateway. False in every production build (R5 has not delivered certificate hot reload,
// validation and last-known-good retention); only tests switch it on.
var DoHBackendAvailable = false

// WizardBase is where a fresh instance's first-run wizard listens on the host
// network (the wizard always binds :3000 until configured).
const WizardBase = "http://127.0.0.1:3000"

// LocalBase is the loopback URL of the web API.
func (s *Spec) LocalBase() string { return fmt.Sprintf("http://127.0.0.1:%d", s.WebPort) }

// Role implements roles.Role.
type Role struct {
	Host        services.Host
	HTTP        *http.Client
	BareDir     string        // /opt/AdGuardHome
	WaitTimeout time.Duration // how long to wait for the web API after a start
	Sleep       func(time.Duration)
	// WizardBase is where a fresh host-network container's wizard answers;
	// tests point it at a mock.
	WizardBase string
	// Fetch downloads a URL (the native installer); tests replace it.
	Fetch func(ctx context.Context, url string) ([]byte, error)
	// HostAddrs lists the addresses assigned to this host (nil: the kernel's); tests replace it.
	HostAddrs func() ([]netip.Addr, error)
	// DropInDir is where the unit's ordering drop-in goes (a native install with explicit binds).
	DropInDir string
}

// New builds a role with production defaults.
func New(h services.Host) *Role {
	r := &Role{
		Host: h,
		// Never follow redirects: an unconfigured instance answers /control/status
		// with a 302 to its install page, and a configured one may redirect to
		// its login page. Either is "the server answered". Following the
		// redirect could end on an address the agent cannot reach, which made
		// a healthy container look silent.
		HTTP: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		BareDir:     "/opt/AdGuardHome",
		DropInDir:   "/etc/systemd/system/" + UnitName + ".service.d",
		WaitTimeout: 90 * time.Second,
		Sleep:       time.Sleep,
		WizardBase:  WizardBase,
	}
	r.Fetch = func(ctx context.Context, url string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	}
	return r
}

func (r *Role) Name() string { return "adguard" }

// Decode validates the spec and fills defaults.
func (r *Role) Decode(raw []byte) (any, error) {
	var in struct {
		Enabled       *bool         `json:"enabled"`
		InstallMethod string        `json:"install_method"`
		Image         string        `json:"image"`
		WebBind       string        `json:"web_bind"`
		WebPort       int           `json:"web_port"`
		DNSBind       []string      `json:"dns_bind"`
		DNSPort       int           `json:"dns_port"`
		AdminUsername string        `json:"admin_username"`
		AdminPassword string        `json:"admin_password"`
		PasswordHash  string        `json:"admin_password_hash"`
		Network       string        `json:"network"`
		DoHBackend    bool          `json:"doh_backend"`
		TLS           *TLSListeners `json:"tls_listeners"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid adguard spec: %w", err)
	}
	s := &Spec{
		Enabled: true, InstallMethod: "docker", Image: DefaultImage, WebBind: "127.0.0.1",
		WebPort: 3000, DNSBind: []string{"0.0.0.0"}, DNSPort: 53, Network: "host",
	}
	if in.Enabled != nil {
		s.Enabled = *in.Enabled
	}
	if in.Network != "" {
		if in.Network != "host" && in.Network != "bridge" {
			return nil, fmt.Errorf("network must be host or bridge")
		}
		s.Network = in.Network
	}
	if in.InstallMethod != "" {
		s.InstallMethod = in.InstallMethod
	}
	if s.InstallMethod != "docker" && s.InstallMethod != "bare_metal" {
		return nil, fmt.Errorf("install_method must be docker or bare_metal")
	}
	if in.Image != "" {
		if strings.ContainsAny(in.Image, " \t\n\"'") || strings.HasPrefix(in.Image, "-") {
			return nil, fmt.Errorf("image reference is not valid")
		}
		s.Image = in.Image
	}
	if in.WebBind != "" {
		if net.ParseIP(in.WebBind) == nil {
			return nil, fmt.Errorf("web_bind must be an IP address")
		}
		s.WebBind = in.WebBind
	}
	if in.WebPort != 0 {
		s.WebPort = in.WebPort
	}
	if in.DNSPort != 0 {
		s.DNSPort = in.DNSPort
	}
	for _, p := range []int{s.WebPort, s.DNSPort} {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("port %d out of range", p)
		}
	}
	if len(in.DNSBind) > 0 {
		for _, b := range in.DNSBind {
			if net.ParseIP(b) == nil {
				return nil, fmt.Errorf("dns_bind entry %q is not an IP address", b)
			}
		}
		s.DNSBind = in.DNSBind
	}
	s.AdminUsername, s.AdminPassword = in.AdminUsername, in.AdminPassword
	if h := in.PasswordHash; h != "" {
		if !validBcrypt(h) {
			return nil, fmt.Errorf("admin_password_hash is not a bcrypt hash")
		}
		s.AdminPasswordHash = h
	}
	if s.Enabled && (s.AdminUsername == "" || s.AdminPassword == "") {
		return nil, fmt.Errorf("admin_username and admin_password are required")
	}
	if in.DoHBackend {
		switch {
		case !DoHBackendAvailable && !activation.Authorized("doh"):
			return nil, errors.New("doh_backend is not available in this agent build (encrypted DNS services are locked until the activation requirements are met)")
		case s.InstallMethod == "docker" && s.Network != "host":
			return nil, errors.New("doh_backend needs docker host networking or a native install: a bridged container's published ports are rewritten before IPVS and before the gateway's exposure guard can see them")
		}
		if ip, perr := netip.ParseAddr(s.WebBind); perr != nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("doh_backend needs web_bind on a loopback address, not %q: no client-facing address may answer the admin interface", s.WebBind)
		}
		s.DoHBackend = true
	}
	if in.TLS != nil {
		t := *in.TLS
		switch {
		case !EncryptedListenersAvailable && !(activation.Authorized("dot") && (t.DoQPort == 0 || activation.Authorized("doq"))):
			return nil, errors.New("tls_listeners is not available in this agent build (encrypted DNS services are locked until the activation requirements are met)")
		case s.InstallMethod == "docker" && s.Network != "host":
			return nil, errors.New("tls_listeners needs docker host networking or a native install: a bridged container's published ports are rewritten before IPVS")
		}
		if _, err := dnsprobe.ValidTLSName(t.ServerName); err != nil {
			return nil, fmt.Errorf("tls_listeners.server_name: %w", err)
		}
		if !filepath.IsAbs(t.StoreDir) || filepath.Clean(t.StoreDir) != t.StoreDir || strings.ContainsAny(t.StoreDir, " \t\r\n\"'") {
			return nil, errors.New("tls_listeners.store_dir must be a clean absolute path without spaces or quotes")
		}
		if t.DoTPort == 0 {
			t.DoTPort = 853
		}
		for name, p := range map[string]int{"dot_port": t.DoTPort, "doq_port": t.DoQPort} {
			if p < 0 || p > 65535 || (name == "dot_port" && p < 1) {
				return nil, fmt.Errorf("tls_listeners.%s out of range", name)
			}
			if p != 0 && (p == s.DNSPort || p == s.WebPort || p == 443) {
				return nil, fmt.Errorf("tls_listeners.%s %d collides with plain DNS, the admin port or the DoH gateway's port", name, p)
			}
			if name == "doq_port" && p != 0 && p != 853 {
				// IPVS direct routing cannot remap a port, and the virtual DoQ service is UDP 853
				// only (RFC 9250's default), so a backend listener elsewhere would never be reached.
				return nil, fmt.Errorf("tls_listeners.doq_port must be 853 (or 0 for off): native DoQ is UDP 853 through IPVS direct routing, got %d", p)
			}
		}
		s.TLS = &t
	}
	return s, nil
}

// validBcrypt reports whether h looks like a bcrypt hash ($2a$/$2b$/$2y$, cost,
// 53 characters of salt and digest). The agent cannot verify it against the
// password without a bcrypt library; the login check after the restart does.
func validBcrypt(h string) bool {
	if len(h) != 60 || h[0] != '$' || h[1] != '2' || h[3] != '$' || h[6] != '$' {
		return false
	}
	switch h[2] {
	case 'a', 'b', 'x', 'y':
	default:
		return false
	}
	return !strings.ContainsAny(h, " \t\r\n\"'")
}

// Status renders the role's status body.
func (r *Role) Status(ctx context.Context, spec any, c roles.Common) (any, error) {
	out := map[string]any{
		"state": c.State, "desired_hash": c.DesiredHash, "applied_hash": c.AppliedHash,
		"version": c.Version, "message": c.Message, "last_change": c.LastChange,
	}
	if c.Retry != nil {
		out["retry"] = c.Retry
	}
	if s, ok := spec.(*Spec); ok && s != nil {
		out["web_url_local"] = s.LocalBase()
		out["install_method"] = s.InstallMethod
		out["doh_backend"] = s.DoHBackend
		out["tls_listeners"] = s.TLS != nil
		if s.InstallMethod == "docker" {
			out["container"] = ContainerName
		}
	}
	return out, nil
}

// Converge brings the host to the spec.
// say is the progress message of a step that really acts, with the reason for the explicit binds when there is one.
func (s *Spec) say(msg string) string {
	if s.planNote == "" {
		return msg
	}
	return msg + ". " + s.planNote
}

func (r *Role) Converge(ctx context.Context, spec any, hash string, report roles.Reporter) (roles.Outcome, error) {
	s := spec.(*Spec)
	if s.Enabled && !(s.InstallMethod == "docker" && s.Network == "bridge") {
		// Bridge mode lets Docker do the binding. Everywhere else AdGuard Home binds itself, so a resolver stub on the DNS port
		// (every stock Ubuntu Server) must be planned around before the first-run wizard is asked to bind anything.
		plan, err := r.planDNSBinds(ctx, s)
		if err != nil {
			// Held, not retried every 30 seconds: the fingerprint includes who holds the DNS port, so it is tried again as soon as that changes.
			if r.closeUnconfiguredSetup(ctx, s) {
				err = fmt.Errorf("%w. The unconfigured AdGuard Home was stopped so its login-free setup page is not left open", err)
			}
			return roles.Outcome{}, roles.Deterministic(roles.ClassRejected, "dns_port", err)
		}
		if plan.Explicit {
			// The note is NOT published here. Publishing "configuring" at the start of every pass made the role non-ready, and the agent's proxy
			// answer 503, for the length of every unchanged 30 second pass on every host with the resolver stub. It is said by the steps that act.
			c := *s
			c.DNSBind, c.explicitBinds, c.planNote = plan.Binds, true, plan.Note
			s = &c
		}
	}
	var out roles.Outcome
	var err error
	if s.InstallMethod == "docker" {
		out, err = r.convergeDocker(ctx, s, hash, report)
	} else {
		out, err = r.convergeBare(ctx, s, hash, report)
	}
	var fe *firstRunError
	if errors.As(err, &fe) {
		// The first-run setup page answers on every address with no login. A failed attempt must not leave it open until the next one.
		r.closeSetup(ctx, s)
		err = roles.Deterministic(roles.ClassRejected, "first_run", fmt.Errorf("%w. The setup page was closed (AdGuard Home stopped) until the inputs change or you retry", err))
	}
	return out, err
}

// firstRunError marks a failure of the first-run wizard of an instance that is still unconfigured.
type firstRunError struct{ msg string }

func (e *firstRunError) Error() string { return e.msg }

// closeUnconfiguredSetup stops an instance that is running but was never configured (the upstream installer starts it at once, so its setup page
// is already open), and says whether it did. A configured instance is never touched.
func (r *Role) closeUnconfiguredSetup(ctx context.Context, s *Spec) bool {
	if s.InstallMethod == "docker" {
		yamlPath, err := r.confVolumeYAML(ctx)
		if err != nil {
			return false
		}
		if _, err := os.Stat(yamlPath); err == nil {
			return false
		}
		if _, _, err := r.Host.R.Run(ctx, "docker", "inspect", "-f", "{{.State.Running}}", ContainerName); err != nil {
			return false
		}
		_, _, err = r.Host.R.Run(ctx, "docker", "stop", ContainerName)
		return err == nil
	}
	if _, err := os.Stat(filepath.Join(r.BareDir, "AdGuardHome.yaml")); err == nil || !r.Host.HasSystemd() {
		return false
	}
	if _, _, err := r.Host.R.Run(ctx, "systemctl", "is-active", "--quiet", UnitName); err != nil {
		return false
	}
	_, _, err := r.Host.R.Run(ctx, "systemctl", "stop", UnitName)
	return err == nil
}

// closeSetup stops an unconfigured instance, so its login-free setup page is not left open between attempts.
func (r *Role) closeSetup(ctx context.Context, s *Spec) {
	if s.InstallMethod == "docker" {
		_, _, _ = r.Host.R.Run(ctx, "docker", "stop", ContainerName)
		return
	}
	_, _, _ = r.Host.R.Run(ctx, "systemctl", "stop", UnitName)
}

// ---------------------------------------------------------------- docker ----

// RunArgs is the `docker run` argument list for a spec (exported for tests).
// Host networking publishes nothing: AdGuard binds the spec's addresses
// itself, exactly as a native install does, and the kernel sees the packets
// unrewritten. Bridge mode maps the ports the classic way.
func RunArgs(s *Spec, hash string) []string {
	args := []string{
		"run", "-d", "--name", ContainerName, "--restart", "unless-stopped",
		"-l", labelManaged + "=true", "-l", labelHash + "=" + hash,
		"-v", "adguardhome-work:/opt/adguardhome/work",
		"-v", "adguardhome-conf:/opt/adguardhome/conf",
	}
	if s.TLS != nil {
		// The container reads the agent's certificate store (read only); AdGuard Home reloads
		// the live generation by itself when a renewal replaces it.
		args = append(args, "-v", s.TLS.StoreDir+":"+s.TLS.StoreDir+":ro")
	}
	if s.Network != "bridge" {
		return append(append(args, "--network", "host"), s.Image)
	}
	args = append(args, "-p", fmt.Sprintf("%s:%d:3000/tcp", s.WebBind, s.WebPort))
	for _, b := range s.DNSBind {
		args = append(args,
			"-p", fmt.Sprintf("%s:%d:53/tcp", b, s.DNSPort),
			"-p", fmt.Sprintf("%s:%d:53/udp", b, s.DNSPort),
		)
	}
	return append(args, s.Image)
}

func (r *Role) convergeDocker(ctx context.Context, s *Spec, hash string, report roles.Reporter) (roles.Outcome, error) {
	if !r.Host.HasDocker(ctx) {
		return roles.Outcome{}, errors.New("docker is not available on this host")
	}
	c, err := r.Host.ContainerState(ctx, ContainerName)
	if err != nil {
		return roles.Outcome{}, err
	}
	if !s.Enabled {
		if c.Exists && c.Running {
			if _, _, err := r.Host.R.Run(ctx, "docker", "stop", ContainerName); err != nil {
				return roles.Outcome{}, err
			}
		}
		return roles.Outcome{Enabled: false}, nil
	}
	started := false // a pass that creates, recreates or starts the container really acts; one that finds it running as specified publishes nothing
	switch {
	case !c.Exists:
		started = true
		report("installing", s.say("starting the AdGuard Home container"))
		if _, _, err := r.Host.R.Run(ctx, "docker", RunArgs(s, hash)...); err != nil {
			return roles.Outcome{}, err
		}
	case c.Labels[labelHash] != hash || c.Image != s.Image:
		started = true
		report("installing", s.say("recreating the AdGuard Home container with the new settings"))
		if err := r.recreate(ctx, s, hash); err != nil {
			return roles.Outcome{}, err
		}
	case !c.Running:
		started = true
		if _, _, err := r.Host.R.Run(ctx, "docker", "start", ContainerName); err != nil {
			return roles.Outcome{}, err
		}
	}
	if started {
		report("configuring", s.say("waiting for AdGuard Home to answer"))
	}
	if s.Network == "bridge" {
		// The port mapping does the binding; inside the container AdGuard
		// listens on every address and the canonical ports.
		if err := r.waitWeb(ctx, s.LocalBase()); err != nil {
			return roles.Outcome{}, err
		}
		version, err := r.verifyOrSetLogin(ctx, s, report, r.dockerLogin(), func() (string, error) {
			return r.wizardOrVerify(ctx, s, s.LocalBase(), s.LocalBase(), configureBody(s, "0.0.0.0", 3000, "0.0.0.0", 53))
		})
		if err != nil {
			return roles.Outcome{}, err
		}
		return roles.Outcome{Version: version, Enabled: true}, nil
	}
	return r.convergeHostNetwork(ctx, s, report)
}

// convergeHostNetwork finishes a container that shares the host's network
// namespace. A fresh instance's wizard answers on :3000; a configured one on
// the spec's web address. The wizard is told the real binds, and anything the
// wizard cannot express (several DNS bind addresses, a changed port later) is
// applied to AdGuardHome.yaml in the conf volume, as the native path does.
func (r *Role) convergeHostNetwork(ctx context.Context, s *Spec, report roles.Reporter) (roles.Outcome, error) {
	// An instance that was configured earlier may still listen on its old web
	// address (a changed web port, say), where nothing below could find it.
	// Fix the file first; a fresh instance has no file yet and is skipped.
	if err := r.fixConfiguredBinds(ctx, s, report); err != nil {
		return roles.Outcome{}, err
	}
	if err := r.waitWebAny(ctx, r.WizardBase, s.LocalBase()); err != nil {
		return roles.Outcome{}, err
	}
	body := r.wizardBody(s)
	version, err := r.verifyOrSetLogin(ctx, s, report, r.dockerLogin(), func() (string, error) {
		return r.wizardOrVerify(ctx, s, r.WizardBase, s.LocalBase(), body)
	})
	if err != nil {
		return roles.Outcome{}, err
	}
	yamlPath, err := r.confVolumeYAML(ctx)
	if err != nil {
		return roles.Outcome{}, err
	}
	raw, err := os.ReadFile(yamlPath)
	if err != nil {
		return roles.Outcome{}, fmt.Errorf("read %s: %w", yamlPath, err)
	}
	have, err := aghyaml.Read(raw)
	if err != nil {
		return roles.Outcome{}, fmt.Errorf("read %s: %w", yamlPath, err)
	}
	want := aghyaml.Binds{DNSBindHosts: s.DNSBind, DNSPort: s.DNSPort, HTTPAddress: net.JoinHostPort(s.WebBind, strconv.Itoa(s.WebPort))}
	if sameBinds(have, want) {
		return r.finishDoHPolicy(ctx, s, yamlPath, version, report,
			func(ctx context.Context) error {
				_, _, e := r.Host.R.Run(ctx, "docker", "stop", ContainerName)
				return e
			},
			func(ctx context.Context) error {
				_, _, e := r.Host.R.Run(ctx, "docker", "start", ContainerName)
				return e
			})
	}
	report("configuring", s.say("applying listen addresses"))
	if _, _, err := r.Host.R.Run(ctx, "docker", "stop", ContainerName); err != nil {
		return roles.Outcome{}, err
	}
	if err := aghyaml.ApplyFile(yamlPath, want); err != nil {
		return roles.Outcome{}, err
	}
	if _, _, err := r.Host.R.Run(ctx, "docker", "start", ContainerName); err != nil {
		return roles.Outcome{}, err
	}
	if err := r.waitWeb(ctx, s.LocalBase()); err != nil {
		return roles.Outcome{}, err
	}
	version, err = r.verifyOrSetLogin(ctx, s, report, r.dockerLogin(), func() (string, error) {
		return r.wizardOrVerify(ctx, s, s.LocalBase(), s.LocalBase(), body)
	})
	if err != nil {
		return roles.Outcome{}, err
	}
	return r.finishDoHPolicy(ctx, s, yamlPath, version, report,
		func(ctx context.Context) error {
			_, _, e := r.Host.R.Run(ctx, "docker", "stop", ContainerName)
			return e
		},
		func(ctx context.Context) error {
			_, _, e := r.Host.R.Run(ctx, "docker", "start", ContainerName)
			return e
		})
}

// fixConfiguredBinds applies the spec's listen addresses to an already
// configured container's AdGuardHome.yaml, restarting it when they differ.
func (r *Role) fixConfiguredBinds(ctx context.Context, s *Spec, report roles.Reporter) error {
	yamlPath, err := r.confVolumeYAML(ctx)
	if err != nil {
		return nil // no volume yet: a fresh install
	}
	raw, err := os.ReadFile(yamlPath)
	if err != nil {
		return nil // no file yet: the wizard has not run
	}
	have, err := aghyaml.Read(raw)
	if err != nil || have.HTTPAddress == "" {
		return nil
	}
	want := aghyaml.Binds{DNSBindHosts: s.DNSBind, DNSPort: s.DNSPort, HTTPAddress: net.JoinHostPort(s.WebBind, strconv.Itoa(s.WebPort))}
	if sameBinds(have, want) {
		return nil
	}
	report("configuring", s.say("applying listen addresses"))
	if _, _, err := r.Host.R.Run(ctx, "docker", "stop", ContainerName); err != nil {
		return err
	}
	werr := aghyaml.ApplyFile(yamlPath, want)
	if _, _, serr := r.Host.R.Run(ctx, "docker", "start", ContainerName); serr != nil && werr == nil {
		werr = serr
	}
	return werr
}

// confVolumeYAML is the path of AdGuardHome.yaml inside the conf volume, as
// seen from the host.
func (r *Role) confVolumeYAML(ctx context.Context) (string, error) {
	out, _, err := r.Host.R.Run(ctx, "docker", "volume", "inspect", "-f", "{{.Mountpoint}}", "adguardhome-conf")
	if err != nil {
		return "", fmt.Errorf("locate the adguardhome-conf volume: %w", err)
	}
	mount := strings.TrimSpace(string(out))
	if mount == "" {
		return "", errors.New("the adguardhome-conf volume has no mountpoint")
	}
	return filepath.Join(mount, "AdGuardHome.yaml"), nil
}

// recreate swaps the container, keeping the old one until the new one answers.
func (r *Role) recreate(ctx context.Context, s *Spec, hash string) error {
	prev := ContainerName + "-prev"
	_, _, _ = r.Host.R.Run(ctx, "docker", "rm", "-f", prev)
	if _, _, err := r.Host.R.Run(ctx, "docker", "rename", ContainerName, prev); err != nil {
		return err
	}
	_, _, _ = r.Host.R.Run(ctx, "docker", "stop", prev)
	rollback := func(cause error) error {
		_, _, _ = r.Host.R.Run(ctx, "docker", "rm", "-f", ContainerName)
		_, _, _ = r.Host.R.Run(ctx, "docker", "rename", prev, ContainerName)
		_, _, _ = r.Host.R.Run(ctx, "docker", "start", ContainerName)
		return fmt.Errorf("recreate failed, previous container restored: %w", cause)
	}
	if _, _, err := r.Host.R.Run(ctx, "docker", RunArgs(s, hash)...); err != nil {
		return rollback(err)
	}
	if err := r.waitWeb(ctx, s.LocalBase()); err != nil {
		return rollback(err)
	}
	_, _, _ = r.Host.R.Run(ctx, "docker", "rm", "-f", prev)
	return nil
}

// Update pulls the image and recreates the container when the digest moved
// (docker), or asks AdGuard to update itself (bare metal).
func (r *Role) Update(ctx context.Context, spec any, hash string) (bool, string, error) {
	s, ok := spec.(*Spec)
	if !ok || s == nil {
		return false, "", errors.New("adguard is not managed on this host")
	}
	if s.InstallMethod == "bare_metal" {
		status, _, err := r.do(ctx, http.MethodPost, s.LocalBase()+"/control/update", s, nil)
		if err != nil && status == 0 {
			// The process restarts under us; a dropped connection means it started.
			return true, "update started", nil
		}
		if status >= 400 {
			return false, "", fmt.Errorf("AdGuard refused to update: HTTP %d", status)
		}
		return true, "update started", nil
	}
	if _, _, err := r.Host.R.Run(ctx, "docker", "pull", "-q", s.Image); err != nil {
		return false, "", err
	}
	c, err := r.Host.ContainerState(ctx, ContainerName)
	if err != nil {
		return false, "", err
	}
	latest := r.Host.ImageID(ctx, s.Image)
	if c.Exists && latest != "" && c.ImageID == latest {
		return false, "already current", nil
	}
	if !c.Exists {
		return false, "container not present; converge first", nil
	}
	if err := r.recreate(ctx, s, hash); err != nil {
		return false, "", err
	}
	return true, "container recreated from " + s.Image, nil
}

// Reset wipes the AdGuard install so the next converge runs the first-run
// wizard again with the control plane's credentials. Docker: the container,
// its previous-generation twin and both named volumes. Bare metal: the
// service is stopped and the configuration file and data directory removed.
// The caller clears the applied hash and triggers the converge.
func (r *Role) Reset(ctx context.Context, spec any) error {
	s, ok := spec.(*Spec)
	if !ok || s == nil {
		return errors.New("adguard is not managed on this host")
	}
	if s.InstallMethod == "docker" {
		if !r.Host.HasDocker(ctx) {
			return errors.New("docker is not available on this host")
		}
		for _, name := range []string{ContainerName, ContainerName + "-prev"} {
			_, _, _ = r.Host.R.Run(ctx, "docker", "rm", "-f", name)
		}
		if _, _, err := r.Host.R.Run(ctx, "docker", "volume", "rm", "-f", "adguardhome-work", "adguardhome-conf"); err != nil {
			return err
		}
		return nil
	}
	if r.Host.HasSystemd() {
		_, _, _ = r.Host.R.Run(ctx, "systemctl", "stop", UnitName)
	}
	for _, path := range []string{filepath.Join(r.BareDir, "AdGuardHome.yaml"), filepath.Join(r.BareDir, "data")} {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	return nil
}

// ------------------------------------------------------------- bare metal ----

func (r *Role) convergeBare(ctx context.Context, s *Spec, hash string, report roles.Reporter) (roles.Outcome, error) {
	if !r.Host.HasSystemd() {
		return roles.Outcome{}, errors.New("a native install needs systemd")
	}
	binary := filepath.Join(r.BareDir, "AdGuardHome")
	if _, err := os.Stat(binary); err != nil {
		if !s.Enabled {
			return roles.Outcome{Enabled: false}, nil
		}
		report("installing", "running AdGuard Home's native installer")
		if err := r.installBare(ctx); err != nil {
			return roles.Outcome{}, err
		}
	}
	if !s.Enabled {
		_, _, err := r.Host.R.Run(ctx, "systemctl", "stop", UnitName)
		return roles.Outcome{Enabled: false}, err
	}
	r.securePermissions()
	if s.explicitBinds {
		if err := r.ensureNetworkOrdering(ctx); err != nil {
			return roles.Outcome{}, err
		}
	}
	yamlPath := filepath.Join(r.BareDir, "AdGuardHome.yaml")
	if _, err := os.Stat(yamlPath); err != nil {
		if err := r.bareFirstRun(ctx, s, report); err != nil {
			return roles.Outcome{}, err
		}
	}
	want := aghyaml.Binds{DNSBindHosts: s.DNSBind, DNSPort: s.DNSPort, HTTPAddress: net.JoinHostPort(s.WebBind, strconv.Itoa(s.WebPort))}
	raw, err := os.ReadFile(yamlPath)
	if err != nil {
		return roles.Outcome{}, err
	}
	have, err := aghyaml.Read(raw)
	if err != nil {
		return roles.Outcome{}, fmt.Errorf("read %s: %w", yamlPath, err)
	}
	if !sameBinds(have, want) {
		report("configuring", s.say("applying listen addresses"))
		if _, _, err := r.Host.R.Run(ctx, "systemctl", "stop", UnitName); err != nil {
			return roles.Outcome{}, err
		}
		if err := aghyaml.ApplyFile(yamlPath, want); err != nil {
			return roles.Outcome{}, err
		}
	}
	if _, _, err := r.Host.R.Run(ctx, "systemctl", "enable", "--now", UnitName); err != nil {
		return roles.Outcome{}, err
	}
	if err := r.waitWeb(ctx, s.LocalBase()); err != nil {
		return roles.Outcome{}, err
	}
	version, err := r.verifyOrSetLogin(ctx, s, report, r.bareLogin(yamlPath), func() (string, error) {
		return r.wizardOrVerify(ctx, s, s.LocalBase(), s.LocalBase(), r.wizardBody(s))
	})
	if err != nil {
		return roles.Outcome{}, err
	}
	return r.finishDoHPolicy(ctx, s, yamlPath, version, report,
		func(ctx context.Context) error { _, _, e := r.Host.R.Run(ctx, "systemctl", "stop", UnitName); return e },
		func(ctx context.Context) error {
			_, _, e := r.Host.R.Run(ctx, "systemctl", "start", UnitName)
			return e
		})
}

// networkOrdering is the unit drop-in for explicit binds: an address that is bound by number must already be assigned when AdGuard Home
// starts at boot, so the service waits for the network to be configured (systemd-networkd or NetworkManager "online").
const networkOrdering = `# Written by adguard-admin: AdGuard Home binds to this host's addresses by number, so it starts after the network is configured, and
# (it exits when an address, say an IPVS VIP the agent has not added yet, is not assigned) is started again within seconds instead of minutes.
[Unit]
Wants=network-online.target
After=network-online.target

[Service]
Restart=always
RestartSec=5
`

func (r *Role) ensureNetworkOrdering(ctx context.Context) error {
	path := filepath.Join(r.DropInDir, "10-adguard-admin-network.conf")
	if have, err := os.ReadFile(path); err == nil && string(have) == networkOrdering {
		return nil
	}
	if err := os.MkdirAll(r.DropInDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", r.DropInDir, err)
	}
	if err := os.WriteFile(path, []byte(networkOrdering), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	_, _, err := r.Host.R.Run(ctx, "systemctl", "daemon-reload")
	return err
}

// securePermissions makes the native install directory private. The upstream installer creates it 0755 and AdGuard Home (which runs as
// root here) warns "found unexpected permissions ... want=0700" on every start; it holds the password hash and the API settings.
func (r *Role) securePermissions() {
	if fi, err := os.Stat(r.BareDir); err == nil && fi.IsDir() && fi.Mode().Perm()&0o077 != 0 {
		_ = os.Chmod(r.BareDir, 0o700)
	}
}

// bareFirstRun starts a freshly installed service and runs its wizard. The
// wizard listens on WizardBase until configured; the spec's real web address is
// applied afterwards by the bind fix in convergeBare.
func (r *Role) bareFirstRun(ctx context.Context, s *Spec, report roles.Reporter) error {
	if _, _, err := r.Host.R.Run(ctx, "systemctl", "start", UnitName); err != nil {
		return err
	}
	report("configuring", s.say("running the first-run wizard"))
	if err := r.waitWeb(ctx, r.WizardBase); err != nil {
		return err
	}
	_, err := r.wizardOrVerify(ctx, s, r.WizardBase, s.LocalBase(), r.wizardBody(s))
	return err
}

// wizardBody is the first-run configuration. AdGuard refuses a web address
// whose port is the one its wizard is listening on (0.0.0.0:3000) unless the
// address is identical, because it checks that the new address can be bound
// and the wildcard listener is in the way ("port 3000 is not available"). A
// spec with web port 3000 and a loopback bind (the default) therefore failed
// on a fresh host while any other port worked. For that port the wizard is
// given the wizard's own address; the bind fix that follows every wizard run
// (sameBinds, then aghyaml.ApplyFile and a restart) moves it to the spec's.
func (r *Role) wizardBody(s *Spec) []byte {
	ip, port := s.WebBind, s.WebPort
	if wp := r.wizardPort(); port == wp {
		ip = "0.0.0.0"
	}
	return configureBody(s, ip, port, s.DNSBind[0], s.DNSPort)
}

// wizardPort is the port the first-run wizard listens on.
func (r *Role) wizardPort() int {
	u, err := url.Parse(r.WizardBase)
	if err != nil {
		return 3000
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		return 3000
	}
	return p
}

func (r *Role) installBare(ctx context.Context) error {
	script, err := r.Fetch(ctx, InstallScriptURL)
	if err != nil {
		return fmt.Errorf("download installer: %w", err)
	}
	tmp, err := os.CreateTemp("", "agh-install-*.sh")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(script); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	_, _, err = r.Host.R.Run(ctx, "sh", tmp.Name(), "-v")
	return err
}

func sameBinds(a, b aghyaml.Binds) bool {
	if a.DNSPort != b.DNSPort || a.HTTPAddress != b.HTTPAddress || len(a.DNSBindHosts) != len(b.DNSBindHosts) {
		return false
	}
	x := append([]string(nil), a.DNSBindHosts...)
	y := append([]string(nil), b.DNSBindHosts...)
	sort.Strings(x)
	sort.Strings(y)
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// ------------------------------------------------------------ web helpers ----

func configureBody(s *Spec, webIP string, webPort int, dnsIP string, dnsPort int) []byte {
	body, _ := json.Marshal(map[string]any{
		"web":      map[string]any{"ip": webIP, "port": webPort},
		"dns":      map[string]any{"ip": dnsIP, "port": dnsPort},
		"username": s.AdminUsername,
		"password": s.AdminPassword,
	})
	return body
}

// do performs a request; status 0 means a transport error.
func (r *Role) do(ctx context.Context, method, url string, s *Spec, body []byte) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if s != nil && s.AdminUsername != "" {
		req.SetBasicAuth(s.AdminUsername, s.AdminPassword)
	}
	resp, err := r.HTTP.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, nil
}

// waitWeb waits until the web server at base answers anything at all. The
// timeout message carries the last transport error: without it, "did not
// answer" is indistinguishable from "answered in a way we could not read".
func (r *Role) waitWeb(ctx context.Context, base string) error {
	deadline := time.Now().Add(r.WaitTimeout)
	var lastErr error
	for {
		status, _, err := r.do(ctx, http.MethodGet, base+"/control/status", nil, nil)
		if status != 0 {
			return nil
		}
		if err != nil {
			lastErr = err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("AdGuard Home did not answer on %s within %s (last error: %v)", base, r.WaitTimeout, lastErr)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		r.Sleep(2 * time.Second)
	}
}

// waitWebAny waits until any of the bases answers; a fresh host-network
// container listens on the wizard port, a configured one on its web address.
func (r *Role) waitWebAny(ctx context.Context, bases ...string) error {
	deadline := time.Now().Add(r.WaitTimeout)
	var lastErr error
	for {
		for _, base := range bases {
			status, _, err := r.do(ctx, http.MethodGet, base+"/control/status", nil, nil)
			if status != 0 {
				return nil
			}
			if err != nil {
				lastErr = err
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("AdGuard Home did not answer on %s within %s (last error: %v)", strings.Join(bases, " or "), r.WaitTimeout, lastErr)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		r.Sleep(2 * time.Second)
	}
}

var errCredentialsRejected = errors.New("credentials rejected; the instance was configured before this agent managed it")

// loginControl is how to reach AdGuard's config file and stop or start it.
type loginControl struct {
	yamlPath func(context.Context) (string, error)
	stop     func(context.Context) error
	start    func(context.Context) error
}

func (r *Role) dockerLogin() loginControl {
	run := func(verb string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, _, err := r.Host.R.Run(ctx, "docker", verb, ContainerName)
			return err
		}
	}
	return loginControl{yamlPath: r.confVolumeYAML, stop: run("stop"), start: run("start")}
}

func (r *Role) bareLogin(yamlPath string) loginControl {
	run := func(verb string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, _, err := r.Host.R.Run(ctx, "systemctl", verb, UnitName)
			return err
		}
	}
	return loginControl{
		yamlPath: func(context.Context) (string, error) { return yamlPath, nil },
		stop:     run("stop"), start: run("start"),
	}
}

// verifyOrSetLogin runs verify. When AdGuard rejects the login and the spec
// carries a password hash (the operator chose their own password), it writes
// the hash into AdGuardHome.yaml with AdGuard stopped, starts it again and
// verifies once more. Without a hash a rejected login stays an error: the
// instance was set up by someone else and the agent will not overwrite it.
func (r *Role) verifyOrSetLogin(ctx context.Context, s *Spec, report roles.Reporter, lc loginControl, verify func() (string, error)) (string, error) {
	version, err := verify()
	if !errors.Is(err, errCredentialsRejected) || s.AdminPasswordHash == "" {
		return version, err
	}
	report("configuring", "setting the AdGuard Home login")
	path, err := lc.yamlPath(ctx)
	if err != nil {
		return "", err
	}
	if err := lc.stop(ctx); err != nil {
		return "", err
	}
	_, werr := aghyaml.SetUserPasswordFile(path, s.AdminUsername, s.AdminPasswordHash)
	// Start AdGuard again whatever happened to the file.
	if serr := lc.start(ctx); serr != nil && werr == nil {
		werr = serr
	}
	if werr != nil {
		return "", fmt.Errorf("set the AdGuard Home login: %w", werr)
	}
	if err := r.waitWeb(ctx, s.LocalBase()); err != nil {
		return "", err
	}
	return verify()
}

// wizardOrVerify configures a fresh instance or checks the credentials of an
// existing one, then returns the running version. setupBase is where the
// wizard listens, finalBase where the configured instance will answer.
func (r *Role) wizardOrVerify(ctx context.Context, s *Spec, setupBase, finalBase string, configure []byte) (string, error) {
	status, _, _ := r.do(ctx, http.MethodGet, setupBase+"/control/install/get_addresses", nil, nil)
	if status == 200 {
		st, body, err := r.do(ctx, http.MethodPost, setupBase+"/control/install/configure", nil, configure)
		if err == nil && st >= 400 {
			msg := fmt.Sprintf("first-run configuration rejected: HTTP %d %s", st, strings.TrimSpace(string(body)))
			if strings.Contains(string(body), "address already in use") {
				msg += " (another program holds the DNS port; `ss -lntup | grep ':53 '` shows which. systemd-resolved alone is handled automatically)"
			}
			return "", &firstRunError{msg: msg}
		}
		// The server restarts onto its configured address; give it a moment.
		r.Sleep(3 * time.Second)
		if err := r.waitWeb(ctx, finalBase); err != nil {
			return "", err
		}
	}
	deadline := time.Now().Add(r.WaitTimeout)
	for {
		status, body, err := r.do(ctx, http.MethodGet, finalBase+"/control/status", s, nil)
		switch {
		case err == nil && status == 200:
			var st struct {
				Version string `json:"version"`
			}
			_ = json.Unmarshal(body, &st)
			return st.Version, nil
		case err == nil && (status == 401 || status == 403):
			return "", errCredentialsRejected
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("AdGuard Home did not become ready (last HTTP %d)", status)
		}
		r.Sleep(2 * time.Second)
	}
}
