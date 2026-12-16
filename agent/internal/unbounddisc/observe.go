package unbounddisc

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func sysOf(st os.FileInfo) (*syscall.Stat_t, bool) {
	s, ok := st.Sys().(*syscall.Stat_t)
	return s, ok
}

// ---- listeners ---------------------------------------------------------------- //

func readListeners(ctx context.Context, env Env, set Settings) []Listener {
	out := []Listener{}
	text, _, _ := env.Run.Run(ctx, "ss", "-H", "-lntup")
	type key struct {
		addr  string
		port  int
		proto string
	}
	counts := map[key]int{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.Contains(line, `("unbound"`) {
			continue
		}
		proto := f[0]
		if proto != "udp" && proto != "tcp" {
			continue
		}
		addr, port, ok := splitHostPort(f[4])
		if !ok {
			continue
		}
		counts[key{addr, port, proto}]++
	}
	for k, n := range counts {
		out = append(out, Listener{Address: k.addr, Port: k.port, Proto: k.proto, Loopback: isLoopback(k.addr), Sockets: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		if out[i].Address != out[j].Address {
			return out[i].Address < out[j].Address
		}
		return out[i].Proto < out[j].Proto
	})
	return out
}

func splitHostPort(s string) (string, int, bool) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", 0, false
	}
	host, ps := s[:i], s[i+1:]
	host = strings.Trim(host, "[]")
	if z := strings.Index(host, "%"); z >= 0 {
		host = host[:z]
	}
	p, err := strconv.Atoi(ps)
	if err != nil {
		return "", 0, false
	}
	return host, p, true
}

func isLoopback(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil && ip.IsLoopback()
}

// roleOf classifies a listener from the configured ports.
func roleOf(l Listener, set Settings, ctl Control, controlPort int) string {
	switch {
	case controlPort > 0 && l.Port == controlPort && l.Proto == "tcp" && ctl.Enabled:
		return "control"
	case l.Proto == "tcp" && containsInt(set.TLSPorts, l.Port):
		return "tls"
	case containsInt(set.PlainPorts, l.Port):
		return "plain"
	}
	return "other"
}

func containsInt(l []int, n int) bool {
	for _, x := range l {
		if x == n {
			return true
		}
	}
	return false
}

// ---- control --------------------------------------------------------------------- //

func readControl(ctx context.Context, env Env, o Observation) Control {
	c := Control{Modules: []string{}, Options: []string{}}
	eff := o.Config.Effective
	c.Enabled = len(eff["control-enable"]) > 0 && eff["control-enable"][0] == "yes"
	if v := eff["control-interface"]; len(v) > 0 {
		c.Interface = v[0]
	}
	if !c.Enabled {
		return c
	}
	out, _, err := env.Run.Run(ctx, "unbound-control", "status")
	if err != nil && out == "" {
		return c
	}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			if strings.Contains(line, "is running") {
				c.Reachable = true
			}
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "version":
			c.Version = bound(v, 40)
		case "threads":
			c.Threads = atoi(v, 0)
		case "modules":
			// "2 [ validator iterator ]"
			if i := strings.Index(v, "["); i >= 0 {
				c.Modules = strings.Fields(strings.Trim(v[i:], "[] "))
			}
		case "uptime":
			c.UptimeS = atoi64(strings.Fields(v + " ")[0])
		case "options":
			c.Options = strings.Fields(bound(v, 200))
		}
	}
	if err == nil && strings.TrimSpace(out) != "" {
		c.Reachable = true
	}
	return c
}

// ---- certificates ------------------------------------------------------------------ //

const maxCertFile = 64 << 10

func readCertificates(ctx context.Context, env Env, o Observation) []Cert {
	certs := []Cert{}
	pemPath := first(o.Config, "tls-service-pem")
	if pemPath == "" {
		return certs
	}
	c := Cert{Role: "tls-service", Path: pemPath, DNSNames: []string{}, IPAddresses: []string{}, KeyMatch: "not_verified", TLS: []TLSProbe{}}
	pf := pathFact(env, pemPath)
	c.Exists, c.Owner, c.Group, c.Mode, c.Size = pf.Exists, pf.Owner, pf.Group, pf.Mode, pf.Size
	keyPath := first(o.Config, "tls-service-key")
	if keyPath != "" {
		c.Key = keyFact(env, keyPath)
	}
	var leaf *x509.Certificate
	var chain []*x509.Certificate
	if c.Exists {
		chain, c.Problem = readCertFile(env, pemPath)
		if len(chain) > 0 {
			leaf = chain[0]
			fillCert(&c, leaf, env.now())
		}
	} else {
		c.Problem = "certificate file does not exist"
	}
	if leaf != nil {
		for _, l := range o.Listeners {
			role := roleOf(l, o.Settings, o.Control, 0)
			if role != "tls" || !l.Loopback {
				continue
			}
			if ctx.Err() != nil {
				break
			}
			c.TLS = append(c.TLS, probeTLS(ctx, env, l, leaf, chain[1:], pemPath))
		}
	}
	return append(certs, c)
}

// keyFact is metadata about a private key file: stat, never open.
func keyFact(env Env, p string) KeyFile {
	k := KeyFile{Path: p}
	st, err := os.Stat(env.fs(p))
	if err != nil {
		return k
	}
	k.Exists = true
	k.Mode, k.Size = modeString(st.Mode()), st.Size()
	if sys, ok := sysOf(st); ok {
		k.Owner, k.Group = ownerName(sys.Uid), groupName(sys.Gid)
		k.ReadableByUnbound = usableBy(sys, st.Mode(), "unbound", true)
	}
	return k
}

// readCertFile returns the certificates of a PEM file. A file that holds any private-key block is not parsed at all.
func readCertFile(env Env, p string) ([]*x509.Certificate, string) {
	real := env.fs(p)
	st, err := os.Stat(real)
	if err != nil || !st.Mode().IsRegular() {
		return nil, "not a regular file"
	}
	if st.Size() > maxCertFile {
		return nil, "file too large to be a certificate"
	}
	raw, err := os.ReadFile(real)
	if err != nil {
		return nil, "not readable by the agent"
	}
	if containsKeyMaterial(raw) {
		return nil, "file holds key material and was ignored"
	}
	var out []*x509.Certificate
	for len(raw) > 0 && len(out) < 8 {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, "certificate could not be parsed"
		}
		out = append(out, cert)
	}
	if len(out) == 0 {
		return nil, "no certificate found in the file"
	}
	return out, ""
}

func fillCert(c *Cert, leaf *x509.Certificate, now time.Time) {
	c.Parsed = true
	c.Subject, c.Issuer = bound(leaf.Subject.String(), 200), bound(leaf.Issuer.String(), 200)
	c.NotBefore, c.NotAfter = leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339)
	c.Expired = now.After(leaf.NotAfter)
	c.DaysRemaining = int(leaf.NotAfter.Sub(now).Hours() / 24)
	for _, d := range leaf.DNSNames {
		if len(c.DNSNames) < 20 {
			c.DNSNames = append(c.DNSNames, bound(d, 120))
		}
	}
	for _, ip := range leaf.IPAddresses {
		if len(c.IPAddresses) < 20 {
			c.IPAddresses = append(c.IPAddresses, ip.String())
		}
	}
	c.SerialHex = bound(leaf.SerialNumber.Text(16), 80)
	sum := sha256.Sum256(leaf.Raw)
	c.SHA256 = hex.EncodeToString(sum[:])
	c.SelfSigned = leaf.Subject.String() == leaf.Issuer.String()
	v4, v6 := false, false
	for _, ip := range leaf.IPAddresses {
		if ip.Equal(net.IPv4(127, 0, 0, 1)) {
			v4 = true
		}
		if ip.Equal(net.IPv6loopback) {
			v6 = true
		}
	}
	c.CoversLoopback = v4 && v6
}

// probeTLS is one verifying handshake to a loopback address. Verification is never switched off. The trust anchors are the system roots
// plus any public CA certificate next to the server certificate whose subject is the server certificate's issuer (read only to verify
// with, never reported). The result says which of them was needed; it does not say that AdGuard Home trusts the issuer.
func probeTLS(ctx context.Context, env Env, l Listener, leaf *x509.Certificate, inter []*x509.Certificate, serverPath string) TLSProbe {
	p := TLSProbe{Address: l.Address, Port: l.Port, Status: CheckNotChecked, VerifiedWith: "none"}
	if !isLoopback(l.Address) {
		p.Detail = "not a loopback address; not probed"
		return p
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	} else {
		roots = roots.Clone()
	}
	locals := issuerOnly(env, leaf, serverPath)
	for _, c := range locals {
		roots.AddCert(c)
	}
	with := "system_roots"
	if len(locals) > 0 {
		with = "system_roots_and_local_issuer"
	}
	for _, c := range inter {
		roots.AddCert(c)
	}
	dial := env.Dial
	if dial == nil {
		d := net.Dialer{Timeout: 3 * time.Second}
		dial = d.DialContext
	}
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, err := dial(cctx, "tcp", net.JoinHostPort(l.Address, strconv.Itoa(l.Port)))
	if err != nil {
		p.Status, p.Detail = CheckFail, "could not connect: "+bound(err.Error(), 120)
		return p
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	tc := tls.Client(conn, &tls.Config{RootCAs: roots, ServerName: l.Address, MinVersion: tls.VersionTLS12, NextProtos: []string{"dot"}})
	if err := tc.HandshakeContext(cctx); err != nil {
		p.Status, p.Detail, p.VerifiedWith = CheckFail, "handshake or verification failed: "+bound(err.Error(), 160), with
		return p
	}
	st := tc.ConnectionState()
	p.Status, p.VerifiedWith = CheckPass, with
	p.Version, p.Cipher = tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite)
	p.Detail = "certificate chain and the IP identity " + l.Address + " verified"
	if len(st.PeerCertificates) > 0 {
		a, b := sha256.Sum256(st.PeerCertificates[0].Raw), sha256.Sum256(leaf.Raw)
		p.ServedMatchesFile = a == b
	}
	return p
}

func issuerOnly(env Env, leaf *x509.Certificate, serverPath string) []*x509.Certificate {
	dir := filepath.Dir(serverPath)
	ents, err := os.ReadDir(env.fs(dir))
	if err != nil {
		return nil
	}
	var out []*x509.Certificate
	n := 0
	for _, e := range ents {
		name := strings.ToLower(e.Name())
		if e.IsDir() || strings.Contains(name, "key") || !(strings.HasSuffix(name, ".crt") || strings.HasSuffix(name, ".pem")) || n >= 16 {
			continue
		}
		n++
		certs, _ := readCertFile(env, filepath.Join(dir, e.Name()))
		for _, c := range certs {
			if c.IsCA && c.Subject.String() == leaf.Issuer.String() {
				out = append(out, c)
			}
		}
	}
	return out
}

// ---- the rest of the system ------------------------------------------------------------ //

func readSystem(ctx context.Context, env Env) System {
	s := System{ResolvConf: "missing"}
	if li, err := os.Lstat(env.fs("/etc/resolv.conf")); err == nil {
		if li.Mode()&os.ModeSymlink != 0 {
			s.ResolvConf = "symlink"
			if t, err := os.Readlink(env.fs("/etc/resolv.conf")); err == nil {
				s.ResolvConfTarget = bound(t, 200)
			}
		} else {
			s.ResolvConf = "file"
		}
	}
	res := readService(ctx, env, "systemd-resolved")
	s.SystemdResolved = res.ActiveState
	s.PolicyRcD = pathFact(env, "/usr/sbin/policy-rc.d")
	if s.PolicyRcD.Exists && s.PolicyRcD.Size <= 64<<10 {
		if raw, err := os.ReadFile(env.fs("/usr/sbin/policy-rc.d")); err == nil && !containsKeyMaterial(raw) {
			sum := sha256.Sum256(raw)
			s.PolicyRcDSHA256 = hex.EncodeToString(sum[:])
		}
	}
	return s
}

// ---- classification, checks, conflicts ----------------------------------------------------- //

func classify(o *Observation) {
	hasUnit := o.Service.FragmentPath != "" || (o.Service.ActiveState != "" && o.Service.ActiveState != "unknown" && o.Service.UnitFileState != "")
	hasConf := len(o.Config.Files) > 0 && o.Config.Files[0].Note != "missing"
	switch {
	case o.Package.Source == "none" && !hasUnit && !hasConf && len(o.Listeners) == 0:
		o.State, o.StateReason = StateNotInstalled, "no_binary_unit_or_configuration"
	case o.Package.Source == "binary_without_package":
		o.State, o.StateReason = StateExistingUnsupported, "binary_without_distribution_package"
	case !o.Host.Systemd:
		o.State, o.StateReason = StateExistingUnsupported, "no_systemd"
	case o.Host.OSID != "debian" && o.Host.OSID != "ubuntu":
		o.State, o.StateReason = StateExistingUnsupported, "not_debian_family"
	case o.Package.Source == "distribution_package":
		o.State, o.StateReason = StateDiscoveredUnmanaged, "distribution_package"
	default:
		o.State, o.StateReason = StateUnknown, "incomplete_evidence"
	}
	controlPort := atoi(first(o.Config, "control-port"), 0)
	for i := range o.Listeners {
		o.Listeners[i].Role = roleOf(o.Listeners[i], o.Settings, o.Control, controlPort)
	}
}

func deriveChecks(o *Observation) {
	ck := &o.Checks
	ck.DNSResolution = Check{CheckNotChecked, "Discovery sends no DNS queries."}
	ck.DNSSECValidation = Check{CheckNotChecked, "Discovery sends no DNS queries; validation was not demonstrated."}
	switch {
	case o.State == StateNotInstalled:
		for _, c := range []*Check{&ck.ConfigValid, &ck.ProcessRunning, &ck.SocketsListening, &ck.TransportVerified} {
			*c = Check{CheckNotChecked, "Unbound is not installed."}
		}
		return
	case !o.Config.Validation.Ran:
		ck.ConfigValid = Check{CheckNotChecked, "The validator could not be run."}
	case o.Config.Validation.Valid:
		ck.ConfigValid = Check{CheckPass, "unbound-checkconf accepted the configuration."}
	default:
		ck.ConfigValid = Check{CheckFail, strings.Join(o.Config.Validation.Errors, "; ")}
	}
	if o.Service.ActiveState == "active" && o.Service.MainPID > 0 {
		ck.ProcessRunning = Check{CheckPass, "The service is active."}
	} else if o.Service.ActiveState == "" || o.Service.ActiveState == "unknown" {
		ck.ProcessRunning = Check{CheckNotChecked, "The service state could not be read."}
	} else {
		ck.ProcessRunning = Check{CheckFail, "The service is " + o.Service.ActiveState + "."}
	}
	// expected sockets: every configured binding appears among the actual listeners
	var missing []string
	for _, b := range Bindings(o.Config) {
		okTCP, okUDP := false, false
		for _, l := range o.Listeners {
			if l.Port == b.Port && l.Address == b.Address {
				if l.Proto == "tcp" {
					okTCP = true
				} else {
					okUDP = true
				}
			}
		}
		if b.TLS && !okTCP {
			missing = append(missing, fmt.Sprintf("%s:%d/tcp", b.Address, b.Port))
		}
		if !b.TLS && (!okTCP || !okUDP) {
			missing = append(missing, fmt.Sprintf("%s:%d", b.Address, b.Port))
		}
	}
	switch {
	case ck.ProcessRunning.Status != CheckPass:
		ck.SocketsListening = Check{CheckFail, "No sockets are expected to be open while the service is not running."}
	case len(missing) == 0:
		ck.SocketsListening = Check{CheckPass, "Every configured address is listening."}
	default:
		ck.SocketsListening = Check{CheckFail, "Not listening: " + strings.Join(missing, ", ")}
	}
	// transport: only probes that were performed count
	probes, pass, fail := 0, 0, 0
	for _, c := range o.Certificates {
		for _, t := range c.TLS {
			probes++
			switch t.Status {
			case CheckPass:
				pass++
			case CheckFail:
				fail++
			}
		}
	}
	tlsConfigured := len(o.Settings.TLSPorts) > 0
	switch {
	case !tlsConfigured:
		ck.TransportVerified = Check{CheckNotChecked, "No TLS listener is configured."}
	case fail > 0:
		ck.TransportVerified = Check{CheckFail, "A verifying TLS handshake to a loopback listener failed."}
	case pass > 0 && pass == probes:
		ck.TransportVerified = Check{CheckPass, fmt.Sprintf("%d verifying TLS handshake(s) to loopback listeners succeeded. This does not show that AdGuard Home trusts the issuer.", pass)}
	default:
		ck.TransportVerified = Check{CheckNotChecked, "TLS verification was not performed (no trust anchor found or not listening)."}
	}
}

func deriveConflicts(o *Observation) {
	c := []Conflict{}
	add := func(code, sev, d string) { c = append(c, Conflict{code, sev, d}) }
	if o.State == StateNotInstalled {
		o.Conflicts = c
		return
	}
	for _, l := range o.Listeners {
		if l.Port == 53 {
			add("listens_on_port_53", "warning", "Unbound listens on "+l.Address+":53/"+l.Proto+".")
			break
		}
	}
	for _, l := range o.Listeners {
		if !l.Loopback {
			add("non_loopback_listener", "warning", "Unbound listens on a non-loopback address ("+l.Address+":"+strconv.Itoa(l.Port)+"), outside the loopback-only scope of R6.3.")
			break
		}
	}
	if o.Checks.ConfigValid.Status == CheckFail {
		add("config_invalid", "error", "The configuration does not validate.")
	}
	if o.Service.ActiveState == "failed" {
		add("unit_failed", "error", "The unbound unit is in the failed state.")
	}
	if o.Control.Enabled && !o.Control.Reachable && o.Service.ActiveState == "active" {
		add("control_unreachable", "warning", "The control channel did not answer.")
	}
	if ta := o.Settings.DNSSEC.AutoTrustAnchor; ta.Path != "" {
		if !ta.Exists {
			add("trust_anchor_missing", "error", "The configured auto-trust-anchor file does not exist.")
		} else if !ta.Writable {
			add("trust_anchor_not_writable", "warning", "Unbound may not be able to maintain its RFC 5011 trust-anchor file.")
		}
	} else if o.Settings.DNSSEC.TrustAnchorFile == "" {
		add("no_trust_anchor", "warning", "No trust anchor is configured; DNSSEC validation is not expected.")
	}
	for _, ce := range o.Certificates {
		if !ce.Exists {
			add("certificate_missing", "error", "The TLS certificate file does not exist.")
			continue
		}
		if !ce.Parsed {
			add("certificate_unreadable", "error", "The TLS certificate could not be read: "+ce.Problem)
			continue
		}
		if ce.Expired {
			add("certificate_expired", "error", "The TLS certificate has expired.")
		} else if ce.DaysRemaining < 30 {
			add("certificate_expires_soon", "warning", fmt.Sprintf("The TLS certificate expires in %d days.", ce.DaysRemaining))
		}
		if !ce.CoversLoopback {
			add("certificate_missing_loopback_san", "info", "The certificate does not list both 127.0.0.1 and ::1 as IP names.")
		}
		if ce.Key.Path != "" && !ce.Key.Exists {
			add("key_missing", "error", "The TLS key file does not exist.")
		} else if ce.Key.Exists && !ce.Key.ReadableByUnbound {
			add("key_unreadable_by_unbound", "error", "By mode and owner the unbound user cannot read the TLS key; Unbound would fail to start.")
		}
	}
	for _, i := range o.Config.IncludeIssues {
		add("include_issue", "info", i)
		break
	}
	if o.System.PolicyRcD.Exists {
		add("policy_rc_d_present", "info", "A policy-rc.d file exists; it must be preserved by any later installation step.")
	}
	if len(o.Service.DropIns) > 0 {
		add("unit_drop_ins", "info", "The unit has drop-in overrides.")
	}
	sort.SliceStable(c, func(i, j int) bool { return sevRank(c[i].Severity) > sevRank(c[j].Severity) })
	o.Conflicts = c
}

func sevRank(s string) int {
	switch s {
	case "error":
		return 3
	case "warning":
		return 2
	}
	return 1
}
