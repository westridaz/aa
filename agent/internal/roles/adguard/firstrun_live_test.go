//go:build aghfirstrun

package adguard

// REAL first-run provisioning on stock systemd hosts (R6.3 C2, 16 December 2026).
//
// These tests start a REAL, pinned AdGuard Home release as a REAL systemd service on a DISPOSABLE host with its stock systemd-resolved stub, and let the
// agent's own role code (Converge, nothing mocked) take it from the unconfigured first-run state to a working resolver, the exact path that failed on
// TEST-UNBOUND with "listen udp 0.0.0.0:53: bind: address already in use". They need root, systemd and AGH_BIN (the pinned binary), change the host
// (service, /opt/AdGuardHome, loopback addresses) and must NEVER run anywhere but on a throwaway runner VM or guest. One test per process, on a cleaned host.
//
//	FIRSTRUN_EXPECT_STUB=1  the host must have the systemd-resolved stub on 127.0.0.53:53 (stock Ubuntu); 0: it must not; any: either (Debian cloud images vary)
//	FIRSTRUN_STATE          directory for the reboot test

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/aghyaml"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/roles/unbound"
	"adguard-admin/agent/internal/services"
)

const livePassword = "uitest-Passw0rd-123" // throwaway, for disposable hosts only

func sh(t *testing.T, cmd string) string {
	t.Helper()
	out, err := exec.Command("bash", "-c", cmd).CombinedOutput()
	if err != nil {
		t.Logf("$ %s\n%s(%v)", cmd, out, err)
	}
	return strings.TrimSpace(string(out))
}

func liveRole() *Role {
	r := New(services.Host{R: execx.Real{}})
	r.WaitTimeout = 120 * time.Second
	r.Fetch = func(context.Context, string) ([]byte, error) {
		return nil, fmt.Errorf("the native installer must not be needed: the pinned binary is installed by the test")
	}
	return r
}

func liveSpec() *Spec {
	return &Spec{Enabled: true, InstallMethod: "bare_metal", WebBind: "127.0.0.1", WebPort: 3000,
		DNSBind: []string{"0.0.0.0"}, DNSPort: 53, AdminUsername: "admin", AdminPassword: livePassword}
}

func report(t *testing.T) roles.Reporter {
	return func(stage, msg string) { t.Logf("[%s] %s", stage, msg) }
}

func requireHost(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("run as root on a disposable host")
	}
	bin := os.Getenv("AGH_BIN")
	if bin == "" {
		t.Fatal("AGH_BIN must name the pinned AdGuard Home binary")
	}
	return bin
}

// cleanHost removes everything a previous test left: the service, the install directory, the drop-in, loopback VIPs and test listeners.
func cleanHost(t *testing.T) {
	t.Helper()
	sh(t, `systemctl stop AdGuardHome 2>/dev/null; systemctl disable AdGuardHome 2>/dev/null; systemctl reset-failed AdGuardHome 2>/dev/null
rm -rf /opt/AdGuardHome /etc/systemd/system/AdGuardHome.service /etc/systemd/system/AdGuardHome.service.d /etc/systemd/system/multi-user.target.wants/AdGuardHome.service
systemctl daemon-reload
ip addr del 10.99.99.53/32 dev lo 2>/dev/null; ip addr del fd99:99::53/128 dev lo 2>/dev/null
pkill -f "[f]irstrun-blocker" 2>/dev/null; true`)
	time.Sleep(time.Second)
}

// installPinned does what the upstream installer does, with the pinned binary: unpack to /opt/AdGuardHome (0755, as upstream creates it) and register the unit.
func installPinned(t *testing.T, bin string) {
	t.Helper()
	sh(t, "mkdir -p /opt/AdGuardHome && chmod 0755 /opt/AdGuardHome && cp "+bin+" /opt/AdGuardHome/AdGuardHome && chmod 0755 /opt/AdGuardHome/AdGuardHome")
	if out := sh(t, "/opt/AdGuardHome/AdGuardHome -s install 2>&1"); strings.Contains(out, "rror") {
		t.Fatalf("service install: %s", out)
	}
}

func expectStub() bool { return os.Getenv("FIRSTRUN_EXPECT_STUB") == "1" }

func stubPresent() bool {
	out, _ := exec.Command("ss", "-H", "-lntup").Output()
	for _, l := range unbound.ParseSS(out) {
		if l.Port == 53 && strings.HasPrefix(l.Process, "systemd-resolve") {
			return true
		}
	}
	return false
}

type hostState struct {
	resolvConf string // sha256 and link target
	resolved   string // is-active
	stubSocks  string // the systemd-resolved sockets on port 53
}

func hostSnapshot(t *testing.T) hostState {
	t.Helper()
	raw, _ := os.ReadFile("/etc/resolv.conf")
	sum := sha256.Sum256(raw)
	target, _ := os.Readlink("/etc/resolv.conf")
	out, _ := exec.Command("ss", "-H", "-lntup").Output()
	var socks []string
	for _, l := range unbound.ParseSS(out) {
		if l.Port == 53 && strings.HasPrefix(l.Process, "systemd-resolve") {
			socks = append(socks, l.String())
		}
	}
	return hostState{resolvConf: hex.EncodeToString(sum[:]) + " " + target, resolved: sh(t, "systemctl is-active systemd-resolved"), stubSocks: strings.Join(socks, "|")}
}

func (a hostState) mustEqual(t *testing.T, b hostState, when string) {
	t.Helper()
	if a != b {
		t.Fatalf("the host resolver changed %s:\n before %+v\n after  %+v", when, a, b)
	}
}

// dnsQuery asks name of addr:53 over network ("udp" or "tcp") and returns the parsed answer.
func dnsQuery(network, addr, name string) (dnsAnswer, error) {
	c, err := net.DialTimeout(network, net.JoinHostPort(addr, "53"), 5*time.Second)
	if err != nil {
		return dnsAnswer{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	q := buildQuery(0x4242, name)
	if network == "tcp" {
		q = append([]byte{byte(len(q) >> 8), byte(len(q))}, q...)
	}
	if _, err := c.Write(q); err != nil {
		return dnsAnswer{}, err
	}
	var msg []byte
	if network == "tcp" {
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return dnsAnswer{}, err
		}
		msg = make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(c, msg); err != nil {
			return dnsAnswer{}, err
		}
	} else {
		buf := make([]byte, 4096)
		n, err := c.Read(buf)
		if err != nil {
			return dnsAnswer{}, err
		}
		msg = buf[:n]
	}
	return parseAnswer(msg)
}

// mustAnswer requires a real recursive answer over UDP and TCP at addr, retrying while the first upstream query warms up.
func mustAnswer(t *testing.T, addr string) {
	t.Helper()
	for _, network := range []string{"udp", "tcp"} {
		var last error
		ok := false
		for i := 0; i < 20 && !ok; i++ {
			a, err := dnsQuery(network, addr, "example.com")
			last = err
			if err == nil && a.Rcode == 0 && a.Answers > 0 {
				ok = true
				break
			}
			if err == nil {
				last = fmt.Errorf("rcode %d with %d records", a.Rcode, a.Answers)
			}
			time.Sleep(3 * time.Second)
		}
		if !ok {
			t.Fatalf("no answer over %s from %s: %v", network, addr, last)
		}
	}
}

func configuredBinds(t *testing.T) aghyaml.Binds {
	t.Helper()
	raw, err := os.ReadFile("/opt/AdGuardHome/AdGuardHome.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, err := aghyaml.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func aghSockets() []unbound.Listener {
	out, _ := exec.Command("ss", "-H", "-lntup").Output()
	var res []unbound.Listener
	for _, l := range unbound.ParseSS(out) {
		if strings.HasPrefix(l.Process, "AdGuardHome") {
			res = append(res, l)
		}
	}
	return res
}

// mustBeBoundTo requires AdGuard Home sockets (TCP and UDP) on port 53 of every address in binds, and on no wildcard when the stub is present.
func mustBeBoundTo(t *testing.T, binds []string) {
	t.Helper()
	have := map[string]bool{}
	for _, l := range aghSockets() {
		if l.Port == 53 {
			have[l.Proto+" "+l.Addr] = true
		}
	}
	for _, b := range binds {
		for _, p := range []string{"tcp", "udp"} {
			if !have[p+" "+b] {
				t.Fatalf("AdGuard Home has no %s socket on %s:53; sockets: %v", p, b, have)
			}
		}
	}
	if stubPresent() {
		for k := range have {
			if strings.HasSuffix(k, " *") || strings.HasSuffix(k, " 0.0.0.0") || strings.HasSuffix(k, " ::") {
				t.Fatalf("a wildcard DNS socket cannot coexist with the stub, yet found %s", k)
			}
		}
	}
}

func mustHaveNoOpenSetupPage(t *testing.T) {
	t.Helper()
	for _, l := range aghSockets() {
		if l.Port == 3000 && l.Addr != "127.0.0.1" {
			t.Fatalf("the setup/web port 3000 must not be reachable beyond loopback, found %s", l)
		}
	}
	if len(aghSockets()) == 0 {
		return
	}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
			c, err := net.DialTimeout("tcp", net.JoinHostPort(n.IP.String(), "3000"), 2*time.Second)
			if err == nil {
				c.Close()
				t.Fatalf("port 3000 answers on %s", n.IP)
			}
		}
	}
}

func mainPID(t *testing.T) string { return sh(t, "systemctl show -p MainPID --value AdGuardHome") }

func hostIPv4(t *testing.T) string {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && n.IP.IsGlobalUnicast() {
			return n.IP.String()
		}
	}
	t.Fatal("the host has no IPv4 address")
	return ""
}

// ---------------------------------------------------------------------------------------------------------------------------------------

func TestFirstRunBesideTheStubOnAStockHost(t *testing.T) {
	bin := requireHost(t)
	cleanHost(t)
	if os.Getenv("FIRSTRUN_EXPECT_STUB") != "any" && expectStub() != stubPresent() {
		t.Fatalf("host precondition: expected stub=%v but the systemd-resolved stub present=%v (ss: %s)", expectStub(), stubPresent(), sh(t, "ss -H -lntup | grep ':53 '"))
	}
	before := hostSnapshot(t)
	t.Logf("host: stub=%v resolv.conf=%s resolved=%s", stubPresent(), before.resolvConf, before.resolved)
	installPinned(t, bin)

	r, spec := liveRole(), liveSpec()
	if _, err := r.Converge(context.Background(), spec, "h", report(t)); err != nil {
		t.Fatalf("first-run provisioning: %v\njournal:\n%s", err, sh(t, "journalctl -u AdGuardHome --no-pager -n 40"))
	}
	pid := mainPID(t)
	t.Logf("provisioned; AdGuardHome pid %s; binds %v", pid, configuredBinds(t).DNSBindHosts)

	binds := configuredBinds(t).DNSBindHosts
	if stubPresent() {
		if hostIPv4(t) == "" || !contains(binds, hostIPv4(t)) || !contains(binds, "127.0.0.1") {
			t.Fatalf("explicit IPv4 binds expected (host %s and 127.0.0.1): %v", hostIPv4(t), binds)
		}
		if hasIPv6Loopback() && !contains(binds, "::1") {
			t.Fatalf("::1 expected in %v", binds)
		}
	} else if len(binds) != 1 || binds[0] != "0.0.0.0" {
		t.Fatalf("a host without the stub must keep the wildcard, got %v", binds)
	}
	mustBeBoundTo(t, nonWildcard(binds))
	for _, b := range binds {
		if b == "0.0.0.0" {
			b = "127.0.0.1"
		}
		mustAnswer(t, b)
		t.Logf("answers over UDP and TCP on %s", b)
	}
	mustHaveNoOpenSetupPage(t)
	hostSnapshot(t).mustEqual(t, before, "during provisioning")

	if fi, err := os.Stat("/opt/AdGuardHome"); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("/opt/AdGuardHome must be 0700, got %v %v", fi, err)
	}
	warnings := func() string {
		return sh(t, "journalctl -u AdGuardHome --no-pager | grep 'permcheck: warning' | wc -l")
	}
	n0 := warnings()
	t.Logf("permission warnings so far (the upstream installer starts AdGuard Home at 0755 before the agent can tighten it): %s; lines: %s", n0,
		sh(t, "journalctl -u AdGuardHome --no-pager | grep 'permcheck: warning' | cut -c1-200"))
	sh(t, "systemctl restart AdGuardHome; sleep 6")
	if n1 := warnings(); n1 != n0 {
		t.Fatalf("a start after the agent tightened /opt/AdGuardHome must not warn again: %s -> %s: %s", n0, n1,
			sh(t, "journalctl -u AdGuardHome --no-pager | grep 'permcheck: warning' | tail -2 | cut -c1-200"))
	}
	pid = mainPID(t)
	// retry safety: repeated reconciles must not restart, reconfigure or re-run the wizard
	for i := 0; i < 3; i++ {
		if _, err := r.Converge(context.Background(), spec, "h", report(t)); err != nil {
			t.Fatalf("repeat %d: %v", i, err)
		}
	}
	if got := mainPID(t); got != pid {
		t.Fatalf("a repeated reconcile restarted AdGuard Home: pid %s -> %s", pid, got)
	}
	hostSnapshot(t).mustEqual(t, before, "after repeated reconciles")
}

func TestFirstRunRecoversTheHostLeftInTheSetupState(t *testing.T) {
	bin := requireHost(t)
	cleanHost(t)
	before := hostSnapshot(t)
	installPinned(t, bin)
	// TEST-UNBOUND's state: the service runs, unconfigured, its setup page on :3000.
	sh(t, "systemctl start AdGuardHome")
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get("http://127.0.0.1:3000/control/install/get_addresses"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		time.Sleep(time.Second)
	}
	if stubPresent() {
		// the old request, byte for byte what the previous agent sent: it must still fail on a real AdGuard Home here
		resp, err := http.Post("http://127.0.0.1:3000/control/install/configure", "application/json",
			strings.NewReader(`{"web":{"ip":"0.0.0.0","port":3000},"dns":{"ip":"0.0.0.0","port":53},"username":"admin","password":"`+livePassword+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 400 || !strings.Contains(string(body), "address already in use") {
			t.Fatalf("expected to reproduce the operator's failure (HTTP 400 address already in use), got %d %s", resp.StatusCode, body)
		}
		t.Logf("reproduced on real AdGuard Home: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	pidBefore := mainPID(t)
	fi, _ := os.Stat("/opt/AdGuardHome/AdGuardHome")
	r := liveRole()
	if _, err := r.Converge(context.Background(), liveSpec(), "h", report(t)); err != nil {
		t.Fatalf("recovery of the partially provisioned host: %v\njournal:\n%s", err, sh(t, "journalctl -u AdGuardHome --no-pager -n 30"))
	}
	fi2, _ := os.Stat("/opt/AdGuardHome/AdGuardHome")
	if !fi.ModTime().Equal(fi2.ModTime()) {
		t.Fatal("recovery must reuse the installed binary, not reinstall")
	}
	t.Logf("recovered without reinstall; pid %s -> %s", pidBefore, mainPID(t))
	for _, b := range nonWildcardOr(configuredBinds(t).DNSBindHosts) {
		mustAnswer(t, b)
	}
	mustHaveNoOpenSetupPage(t)
	hostSnapshot(t).mustEqual(t, before, "during recovery")
}

func TestFirstRunRefusesARealPortConflictAndRecovers(t *testing.T) {
	bin := requireHost(t)
	cleanHost(t)
	before := hostSnapshot(t)
	installPinned(t, bin)
	ip := hostIPv4(t)
	// another program (not systemd-resolved) holds the host's own address on port 53, over UDP and TCP
	sh(t, fmt.Sprintf(`cat > /tmp/firstrun-blocker.py <<'PY'
import socket,sys,time
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.bind(("%s",53))
t=socket.socket(socket.AF_INET,socket.SOCK_STREAM); t.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); t.bind(("%s",53)); t.listen(4)
time.sleep(3600)
PY
nohup python3 /tmp/firstrun-blocker.py >/dev/null 2>&1 &
sleep 2`, ip, ip))
	t.Cleanup(func() { sh(t, `pkill -f "[f]irstrun-blocker"`) })
	if !strings.Contains(sh(t, "ss -H -lntup | grep ':53 '"), ip+":53") {
		t.Fatal("the blocker is not listening")
	}
	r := liveRole()
	_, err := r.Converge(context.Background(), liveSpec(), "h", report(t))
	if err == nil {
		t.Fatal("a genuine conflict must be refused")
	}
	if _, held := roles.AsDeterministic(err); !held {
		t.Fatal("a conflict must be a held failure")
	}
	t.Logf("refused: %v", err)
	for _, want := range []string{"port 53", ip, "python3", "already in use", "not changed"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the error must name %q to be actionable: %v", want, err)
		}
	}
	if out := sh(t, "systemctl is-active AdGuardHome"); out == "active" {
		t.Fatalf("AdGuard Home must not be left running unconfigured with its setup page open")
	}
	mustHaveNoOpenSetupPage(t)
	hostSnapshot(t).mustEqual(t, before, "during the refused attempt")
	sh(t, `pkill -f "[f]irstrun-blocker"; sleep 2`)
	if _, err := r.Converge(context.Background(), liveSpec(), "h", report(t)); err != nil {
		t.Fatalf("after the conflict is gone the same attempt must succeed: %v", err)
	}
	mustAnswer(t, ip)
	hostSnapshot(t).mustEqual(t, before, "after recovery")
}

func TestFirstRunBindsTheIPVSVIPsHeldOnLoopback(t *testing.T) {
	bin := requireHost(t)
	cleanHost(t)
	before := hostSnapshot(t)
	installPinned(t, bin)
	// a direct-routing backend holds the zone's VIPs on lo (no ARP/ND for them is needed for this host-local proof)
	sh(t, "ip addr add 10.99.99.53/32 dev lo; ip addr add fd99:99::53/128 dev lo nodad")
	r := liveRole()
	if _, err := r.Converge(context.Background(), liveSpec(), "h", report(t)); err != nil {
		t.Fatalf("%v\n%s", err, sh(t, "journalctl -u AdGuardHome --no-pager -n 30"))
	}
	binds := configuredBinds(t).DNSBindHosts
	for _, vip := range []string{"10.99.99.53", "fd99:99::53"} {
		if stubPresent() && !contains(binds, vip) {
			t.Fatalf("the VIP %s held on lo must be bound explicitly: %v", vip, binds)
		}
		mustAnswer(t, vip) // AdGuard Home answers a query addressed to the VIP, which is what IPVS direct routing delivers
	}
	hostSnapshot(t).mustEqual(t, before, "with VIPs")
}

// AdGuard Home exits when a bound address is not assigned. A direct-routing backend's VIPs are added by the agent, possibly after AdGuard Home starts (at
// boot): the service must come back by itself once the VIP exists, and the agent's next pass must keep it.
func TestFirstRunRecoversWhenAVIPAppearsLate(t *testing.T) {
	bin := requireHost(t)
	cleanHost(t)
	installPinned(t, bin)
	sh(t, "ip addr add 10.99.99.53/32 dev lo")
	r := liveRole()
	if _, err := r.Converge(context.Background(), liveSpec(), "h", report(t)); err != nil {
		t.Fatalf("%v\n%s", err, sh(t, "journalctl -u AdGuardHome --no-pager -n 30"))
	}
	if stubPresent() && !contains(configuredBinds(t).DNSBindHosts, "10.99.99.53") {
		t.Fatalf("VIP not bound: %v", configuredBinds(t).DNSBindHosts)
	}
	mustAnswer(t, "10.99.99.53")
	// the VIP vanishes and AdGuard Home restarts, as at a boot where the agent has not added it yet
	sh(t, "ip addr del 10.99.99.53/32 dev lo; systemctl restart AdGuardHome; sleep 8")
	t.Logf("with the VIP missing: AdGuard Home is %s", sh(t, "systemctl is-active AdGuardHome"))
	sh(t, "ip addr add 10.99.99.53/32 dev lo")
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := dnsQuery("udp", "10.99.99.53", "example.com"); err == nil {
			break
		}
		time.Sleep(2 * time.Second)
	}
	mustAnswer(t, "10.99.99.53")
	mustAnswer(t, "127.0.0.1")
	t.Log("answering on the VIP again without the agent's help; now the agent's own pass:")
	if _, err := r.Converge(context.Background(), liveSpec(), "h", report(t)); err != nil {
		t.Fatal(err)
	}
	mustAnswer(t, "10.99.99.53")
}

// The reboot pair: TestFirstRunForReboot provisions and records; the harness reboots the guest; TestFirstRunAfterReboot proves it persisted.
func TestFirstRunForReboot(t *testing.T) {
	bin := requireHost(t)
	cleanHost(t)
	state := os.Getenv("FIRSTRUN_STATE")
	if state == "" {
		t.Fatal("FIRSTRUN_STATE")
	}
	_ = os.MkdirAll(state, 0o755)
	before := hostSnapshot(t)
	installPinned(t, bin)
	if _, err := liveRole().Converge(context.Background(), liveSpec(), "h", report(t)); err != nil {
		t.Fatal(err)
	}
	for _, b := range nonWildcardOr(configuredBinds(t).DNSBindHosts) {
		mustAnswer(t, b)
	}
	_ = os.WriteFile(filepath.Join(state, "binds"), []byte(strings.Join(configuredBinds(t).DNSBindHosts, ",")), 0o600)
	_ = os.WriteFile(filepath.Join(state, "host"), []byte(fmt.Sprintf("%+v", before)), 0o600)
	t.Logf("provisioned before reboot: binds %v enabled=%s", configuredBinds(t).DNSBindHosts, sh(t, "systemctl is-enabled AdGuardHome"))
}

func TestFirstRunAfterReboot(t *testing.T) {
	requireHost(t)
	state := os.Getenv("FIRSTRUN_STATE")
	raw, err := os.ReadFile(filepath.Join(state, "binds"))
	if err != nil {
		t.Fatal(err)
	}
	prev, _ := os.ReadFile(filepath.Join(state, "host"))
	now := hostSnapshot(t)
	if fmt.Sprintf("%+v", now) != string(prev) && !strings.Contains(string(prev), now.resolvConf) {
		t.Fatalf("host resolver differs after the reboot:\n before %s\n after  %+v", prev, now)
	}
	if out := sh(t, "systemctl is-active AdGuardHome"); out != "active" {
		t.Fatalf("AdGuard Home is %q after the reboot\n%s", out, sh(t, "journalctl -u AdGuardHome -b --no-pager -n 40"))
	}
	for _, b := range strings.Split(string(raw), ",") {
		if b == "0.0.0.0" {
			b = "127.0.0.1"
		}
		mustAnswer(t, b)
		t.Logf("after reboot: answers over UDP and TCP on %s", b)
	}
	mustHaveNoOpenSetupPage(t)
	if _, err := liveRole().Converge(context.Background(), liveSpec(), "h", report(t)); err != nil {
		t.Fatalf("reconcile after the reboot: %v", err)
	}
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func nonWildcard(l []string) []string {
	var out []string
	for _, x := range l {
		if !isWildcard(x) {
			out = append(out, x)
		}
	}
	return out
}

func nonWildcardOr(l []string) []string {
	if n := nonWildcard(l); len(n) == len(l) {
		return n
	}
	return []string{"127.0.0.1"}
}

func hasIPv6Loopback() bool {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(net.IPv6loopback) {
			return true
		}
	}
	return false
}

type dnsAnswer struct{ Rcode, Answers int }

func buildQuery(id uint16, name string) []byte {
	msg := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		msg = append(msg, byte(len(l)))
		msg = append(msg, l...)
	}
	return append(msg, 0, 0, 1, 0, 1)
}

func parseAnswer(msg []byte) (dnsAnswer, error) {
	if len(msg) < 12 || msg[2]&0x80 == 0 {
		return dnsAnswer{}, fmt.Errorf("not a DNS response (%d bytes)", len(msg))
	}
	return dnsAnswer{Rcode: int(msg[3] & 0x0f), Answers: int(binary.BigEndian.Uint16(msg[6:]))}, nil
}

// A host WITHOUT the resolver stub is unchanged by this work: the wildcard stays a wildcard. Real evidence needs a real host without the stub, so the
// test stops systemd-resolved on the disposable host (and starts it again): never run it anywhere else.
func TestFirstRunWithoutTheStubKeepsTheWildcard(t *testing.T) {
	bin := requireHost(t)
	cleanHost(t)
	wasActive := sh(t, "systemctl is-active systemd-resolved") == "active"
	t.Cleanup(func() { // leave the host as found: the next test expects the stock stub
		if !wasActive {
			return
		}
		cleanHost(t) // AdGuard Home holds port 53 on the wildcard here and the stub cannot come back beside it
		sh(t, "systemctl start systemd-resolved")
		for i := 0; i < 30 && !stubPresent(); i++ {
			time.Sleep(time.Second)
		}
		if !stubPresent() {
			t.Errorf("systemd-resolved did not bring its stub back")
		}
	})
	sh(t, "systemctl stop systemd-resolved.socket systemd-resolved 2>/dev/null; sleep 2") // a host that has no resolver service is already stub-free
	if stubPresent() {
		t.Fatal("the stub is still there")
	}
	installPinned(t, bin)
	if _, err := liveRole().Converge(context.Background(), liveSpec(), "h", report(t)); err != nil {
		t.Fatalf("%v\n%s", err, sh(t, "journalctl -u AdGuardHome --no-pager -n 30"))
	}
	if b := configuredBinds(t).DNSBindHosts; len(b) != 1 || b[0] != "0.0.0.0" {
		t.Fatalf("without the stub the wildcard must be kept, got %v", b)
	}
	mustAnswer(t, "127.0.0.1")
	mustAnswer(t, hostIPv4(t))
	t.Logf("wildcard kept and answering on 127.0.0.1 and %s; AdGuard Home sockets: %v", hostIPv4(t), aghSockets())
}
