//go:build unboundlive

// Live tests: a REAL Unbound installed by the package manager and configured by "the operator" (the test, by hand-written files),
// a REAL systemd and the REAL adoption code with the REAL runner, as root, on a DISPOSABLE host (runner VM or QEMU guest). Behind a
// build tag so the normal suite, which forbids skipped tests, never collects them. They install and purge Unbound: never run one on a
// real host. .github/workflows/c3-unbound-adopt-live.yml compiles and runs them.
//
//	go test -c -tags unboundlive -o adopt.test ./internal/unboundadopt && sudo ./adopt.test -test.v -test.run TestLive
package unboundadopt

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles/unbound"
)

func sh(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("bash", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", script, err, out)
	}
	return strings.TrimSpace(string(out))
}

const opConf = `# The operator's own configuration. AdGuard Admin never edits this file.
server:
    interface: 127.0.0.1
    interface: ::1
    interface: 127.0.0.1@8853
    interface: ::1@8853
    port: 5335
    tls-port: 8853
    tls-service-key: "/etc/unbound/dot.key"
    tls-service-pem: "/etc/unbound/dot.pem"
    do-ip6: yes
    num-threads: 1
    prefetch: no
    hide-identity: yes
    verbosity: 1
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow
`

// operatorHost installs Unbound and configures it the way an operator would. Returns nothing: the host is the fixture.
func operatorHost(t *testing.T) {
	t.Helper()
	sh(t, `systemctl stop unbound 2>/dev/null || true
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a
dpkg --purge unbound unbound-anchor unbound-host libunbound8 2>/dev/null || true
rm -rf /etc/unbound /var/lib/unbound /run/unbound* /var/lib/c3-state
apt-get update -q >/dev/null 2>&1 || true
apt-get install -y -q -o DPkg::Lock::Timeout=300 --no-install-recommends unbound unbound-anchor dns-root-data openssl ca-certificates >/dev/null
systemctl stop unbound || true`)
	if err := os.WriteFile("/etc/unbound/unbound.conf.d/10-operator.conf", []byte(opConf), 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, `cd /etc/unbound && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout dot.key -out dot.pem -subj /CN=operator-dot -days 30 -addext "subjectAltName=IP:127.0.0.1" 2>/dev/null
chown root:unbound dot.key && chmod 0640 dot.key && chmod 0644 dot.pem
# the root trust anchor a package install leaves: the operator's Unbound maintains /var/lib/unbound/root.key (seeded from dns-root-data)
mkdir -p /var/lib/unbound && cp /usr/share/dns/root.key /var/lib/unbound/root.key && chown -R unbound:unbound /var/lib/unbound
unbound-checkconf >/dev/null && systemctl enable unbound >/dev/null 2>&1; systemctl restart unbound; sleep 2; systemctl is-active unbound`)
}

type facts struct{ pid, enter, tree, certSerial string }

func snapshot(t *testing.T) facts {
	t.Helper()
	s := sh(t, `systemctl show unbound -p MainPID -p ActiveEnterTimestamp | tr '\n' ' '`)
	f := facts{pid: s}
	f.tree = sh(t, `cd /etc/unbound && find . -type f ! -name zz-adguard-admin-adopted.conf | sort | xargs sha256sum | sha256sum`)
	f.certSerial = dotSerial(t)
	return f
}

func liveEnv(t *testing.T, state string) Env {
	return Env{R: execx.Real{}, StateDir: state, Arch: runtime.GOARCH, Window: 6 * time.Second, Poll: 2 * time.Second, IsLoadBalancer: func() bool { return false }}
}

func approve(t *testing.T, e Env, req Request) Request {
	t.Helper()
	pv, err := e.Preview(context.Background(), req)
	if err != nil || len(pv.Refusals) > 0 {
		t.Fatalf("preview: %v %v", err, pv.Refusals)
	}
	req.ObservedHash, req.PreviewHash, req.ApprovedBy = pv.ObservedHash, pv.PreviewHash, "live-test"
	return req
}

func TestLiveAdoptionOfAnOperatorManagedUnbound(t *testing.T) {
	operatorHost(t)
	state := t.TempDir()
	e := liveEnv(t, state)
	ctx := context.Background()

	obs := e.discover(ctx)
	if obs.State != "discovered_unmanaged" || !obs.Config.Validation.Valid {
		t.Fatalf("the operator's installation is not discovered as unmanaged: %s (%s)", obs.State, obs.StateReason)
	}
	t.Logf("discovered: state=%s hash=%s listeners=%d", obs.State, obs.DiscoveryHash, len(obs.Listeners))
	before := snapshot(t)
	t.Logf("before: %+v", before)

	// A preview changes nothing.
	req := Request{Level: LevelFragment, Options: map[string]string{"msg-cache-size": "64m", "hide-version": "yes", "prefetch": "yes"}, Override: map[string]bool{"prefetch": true}}
	pv, err := e.Preview(ctx, req)
	if err != nil || len(pv.Refusals) != 0 {
		t.Fatalf("%v %v", err, pv.Refusals)
	}
	t.Logf("fragment to write:\n%s", pv.Fragment)
	if after := snapshot(t); after != before {
		t.Fatalf("the preview changed the host:\n%+v\n%+v", before, after)
	}
	if _, err := os.Stat(FragmentPath); err == nil {
		t.Fatal("the preview wrote the fragment")
	}

	// Without the override the operator's own prefetch setting is a conflict.
	if c, _ := e.Preview(ctx, Request{Level: LevelFragment, Options: map[string]string{"prefetch": "yes"}}); len(c.Refusals) == 0 {
		t.Fatal("an operator value was replaced without approval")
	}
	// An option that needs a restart, and a listener, are refused.
	for _, o := range []string{"num-threads", "interface", "port", "tls-service-pem"} {
		if c, _ := e.Preview(ctx, Request{Level: LevelFragment, Options: map[string]string{o: "2"}}); len(c.Refusals) == 0 {
			t.Fatalf("%s was accepted", o)
		}
	}

	// A stale approval: the operator edits a file after the approval, adoption refuses and writes nothing.
	approved := approve(t, e, req)
	orig, _ := os.ReadFile("/etc/unbound/unbound.conf.d/10-operator.conf")
	if err := os.WriteFile("/etc/unbound/unbound.conf.d/10-operator.conf", append(orig, []byte("    # edited by the operator\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(ctx, approved); !errors.Is(err, ErrStale) {
		t.Fatalf("want a stale refusal, got %v", err)
	}
	if _, err := os.Stat(FragmentPath); err == nil {
		t.Fatal("a stale approval wrote the fragment")
	}
	_ = os.WriteFile("/etc/unbound/unbound.conf.d/10-operator.conf", orig, 0o644)

	// Apply: the real reload.
	res, err := e.Apply(ctx, approved)
	if err != nil || res.State != StateFragment || len(res.Problems) != 0 {
		t.Fatalf("apply: %v %+v", err, res)
	}
	after := snapshot(t)
	if after != before {
		t.Fatalf("adoption changed the operator's runtime or files (PID, start time, files or certificate):\n%+v\n%+v", before, after)
	}
	if got := sh(t, `unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf`); got != "67108864" {
		t.Fatalf("msg-cache-size is %s", got)
	}
	if st := e.Status(ctx); st.State != StateFragment {
		t.Fatalf("status %+v", st)
	}
	t.Logf("rollback record %s sha256=%s entries=%d", res.Backup.Path, res.Backup.SHA256, res.Backup.Files)
	// The operator's real private keys are on this host; none of them may have been copied anywhere under the agent's state.
	keys := sh(t, `grep -rl -- "PRIVATE KEY" /etc/unbound /var/lib/unbound 2>/dev/null | head -5`)
	if strings.TrimSpace(keys) == "" {
		t.Fatal("the fixture has no private key to protect: the test would prove nothing")
	}
	if leak := sh(t, "grep -rl -- 'PRIVATE KEY' "+state+" 2>/dev/null || true"); strings.TrimSpace(leak) != "" {
		t.Fatalf("key material was copied into the agent's state: %s", leak)
	}

	// Drift is reported, never repaired.
	fragBytes, _ := os.ReadFile(FragmentPath)
	_ = os.WriteFile(FragmentPath, append(fragBytes, []byte("    verbosity: 3\n")...), 0o644)
	if st := e.Status(ctx); st.State != StateDrifted {
		t.Fatalf("drift not seen: %+v", st)
	}
	_ = os.WriteFile(FragmentPath, fragBytes, 0o644)

	// Rollback: back to what the operator had.
	rb, err := e.Rollback(ctx, Request{})
	if err != nil || rb.State != StateRecovered || len(rb.Problems) != 0 {
		t.Fatalf("rollback: %v %+v", err, rb)
	}
	if _, err := os.Stat(FragmentPath); err == nil {
		t.Fatal("the fragment is still there")
	}
	if snapshot(t) != before {
		t.Fatal("rollback did not return the host to its operator state")
	}
	if got := sh(t, `unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf`); got == "67108864" {
		t.Fatal("the fragment's value is still in force")
	}
}

// An injected verification failure on a REAL daemon: the real reload happens, then the real restore.
func TestLiveFailedVerificationIsRolledBackOnARealDaemon(t *testing.T) {
	operatorHost(t)
	e := liveEnv(t, t.TempDir())
	before := snapshot(t)
	req := approve(t, e, Request{Level: LevelFragment, Options: map[string]string{"msg-cache-size": "32m"}})
	real := e.query()
	e.Query = func(ctx context.Context, network, addr, name string, cd bool) (unbound.Reply, error) {
		r, err := real(ctx, network, addr, name, cd)
		if _, statErr := os.Stat(FragmentPath); statErr == nil {
			return unbound.Reply{RCode: 5}, err // INJECTED: the daemon "stops answering" while the fragment is present
		}
		return r, err
	}
	res, err := e.Apply(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("result: %+v", res.Problems)
	if !res.RolledBack || res.State != StateRecovered {
		// the host may not reach the internet: the before-probes then had nothing to compare and the injection cannot bite
		if len(res.Problems) == 0 && res.State == StateFragment {
			t.Fatal("inconclusive: no probe answered before the change, so a degraded answer could not be detected on this host")
		}
		t.Fatalf("%+v", res)
	}
	if _, err := os.Stat(FragmentPath); err == nil {
		t.Fatal("the fragment was not removed")
	}
	if snapshot(t) != before {
		t.Fatal("rollback did not return the host to its operator state")
	}
}

func TestLiveConflictingLaterSettingIsRefusedBeforeAnyWrite(t *testing.T) {
	operatorHost(t)
	e := liveEnv(t, t.TempDir())
	// the operator sets verbosity after the include, so a fragment value could never win
	main, _ := os.ReadFile(MainConfig)
	_ = os.WriteFile(MainConfig, append(main, []byte("\nserver:\n    verbosity: 3\n")...), 0o644)
	before := snapshot(t)
	pv, err := e.Preview(context.Background(), Request{Level: LevelFragment, Options: map[string]string{"verbosity": "2"}, Override: map[string]bool{"verbosity": true}})
	if err != nil || len(pv.Refusals) == 0 || !strings.Contains(strings.Join(pv.Refusals, " "), "later setting") {
		t.Fatalf("%v %v", err, pv.Refusals)
	}
	if snapshot(t) != before {
		t.Fatal("the preview changed something")
	}
}

// Reboot persistence: set the adoption up, and let the QEMU job reboot the guest and call TestLiveAdoptAfterReboot.
func TestLiveAdoptForReboot(t *testing.T) {
	operatorHost(t)
	state := "/var/lib/c3-state/unbound"
	_ = os.MkdirAll(state, 0o700)
	e := liveEnv(t, state)
	res, err := e.Apply(context.Background(), approve(t, e, Request{Level: LevelFragment, Options: map[string]string{"msg-cache-size": "48m", "qname-minimisation": "yes"}}))
	if err != nil || res.State != StateFragment {
		t.Fatalf("%v %+v", err, res)
	}
	sh(t, `cd /etc/unbound && find . -type f | sort | xargs sha256sum > /var/lib/c3-state/tree.sha`)
}

func TestLiveAdoptAfterReboot(t *testing.T) {
	e := liveEnv(t, "/var/lib/c3-state/unbound")
	for i := 0; i < 30 && sh(t, `systemctl is-active unbound || true`) != "active"; i++ {
		time.Sleep(time.Second)
	}
	if got := sh(t, `systemctl is-active unbound`); got != "active" {
		t.Fatalf("unbound is %s after the reboot", got)
	}
	if out := sh(t, `cd /etc/unbound && find . -type f | sort | xargs sha256sum | diff - /var/lib/c3-state/tree.sha && echo identical`); out != "identical" {
		t.Fatal(out)
	}
	st := e.Status(context.Background())
	if st.State != StateFragment || len(st.Reasons) != 0 {
		t.Fatalf("after the reboot: %+v", st)
	}
	if _, err := snapshotErr(); err != nil {
		t.Fatal(err)
	}
	if got := sh(t, `unbound-checkconf -o msg-cache-size /etc/unbound/unbound.conf`); got != fmt.Sprint(48<<20) {
		t.Fatal(got)
	}
	_ = filepath.Join
}

func snapshotErr() (string, error) {
	c, err := net.DialTimeout("tcp", "127.0.0.1:8853", 3*time.Second)
	if err != nil {
		return "", err
	}
	return "", c.Close()
}

// dotSerial does a real TLS handshake with the operator's DoT listener and returns the serial of the certificate it presents. The
// handshake is made by openssl, which only reads the presented certificate here; nothing in the product verifies less.
func dotSerial(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("bash", "-c", `echo | timeout 10 openssl s_client -connect 127.0.0.1:8853 2>/dev/null | openssl x509 -noout -serial`).CombinedOutput()
	if err != nil {
		diag, _ := exec.Command("bash", "-c", `ss -H -lntup | grep -i unbound; journalctl -u unbound -n 15 --no-pager`).CombinedOutput()
		t.Fatalf("the operator's DoT listener does not answer: %v\n%s\n%s", err, out, diag)
	}
	return strings.TrimSpace(string(out))
}
