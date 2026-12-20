//go:build c7real

package unboundlife

// The focused uninstall on the REAL apt/dpkg of a disposable machine, with the installation record of the second live run: the packages Unbound itself
// needed (libevent-2.1-7t64, libhiredis1.1.0) are recorded next to the Unbound packages and must STAY; a real Unbound daemon runs on 127.0.0.1:5335
// through a small systemctl shim (the sandbox has no systemd), so the listener and service checks below are real sockets and processes.
//
//	C7_ORIG=<originals> go test -tags c7real -run TestRealUninstallKeepsDependencies -v ./internal/unboundlife/

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const realShim = `#!/bin/sh
PIDF=/tmp/c7real-unbound.pid
alive() { [ -s "$PIDF" ] && kill -0 "$(cat $PIDF)" 2>/dev/null; }
case "$1" in
  is-active) if alive; then echo active; else echo inactive; exit 3; fi ;;
  is-enabled) echo enabled ;;
  stop) if alive; then kill "$(cat $PIDF)"; sleep 1; fi ;;
  start|restart) if alive; then kill "$(cat $PIDF)"; sleep 1; fi; unbound -c /tmp/c7real-unbound.conf ;;
esac
exit 0
`

func listening(t *testing.T) string {
	return sh(t, "ss -H -lntup 2>/dev/null | grep -E ':5335 ' || true")
}

func TestRealUninstallKeepsDependencies(t *testing.T) {
	if os.Getenv("C7_ORIG") == "" {
		t.Skip("needs C7_ORIG")
	}
	shim := t.TempDir()
	must(t, os.WriteFile(filepath.Join(shim, "systemctl"), []byte(realShim), 0o755))
	t.Setenv("PATH", shim+":"+os.Getenv("PATH"))
	sh(t, "rm -f /etc/apt/sources.list.d/c7-local.list; dpkg -i --force-confold "+os.Getenv("C7_ORIG")+"/*.deb >/dev/null 2>&1; [ -s /var/lib/unbound/root.key ] || unbound-anchor -a /var/lib/unbound/root.key || true")
	must(t, os.WriteFile("/tmp/c7real-unbound.conf", []byte("server:\n    interface: 127.0.0.1\n    port: 5335\n    do-daemonize: yes\n    pidfile: \"/tmp/c7real-unbound.pid\"\n    chroot: \"\"\n    username: \"\"\n    directory: \"/tmp\"\n    use-syslog: no\n    logfile: \"/tmp/c7real-unbound.log\"\nremote-control:\n    control-enable: no\n"), 0o644))
	sh(t, "systemctl restart unbound; sleep 1")
	if !strings.Contains(listening(t), "unbound") {
		t.Fatalf("the real Unbound is not listening on 5335 before the uninstall: %q", listening(t))
	}
	env := realEnv(t)
	// the configuration files the removal must leave and the backup must hold
	must(t, os.MkdirAll("/etc/unbound/unbound.conf.d", 0o755))
	conf, _ := os.ReadFile("/etc/unbound/unbound.conf")
	before, err := env.inventory(context.Background())
	must(t, err)
	for _, n := range []string{"libevent-2.1-7t64", "libhiredis1.1.0", "libunbound8", "unbound", "unbound-anchor", "libc6"} {
		if before[n] == "" {
			t.Fatalf("%s is not installed before the uninstall: %v", n, before)
		}
	}
	pv, err := env.Preview(context.Background(), KindUninstall)
	must(t, err)
	show(t, "uninstall preview", map[string]any{"allowed": pv.Allowed, "refusals": pv.Refusals, "remove": pv.Remove, "retained": pv.Retained, "steps": pv.Steps})
	if !pv.Allowed || strings.Join(pv.Remove, ",") != "libunbound8,unbound,unbound-anchor" || len(pv.Retained) != 3 {
		t.Fatalf("the plan with recorded dependencies: %+v", pv)
	}
	op := run1(t, env, KindUninstall, "real-uninstall-deps", func(r *Request) { r.Confirm = "uninstall unbound" })
	if op.Outcome != OutDone {
		t.Fatalf("uninstall: %s %s", op.Outcome, op.Detail)
	}
	after, err := env.inventory(context.Background())
	must(t, err)
	ch := diffInventory(before, after)
	show(t, "inventory changes", ch)
	if len(ch) != 3 {
		t.Fatalf("expected exactly the three Unbound packages to change, got %v", ch)
	}
	for _, n := range []string{"libevent-2.1-7t64", "libhiredis1.1.0", "libc6"} {
		if after[n] != before[n] || after[n] == "" {
			t.Fatalf("%s did not stay installed and unchanged: %q -> %q", n, before[n], after[n])
		}
	}
	for _, n := range []string{"unbound", "unbound-anchor", "libunbound8"} {
		st := strings.TrimSpace(sh(t, "dpkg-query -W -f '${db:Status-Abbrev}' "+n+" 2>/dev/null || true"))
		if strings.HasPrefix(st, "ii") || strings.HasPrefix(st, "hi") {
			t.Fatalf("%s is still installed (%q)", n, st)
		}
		show(t, "dpkg status of "+n, st)
	}
	// removed, not purged: the configuration files are still on disk, the backup holds them, and nothing autoremoved or purged
	if now, err := os.ReadFile("/etc/unbound/unbound.conf"); err != nil || string(now) != string(conf) {
		t.Fatalf("/etc/unbound/unbound.conf did not survive the removal: %v", err)
	}
	if _, err := os.Stat(filepath.Join(op.Backup, "etc/unbound/unbound.conf")); err != nil {
		t.Fatalf("no configuration backup: %v", err)
	}
	if !strings.Contains(op.Detail, "Kept installed") || !strings.Contains(op.Detail, "libevent-2.1-7t64") || len(op.Retained) != 3 {
		t.Fatalf("the evidence does not list what stayed: %+v", op)
	}
	hist := sh(t, "tail -n 30 /var/log/apt/history.log")
	if strings.Contains(hist, "autoremove") || strings.Contains(hist, "purge") {
		t.Fatalf("autoremove or purge in the package manager's log:\n%s", hist)
	}
	// the service and the listener, really
	if out := strings.TrimSpace(sh(t, "systemctl is-active unbound || true")); out != "inactive" {
		t.Fatalf("the Unbound service is %q after the uninstall", out)
	}
	if l := listening(t); l != "" {
		t.Fatalf("something still listens on 5335 after the uninstall: %s", l)
	}
	show(t, "final states", map[string]string{"service": "inactive", "listener_5335": "none", "kept": "libevent-2.1-7t64 libhiredis1.1.0 libc6", "backup": op.Backup})
	sh(t, "dpkg -i --force-confold "+os.Getenv("C7_ORIG")+"/*.deb >/dev/null 2>&1") // leave the machine as it started
}
