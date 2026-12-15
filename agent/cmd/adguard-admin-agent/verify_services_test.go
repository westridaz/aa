package main

// R6.2: the standalone `verify-services` command is what keepalived's chk_services runs, in a
// SEPARATE process that shares nothing with the long-running agent. These tests run the production
// command-dispatch path (main) in a fresh process (the test binary re-executes itself as the agent),
// with no in-memory authorization inherited from this process, a persisted authorization file in a
// temporary state directory, a configuration file and a fake `ipvsadm`. They would have caught the
// live TEST defect: the standalone process never loaded the persisted authorization, so an authorized
// director failed its gate and its VIPs went away.
//
// They prove the decision logic of the real entry point; they do not prove live behaviour.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if args := os.Getenv("AA_TEST_AS_AGENT"); args != "" {
		os.Args = append([]string{"adguard-admin-agent"}, strings.Split(args, "\x1f")...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type proto struct {
	kind, capability, proto string
	port                    int
}

var protocols = []proto{
	{"dot", "ipvs.dot-probe.v1", "TCP", 853},
	{"doh", "ipvs.doh.v1", "TCP", 443},
	{"doq", "ipvs.doq.v1", "UDP", 853},
}

func confFor(requires string, vs ...string) string {
	var b strings.Builder
	b.WriteString("# adguard-admin-requires: " + requires + "\n")
	for _, v := range vs {
		f := strings.Fields(v) // proto vip port
		b.WriteString("virtual_server " + f[1] + " " + f[2] + " {\n  lvs_sched rr\n  lvs_method DR\n  protocol " + f[0] + "\n  real_server 10.0.1.175 " + f[2] + " {\n    weight 1\n  }\n}\n")
	}
	return b.String()
}

func listing(vs ...string) string {
	out := "IP Virtual Server version 1.2.1 (size=4096)\nProt LocalAddress:Port Scheduler Flags\n  -> RemoteAddress:Port           Forward Weight ActiveConn InActConn\n"
	for _, v := range vs {
		f := strings.Fields(v)
		ip := f[1]
		if strings.Contains(ip, ":") {
			ip = "[" + ip + "]"
		}
		out += f[0] + "  " + ip + ":" + f[2] + " rr\n  -> 10.0.1.175:" + f[2] + "  Route   1      0          0\n"
	}
	return out
}

type env struct {
	t     *testing.T
	state string
	conf  string
	bin   string
	slow  bool
}

func newEnv(t *testing.T, conf, table string) *env {
	e := &env{t: t, state: t.TempDir(), conf: filepath.Join(t.TempDir(), "keepalived.conf"), bin: t.TempDir()}
	if err := os.WriteFile(e.conf, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	e.table(table)
	return e
}

func (e *env) table(out string) {
	body := "#!/bin/sh\ncat <<'EOF'\n" + out + "EOF\n"
	if e.slow {
		body = "#!/bin/sh\nsleep 20\n"
	}
	if err := os.WriteFile(filepath.Join(e.bin, "ipvsadm"), []byte(body), 0o755); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) grants(g ...map[string]any) {
	raw, _ := json.Marshal(g)
	if err := os.WriteFile(filepath.Join(e.state, "activation.json"), raw, 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func grant(kind string, expires time.Time) map[string]any {
	return map[string]any{"kind": kind, "scope": "test", "id": "t-" + kind, "expires": expires.UTC().Format(time.RFC3339)}
}

// run executes `verify-services` as a separate process: exit code and combined output.
func (e *env) run(extra ...string) (int, string, time.Duration) {
	args := append([]string{"verify-services", "--conf", e.conf, "--state-dir", e.state}, extra...)
	cmd := exec.Command(os.Args[0])
	cmd.Env = []string{"PATH=" + e.bin + ":/usr/bin:/bin", "AA_TEST_AS_AGENT=" + strings.Join(args, "\x1f")}
	start := time.Now()
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		e.t.Fatal(err)
	}
	return code, string(out), time.Since(start)
}

func svc(p proto) string { return p.proto + " 10.0.1.165 " + fmtInt(p.port) }
func fmtInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func encryptedEnv(t *testing.T, p proto) *env {
	v4, v6 := svc(p), p.proto+" 2a02:a469:614a:1001::165 "+fmtInt(p.port)
	return newEnv(t, confFor("ipvs.services.v1 "+p.capability, v4, v6), listing(v4, v6))
}

func TestAnAuthorizedDirectorPassesTheStandaloneGateForEachProtocol(t *testing.T) {
	for _, p := range protocols {
		e := encryptedEnv(t, p)
		e.grants(grant(p.kind, time.Now().Add(time.Hour)))
		if code, out, _ := e.run(); code != 0 {
			t.Fatalf("%s: an authorized, fully programmed director must pass: exit %d: %s", p.kind, code, out)
		}
	}
}

func TestEachProtocolIsAuthorizedIndependently(t *testing.T) {
	for _, p := range protocols {
		for _, other := range protocols {
			if other.kind == p.kind {
				continue
			}
			e := encryptedEnv(t, p)
			e.grants(grant(other.kind, time.Now().Add(time.Hour)))
			code, out, _ := e.run()
			if code == 0 || !strings.Contains(out, p.capability) {
				t.Fatalf("a %s grant must not open %s: exit %d: %s", other.kind, p.kind, code, out)
			}
		}
	}
	// Every grant present: each configuration passes.
	for _, p := range protocols {
		e := encryptedEnv(t, p)
		e.grants(grant("dot", time.Now().Add(time.Hour)), grant("doh", time.Now().Add(time.Hour)), grant("doq", time.Now().Add(time.Hour)))
		if code, out, _ := e.run(); code != 0 {
			t.Fatalf("%s: %s", p.kind, out)
		}
	}
}

func TestWithoutAValidAuthorizationTheGateFailsClosed(t *testing.T) {
	cases := map[string]func(e *env, p proto){
		"missing state":       func(e *env, p proto) {},
		"revoked (empty set)": func(e *env, p proto) { e.grants() },
		"expired":             func(e *env, p proto) { e.grants(grant(p.kind, time.Now().Add(-time.Minute))) },
		"corrupt": func(e *env, p proto) {
			_ = os.WriteFile(filepath.Join(e.state, "activation.json"), []byte("{not json"), 0o600)
		},
		"unknown scope": func(e *env, p proto) {
			g := grant(p.kind, time.Now().Add(time.Hour))
			g["scope"] = "forever"
			e.grants(g)
		},
		"no expiry": func(e *env, p proto) {
			g := grant(p.kind, time.Now())
			delete(g, "expires")
			e.grants(g)
		},
		"writable by others": func(e *env, p proto) {
			e.grants(grant(p.kind, time.Now().Add(time.Hour)))
			_ = os.Chmod(filepath.Join(e.state, "activation.json"), 0o666)
		},
		"a symlink": func(e *env, p proto) {
			real := filepath.Join(t.TempDir(), "real.json")
			raw, _ := json.Marshal([]map[string]any{grant(p.kind, time.Now().Add(time.Hour))})
			_ = os.WriteFile(real, raw, 0o600)
			_ = os.Symlink(real, filepath.Join(e.state, "activation.json"))
		},
	}
	for name, setup := range cases {
		for _, p := range protocols {
			e := encryptedEnv(t, p)
			setup(e, p)
			code, out, _ := e.run()
			if code == 0 {
				t.Fatalf("%s / %s: must fail closed, passed", name, p.kind)
			}
			if !strings.Contains(out, p.capability) {
				t.Fatalf("%s / %s: the reason should name %s: %s", name, p.kind, p.capability, out)
			}
		}
	}
}

func TestAnUntrustedStoreIsNamedInTheReason(t *testing.T) {
	e := encryptedEnv(t, protocols[0])
	_ = os.WriteFile(filepath.Join(e.state, "activation.json"), []byte("garbage"), 0o600)
	_, out, _ := e.run()
	if !strings.Contains(out, "authorization store cannot be trusted") || !strings.Contains(out, "corrupt") {
		t.Fatalf("got %q", out)
	}
}

func TestPlainDNSIsNeverAffectedByTheAuthorizationStore(t *testing.T) {
	v4, v6 := "TCP 10.0.1.165 53", "UDP 10.0.1.165 53"
	e := newEnv(t, confFor("ipvs.services.v1", v4, v6), listing(v4, v6))
	_ = os.WriteFile(filepath.Join(e.state, "activation.json"), []byte("garbage"), 0o600)
	if code, out, _ := e.run(); code != 0 {
		t.Fatalf("a plain DNS director must not depend on authorization: %s", out)
	}
}

func TestMissingKernelServicesAndAnIncompatibleBinaryFailEvenWhenAuthorized(t *testing.T) {
	for _, p := range protocols {
		v4, v6 := svc(p), p.proto+" 2a02:a469:614a:1001::165 "+fmtInt(p.port)
		// the IPv6 service is not programmed
		e := newEnv(t, confFor("ipvs.services.v1 "+p.capability, v4, v6), listing(v4))
		e.grants(grant(p.kind, time.Now().Add(time.Hour)))
		if code, out, _ := e.run(); code == 0 || !strings.Contains(out, "is not programmed") {
			t.Fatalf("%s: a missing kernel service must fail: %d %s", p.kind, code, out)
		}
		// an empty kernel table
		e.table(listing())
		if code, _, _ := e.run(); code == 0 {
			t.Fatalf("%s: an empty table must fail", p.kind)
		}
		// a configuration that needs a capability this binary does not have
		e2 := newEnv(t, confFor("ipvs.services.v1 ipvs.future.v9", v4), listing(v4))
		e2.grants(grant(p.kind, time.Now().Add(time.Hour)))
		if code, out, _ := e2.run(); code == 0 || !strings.Contains(out, "does not support the required capability ipvs.future.v9") {
			t.Fatalf("an incompatible binary must fail: %d %s", code, out)
		}
	}
}

func TestAVerifierThatCannotReadTheKernelOrTimesOutFails(t *testing.T) {
	p := protocols[0]
	e := encryptedEnv(t, p)
	e.grants(grant(p.kind, time.Now().Add(time.Hour)))
	e.slow = true
	e.table("")
	code, out, took := e.run()
	if code == 0 || took > 8*time.Second {
		t.Fatalf("a hung ipvsadm must fail within keepalived's 5 s script timeout: exit %d after %s: %s", code, took, out)
	}
	_ = os.Remove(filepath.Join(e.bin, "ipvsadm"))
	if code, _, _ := e.run(); code == 0 {
		t.Fatal("no ipvsadm must fail")
	}
	// an unreadable configuration
	e.conf = filepath.Join(t.TempDir(), "absent.conf")
	if code, _, _ := e.run(); code == 0 {
		t.Fatal("a missing configuration must fail")
	}
}

func TestAuthorizationIsReadFreshOnEveryRun(t *testing.T) {
	p := protocols[0]
	e := encryptedEnv(t, p)
	e.grants(grant(p.kind, time.Now().Add(time.Hour)))
	if code, _, _ := e.run(); code != 0 {
		t.Fatal("authorized")
	}
	e.grants() // revoked by the manager between two runs of the gate
	if code, _, _ := e.run(); code == 0 {
		t.Fatal("a revocation must take effect on the very next run")
	}
	e.grants(grant(p.kind, time.Now().Add(time.Hour)))
	if code, out, _ := e.run(); code != 0 {
		t.Fatalf("re-authorization must recover (no manual change to the gate): %s", out)
	}
}

func TestTheStateDirectoryComesFromTheEnvironmentWhenNoFlagIsGiven(t *testing.T) {
	p := protocols[1]
	e := encryptedEnv(t, p)
	e.grants(grant(p.kind, time.Now().Add(time.Hour)))
	cmd := exec.Command(os.Args[0])
	cmd.Env = []string{"PATH=" + e.bin + ":/usr/bin:/bin", "AGENT_STATE_DIR=" + e.state, "AA_TEST_AS_AGENT=verify-services\x1f--conf\x1f" + e.conf}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("AGENT_STATE_DIR must be honoured: %v %s", err, out)
	}
}
