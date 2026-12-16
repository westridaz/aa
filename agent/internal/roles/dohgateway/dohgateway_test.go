package dohgateway

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/dohgw"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/services"
)

func unlock(t *testing.T) {
	t.Helper()
	Available = true
	t.Cleanup(func() { Available = false })
}

const goodSpec = `{"tls_name":"dns-test.example.test","addresses":["192.0.2.53","2001:db8:0:1::53","192.0.2.11","2001:db8:0:1::11"]}`

type rig struct {
	r       *Role
	fake    *execx.Fake
	state   string // what the "gateway" writes after a restart
	reasons []string
	checkOK bool
	startOK bool
	t       *testing.T
}

func newRig(t *testing.T) *rig {
	t.Helper()
	dir := t.TempDir()
	g := &rig{t: t, state: "ready", checkOK: true, startOK: true}
	g.fake = &execx.Fake{}
	g.r = &Role{Host: services.Host{R: g.fake}, ConfigDir: filepath.Join(dir, "etc"), UnitPath: filepath.Join(dir, "unit.service"),
		StatusPath: filepath.Join(dir, "run", "status.json"), Timeout: 300 * time.Millisecond, Interval: 5 * time.Millisecond,
		Now: time.Now, Sleep: time.Sleep}
	g.fake.Handler = func(name string, args []string) execx.Result {
		line := name + " " + strings.Join(args, " ")
		switch {
		case strings.Contains(line, "doh-gateway check"):
			if !g.checkOK {
				return execx.Result{Err: errors.New("exit 1"), Stderr: "certificate: name_mismatch\nmore"}
			}
		case strings.HasPrefix(line, "systemctl restart"):
			if !g.startOK {
				return execx.Result{Err: errors.New("exit 1"), Stderr: "unit failed"}
			}
			if g.state != "" {
				g.writeStatus(g.state, g.reasons)
			}
		case strings.HasPrefix(line, "systemctl is-active"):
			if g.state == "" {
				return execx.Result{Err: errors.New("inactive")}
			}
		}
		return execx.Result{}
	}
	return g
}

func (g *rig) writeStatus(state string, reasons []string) {
	_ = os.MkdirAll(filepath.Dir(g.r.StatusPath), 0o755)
	b, _ := json.Marshal(dohgw.Status{State: state, Reasons: reasons, UpdatedAt: time.Now().UTC()})
	_ = os.WriteFile(g.r.StatusPath, b, 0o644)
}

func (g *rig) decode(raw string) *Spec {
	g.t.Helper()
	s, err := g.r.Decode([]byte(raw))
	if err != nil {
		g.t.Fatal(err)
	}
	return s.(*Spec)
}

func (g *rig) converge(s *Spec) error {
	_, err := g.r.Converge(context.Background(), s, "", func(string, string) {})
	return err
}

func (g *rig) calls(prefix string) int {
	n := 0
	for _, c := range g.fake.Calls {
		if strings.HasPrefix(c.Name+" "+strings.Join(c.Args, " "), prefix) {
			n++
		}
	}
	return n
}

func TestTheRoleIsLockedInProductionBuilds(t *testing.T) {
	g := newRig(t)
	if Available {
		t.Fatal("the production lock must be closed by default")
	}
	if _, err := g.r.Decode([]byte(goodSpec)); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("an enabled gateway must be refused: %v", err)
	}
	// Removal is always allowed so a downgrade can clean up.
	if _, err := g.r.Decode([]byte(`{"enabled":false}`)); err != nil {
		t.Fatalf("a disabled spec must decode: %v", err)
	}
	b, _ := g.r.Status(context.Background(), nil, roles.Common{})
	if b.(statusBody).Available {
		t.Fatal("status says the gateway is available")
	}
}

func TestDecodeValidation(t *testing.T) {
	unlock(t)
	g := newRig(t)
	for name, tc := range map[string]struct{ spec, want string }{
		"unknown field":     {`{"tls_name":"dns-test.example.test","addresses":["192.0.2.53"],"upstream":"http://evil"}`, "unknown field"},
		"no name":           {`{"addresses":["192.0.2.53"]}`, "tls_name"},
		"ip as name":        {`{"tls_name":"192.0.2.1","addresses":["192.0.2.53"]}`, "tls_name"},
		"no addresses":      {`{"tls_name":"dns-test.example.test"}`, "addresses"},
		"wildcard address":  {`{"tls_name":"dns-test.example.test","addresses":["0.0.0.0"]}`, "unicast"},
		"v6 wildcard":       {`{"tls_name":"dns-test.example.test","addresses":["::"]}`, "unicast"},
		"loopback address":  {`{"tls_name":"dns-test.example.test","addresses":["127.0.0.1"]}`, "unicast"},
		"duplicate address": {`{"tls_name":"dns-test.example.test","addresses":["192.0.2.53","192.0.2.53"]}`, "duplicated"},
		"admin on wildcard": {`{"tls_name":"dns-test.example.test","addresses":["192.0.2.53"],"web_bind":"0.0.0.0"}`, "loopback"},
		"admin on the vip":  {`{"tls_name":"dns-test.example.test","addresses":["192.0.2.53"],"web_bind":"192.0.2.53"}`, "loopback"},
		"admin port clash":  {`{"tls_name":"dns-test.example.test","addresses":["192.0.2.53"],"web_port":443}`, "admin_port_is_a_gateway_port"},
		"bad port":          {`{"tls_name":"dns-test.example.test","addresses":["192.0.2.53"],"port":70000}`, "port"},
		"quoted cert path":  {`{"tls_name":"dns-test.example.test","addresses":["192.0.2.53"],"cert_file":"/etc/x\"y.pem"}`, "credential path"},
		"relative key":      {`{"tls_name":"dns-test.example.test","addresses":["192.0.2.53"],"key_file":"key.pem"}`, "credential path"},
		"bad probe id":      {`{"tls_name":"dns-test.example.test","addresses":["192.0.2.53"],"probe_client_id":"Bad_ID!"}`, "probe_client_id"},
		"path probe id":     {`{"tls_name":"dns-test.example.test","addresses":["192.0.2.53"],"probe_client_id":"a/../b"}`, "probe_client_id"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := g.r.Decode([]byte(tc.spec)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	s := g.decode(goodSpec)
	if s.Port != 443 || s.WebBind != "127.0.0.1" || s.CertFile != g.r.liveCert() || s.KeyFile != g.r.liveKey() || !strings.HasSuffix(s.CertFile, "/certs/live/fullchain.pem") {
		t.Fatalf("defaults: %+v", s)
	}
}

func TestConvergeWritesCheckedConfigAndAHardenedUnitAndWaitsForReady(t *testing.T) {
	unlock(t)
	g := newRig(t)
	s := g.decode(goodSpec)
	if err := g.converge(s); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(g.r.confPath())
	if err != nil {
		t.Fatal(err)
	}
	p, err := dohgw.ParseConfig(raw)
	if err != nil {
		t.Fatalf("the written configuration is not valid for the gateway: %v", err)
	}
	if len(p.ListenAddrs) != 4 {
		t.Fatalf("listen addresses: %v", p.ListenAddrs)
	}
	for _, l := range p.ListenAddrs {
		if l.Addr().IsUnspecified() {
			t.Fatal("a wildcard listener")
		}
	}
	if !strings.Contains(string(raw), `"control_socket": "`+ControlSocket+`"`) || p.ControlSocket != ControlSocket {
		t.Fatalf("the gateway has no control socket for certificate pushes:\n%s", raw)
	}
	if !strings.Contains(string(raw), `"http://127.0.0.1:3000"`) {
		t.Fatalf("upstream:\n%s", raw)
	}
	unit, _ := os.ReadFile(g.r.UnitPath)
	for _, want := range []string{"DynamicUser=yes", "NoNewPrivileges=yes", "ProtectSystem=strict", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
		"AmbientCapabilities=CAP_NET_BIND_SERVICE", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "MemoryDenyWriteExecute=yes",
		"LoadCredential=fullchain.pem:" + DefaultStoreDir + "/live/fullchain.pem", "LoadCredential=privkey.pem:" + DefaultStoreDir + "/live/privkey.pem",
		"doh-gateway run --config /etc/adguard-admin-doh-gateway/config.json", "SystemCallFilter=@system-service", "MemoryMax="} {
		if !strings.Contains(string(unit), want) {
			t.Fatalf("the unit lacks %q:\n%s", want, unit)
		}
	}
	if strings.Contains(string(unit), "User=root") || strings.Contains(string(unit), "AF_PACKET") {
		t.Fatal("the unit is not restricted")
	}
	// order: check first, then enable and restart.
	var order []string
	for _, c := range g.fake.Calls {
		order = append(order, c.Name+" "+strings.Join(c.Args, " "))
	}
	joined := strings.Join(order, "\n")
	if !(strings.Index(joined, "doh-gateway check") < strings.Index(joined, "systemctl restart")) {
		t.Fatalf("the candidate was not checked before the restart:\n%s", joined)
	}
	if _, err := os.Stat(filepath.Join(g.r.ConfigDir, "config.json.new")); err == nil {
		t.Fatal("the candidate file was left behind")
	}
}

func TestAnInvalidCandidateChangesNothingAndNeverRestarts(t *testing.T) {
	unlock(t)
	g := newRig(t)
	s := g.decode(goodSpec)
	if err := g.converge(s); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(g.r.confPath())
	restarts := g.calls("systemctl restart")
	g.checkOK = false
	s2 := g.decode(strings.Replace(goodSpec, "dns-test.example.test", "other.example.test", 1))
	err := g.converge(s2)
	if err == nil || !strings.Contains(err.Error(), "nothing changed") || strings.Contains(err.Error(), "more") {
		t.Fatalf("%v", err)
	}
	if after, _ := os.ReadFile(g.r.confPath()); string(after) != string(before) {
		t.Fatal("the live configuration changed although the candidate failed its check")
	}
	if g.calls("systemctl restart") != restarts {
		t.Fatal("the gateway was restarted for a rejected candidate")
	}
}

func TestAGatewayThatIsNotReadyIsRolledBackToTheLastKnownGood(t *testing.T) {
	unlock(t)
	g := newRig(t)
	good := g.decode(goodSpec)
	if err := g.converge(good); err != nil {
		t.Fatal(err)
	}
	goodConf, _ := os.ReadFile(g.r.confPath())
	// The new configuration starts but never becomes ready (for example the exposure guard fails);
	// the restored one is ready again.
	next := g.decode(strings.Replace(goodSpec, `"192.0.2.11",`, "", 1))
	nextConf, _ := g.r.config(next)
	restarts := 0
	handler := g.fake.Handler
	g.fake.Handler = func(name string, args []string) execx.Result {
		if name == "systemctl" && len(args) > 0 && args[0] == "restart" {
			restarts++
			cur, _ := os.ReadFile(g.r.confPath())
			if string(cur) == string(nextConf) {
				g.writeStatus("not_ready", []string{"exposure"})
				return execx.Result{}
			}
			g.writeStatus("ready", nil)
			return execx.Result{}
		}
		return handler(name, args)
	}
	err := g.converge(next)
	if err == nil || !strings.Contains(err.Error(), "exposure") || !strings.Contains(err.Error(), "last known good configuration was restored") {
		t.Fatalf("%v", err)
	}
	if cur, _ := os.ReadFile(g.r.confPath()); string(cur) != string(goodConf) {
		t.Fatal("the last known good configuration was not restored")
	}
	if restarts != 2 {
		t.Fatalf("restarts = %d, want 2 (the failed one and the restore)", restarts)
	}
}

func TestAFirstGatewayThatFailsIsRemovedNotLeftHalfConfigured(t *testing.T) {
	unlock(t)
	g := newRig(t)
	g.state = "not_ready"
	g.reasons = []string{"forwarding"}
	err := g.converge(g.decode(goodSpec))
	if err == nil || !strings.Contains(err.Error(), "forwarding") || !strings.Contains(err.Error(), "removed") {
		t.Fatalf("%v", err)
	}
	for _, p := range []string{g.r.confPath(), g.r.UnitPath, g.r.lkgPath()} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s was left behind", p)
		}
	}
	if g.calls("systemctl disable --now") == 0 {
		t.Fatal("the failed unit was not stopped")
	}
}

func TestAStaleReadyStatusNeverCountsAsReady(t *testing.T) {
	unlock(t)
	g := newRig(t)
	// A previous run left "ready" behind; the new start never writes anything.
	g.writeStatus("ready", nil)
	old := time.Now().Add(-time.Hour)
	_ = os.Chtimes(g.r.StatusPath, old, old)
	raw, _ := json.Marshal(dohgw.Status{State: "ready", UpdatedAt: old.UTC()})
	_ = os.WriteFile(g.r.StatusPath, raw, 0o644)
	g.state = "" // the unit starts but the gateway never reports
	g.fake.Handler = func(name string, args []string) execx.Result { return execx.Result{} }
	err := g.converge(g.decode(goodSpec))
	if err == nil || !strings.Contains(err.Error(), "did not become ready") {
		t.Fatalf("a stale ready status was accepted: %v", err)
	}
}

func TestAFailedRestartIsRolledBack(t *testing.T) {
	unlock(t)
	g := newRig(t)
	g.startOK = false
	err := g.converge(g.decode(goodSpec))
	if err == nil || !strings.Contains(err.Error(), "systemctl restart") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(g.r.UnitPath); err == nil {
		t.Fatal("a unit that never started was left installed")
	}
}

func TestConvergeIsIdempotentAndDisablingRemovesEverything(t *testing.T) {
	unlock(t)
	g := newRig(t)
	s := g.decode(goodSpec)
	if err := g.converge(s); err != nil {
		t.Fatal(err)
	}
	restarts := g.calls("systemctl restart")
	if err := g.converge(s); err != nil {
		t.Fatal(err)
	}
	if g.calls("systemctl restart") != restarts {
		t.Fatal("an unchanged spec restarted the gateway")
	}
	if err := g.converge(&Spec{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{g.r.confPath(), g.r.UnitPath, g.r.StatusPath} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s survived disabling", p)
		}
	}
}

func TestStatusReportsReadinessOnlyWhenTheUnitIsActiveAndTheGatewayIsReady(t *testing.T) {
	unlock(t)
	g := newRig(t)
	if err := g.converge(g.decode(goodSpec)); err != nil {
		t.Fatal(err)
	}
	b, _ := g.r.Status(context.Background(), nil, roles.Common{})
	if !b.(statusBody).Ready {
		t.Fatalf("%+v", b)
	}
	g.writeStatus("not_ready", []string{"certificate"})
	b, _ = g.r.Status(context.Background(), nil, roles.Common{})
	if sb := b.(statusBody); sb.Ready || len(sb.Reasons) != 1 || sb.Reasons[0] != "certificate" {
		t.Fatalf("%+v", sb)
	}
}

func TestTheProbeClientIDReachesTheGatewayConfigurationAndIsOptional(t *testing.T) {
	unlock(t)
	g := newRig(t)
	plain := g.decode(goodSpec)
	conf, err := g.r.config(plain)
	if err != nil || strings.Contains(string(conf), "probe_client_id") {
		t.Fatalf("an unset id must leave the configuration byte-identical to before: %v %s", err, conf)
	}
	id := g.decode(strings.Replace(goodSpec, "{", `{"probe_client_id":"aa-health-probe",`, 1))
	conf, err = g.r.config(id)
	if err != nil || !strings.Contains(string(conf), `"probe_client_id": "aa-health-probe"`) {
		t.Fatalf("%v %s", err, conf)
	}
	if g.r.Fingerprint(context.Background(), plain) == g.r.Fingerprint(context.Background(), id) {
		t.Fatal("a held failure must be tried again when the identity changes")
	}
}
