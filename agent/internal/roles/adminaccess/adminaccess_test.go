package adminaccess

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/adminaccess"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/roles"
)

func free(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func upstream(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "AdGuard Home") }))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// lanIP is a real non-loopback address of this host, so the production address check runs unchanged.
func lanIP(t *testing.T) string {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil && !ipn.IP.IsLoopback() {
			return ipn.IP.String()
		}
	}
	t.Skip("no non-loopback IPv4 address on this host")
	return ""
}

func newStack(dirs config.Dirs) (*roles.Manager, *adminaccess.Server) {
	srv := adminaccess.New(nil)
	return roles.NewManager(dirs, log.New(io.Discard, "", 0), New(srv, "", 8443)), srv
}

func specJSON(bind string, port int, up, trusted string) []byte {
	b, _ := json.Marshal(map[string]any{"enabled": true, "listeners": []map[string]any{{
		"name": "lan", "kind": "direct", "bind": bind, "port": port, "scheme": "http", "trusted": []string{trusted}, "upstream": up}}})
	return b
}

func reach(host string, port int) error {
	c := &http.Client{Timeout: 2 * time.Second}
	r, err := c.Get(fmt.Sprintf("http://%s:%d/", host, port))
	if err != nil {
		return err
	}
	r.Body.Close()
	return nil
}

func TestDecodeRefusesWhatItMust(t *testing.T) {
	r := New(adminaccess.New(nil), "/store", 8443)
	for name, raw := range map[string]string{
		"loopback bind":       `{"enabled":true,"listeners":[{"name":"a","kind":"direct","bind":"127.0.0.1","port":9000,"scheme":"http","trusted":["10.0.0.0/8"],"upstream":"127.0.0.1:3000"}]}`,
		"agent port":          `{"enabled":true,"listeners":[{"name":"a","kind":"direct","bind":"10.0.1.175","port":8443,"scheme":"http","trusted":["10.0.0.0/8"],"upstream":"127.0.0.1:3000"}]}`,
		"caller names a cert": `{"enabled":true,"cert_file":"/etc/shadow","key_file":"/k","listeners":[{"name":"a","kind":"direct","bind":"10.0.1.175","port":9000,"scheme":"https","trusted":["10.0.0.0/8"],"upstream":"127.0.0.1:3000"}]}`,
		"unknown field":       `{"enabled":false,"public":true}`,
	} {
		if _, err := r.Decode([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := r.Decode([]byte(`{"enabled":true,"listeners":[{"name":"a","kind":"direct","bind":"10.0.1.175","port":9000,"scheme":"https","trusted":["10.0.0.0/8"],"upstream":"127.0.0.1:3000"}]}`)); err != nil {
		t.Fatalf("a valid https spec uses the agent's live certificate: %v", err)
	}
}

// Settings survive an agent restart: a new Manager and a new listener set load the persisted spec and listen again.
func TestSettingsSurviveAnAgentRestart(t *testing.T) {
	ip := lanIP(t)
	dirs := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	up := upstream(t)
	port := free(t)
	ctx := context.Background()

	m1, s1 := newStack(dirs)
	if _, err := m1.Put("admin_access", specJSON(ip, port, up, ip+"/32")); err != nil {
		t.Fatal(err)
	}
	m1.ConvergeNow(ctx, "admin_access")
	if err := reach(ip, port); err != nil {
		t.Fatalf("not listening after the first converge: %v", err)
	}
	s1.Close() // the agent process ends
	if err := reach(ip, port); err == nil {
		t.Fatal("the port should be closed while the agent is down")
	}

	m2, s2 := newStack(dirs)
	defer s2.Close()
	if err := m2.Load(); err != nil {
		t.Fatal(err)
	}
	m2.ConvergeNow(ctx, "admin_access")
	if err := reach(ip, port); err != nil {
		t.Fatalf("the persisted setting was not restored: %v", err)
	}
	st, _ := m2.Status(ctx, "admin_access")
	b, _ := json.Marshal(st)
	if !strings.Contains(string(b), `"state":"listening"`) || !strings.Contains(string(b), fmt.Sprintf("%s:%d", ip, port)) {
		t.Fatalf("status must show the real endpoint: %s", b)
	}
}

// A port that is taken is reported, the previous listener keeps working, and it recovers by itself once the port is free.
func TestListenerRecoversWhenThePortIsFreed(t *testing.T) {
	ip := lanIP(t)
	dirs := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	up := upstream(t)
	taken, _ := net.Listen("tcp4", ip+":0")
	port := taken.Addr().(*net.TCPAddr).Port
	m, s := newStack(dirs)
	defer s.Close()
	ctx := context.Background()
	if _, err := m.Put("admin_access", specJSON(ip, port, up, ip+"/32")); err != nil {
		t.Fatal(err)
	}
	m.ConvergeNow(ctx, "admin_access")
	if c := m.Common("admin_access"); c.State != "error" || !strings.Contains(c.Message, "cannot listen") {
		t.Fatalf("a busy port must be an error with its reason: %+v", c)
	}
	_ = taken.Close()
	m.ConvergeNow(ctx, "admin_access") // the 30 s loop does this by itself
	if err := reach(ip, port); err != nil {
		t.Fatalf("did not recover once the port was free: %v", err)
	}
	if c := m.Common("admin_access"); c.State == "error" {
		t.Fatalf("still in error: %+v", c)
	}
}

func TestDisablingRemovesTheListenerAndRejectedSpecChangesNothing(t *testing.T) {
	ip := lanIP(t)
	dirs := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	up := upstream(t)
	port := free(t)
	m, s := newStack(dirs)
	defer s.Close()
	ctx := context.Background()
	if _, err := m.Put("admin_access", specJSON(ip, port, up, ip+"/32")); err != nil {
		t.Fatal(err)
	}
	m.ConvergeNow(ctx, "admin_access")
	if _, err := m.Put("admin_access", specJSON(ip, port, up, "0.0.0.0/0")); err == nil {
		t.Fatal("an open-to-everyone network must be refused")
	}
	if err := reach(ip, port); err != nil {
		t.Fatalf("a rejected spec must leave the working listener alone: %v", err)
	}
	if _, err := m.Put("admin_access", []byte(`{"enabled":false}`)); err != nil {
		t.Fatal(err)
	}
	m.ConvergeNow(ctx, "admin_access")
	if err := reach(ip, port); err == nil {
		t.Fatal("disabled: the port must be closed")
	}
}

// The production address check: a backend never serves administration on an address of the loopback interface
// (where its VIPs live), whatever the spec says.
func TestProductionAddressCheckRefusesLoopbackAddresses(t *testing.T) {
	srv := adminaccess.New(nil) // production CheckAddr
	defer srv.Close()
	err := srv.Apply(&adminaccess.Spec{Enabled: true, Listeners: []adminaccess.Listener{{
		Name: "x", Kind: adminaccess.KindDirect, Bind: "127.0.0.1", Port: free(t), Scheme: "http", Trusted: []string{"127.0.0.0/8"}, Upstream: "127.0.0.1:3000"}}})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("loopback bind must be refused at apply time: %v", err)
	}
	err = srv.Apply(&adminaccess.Spec{Enabled: true, Listeners: []adminaccess.Listener{{
		Name: "y", Kind: adminaccess.KindDirect, Bind: "192.0.2.77", Port: free(t), Scheme: "http", Trusted: []string{"10.0.0.0/8"}, Upstream: "127.0.0.1:3000"}}})
	if err == nil || !strings.Contains(err.Error(), "not assigned to this host") {
		t.Fatalf("a direct listener must bind an address this host owns: %v", err)
	}
}

// A director that does not own the VIP right now still holds the listener (IP_FREEBIND), so a VRRP change needs
// no restart and no re-apply: the listener is already there when the address arrives.
func TestAVIPListenerBindsBeforeTheDirectorOwnsTheVIP(t *testing.T) {
	srv := adminaccess.New(nil) // production listen function and address check
	defer srv.Close()
	err := srv.Apply(&adminaccess.Spec{Enabled: true, Listeners: []adminaccess.Listener{{
		Name: "vip-v4", Kind: adminaccess.KindVIP, Bind: "198.51.100.77", Port: free(t), Scheme: "http",
		Trusted: []string{"10.0.0.0/8"}, Upstream: "192.0.2.20:8098", UpstreamSource: "192.0.2.10"}}})
	if err != nil {
		t.Fatalf("a vip listener must bind an address this host does not own yet: %v", err)
	}
	st := srv.Status(context.Background())
	if len(st) != 1 || st[0].State != "listening" {
		t.Fatalf("%+v", st)
	}
}

type dnsRole struct{ converged int }

func (d *dnsRole) Name() string                                                 { return "dns" }
func (d *dnsRole) Decode(raw []byte) (any, error)                               { return map[string]any{}, nil }
func (d *dnsRole) Status(_ context.Context, _ any, c roles.Common) (any, error) { return c, nil }
func (d *dnsRole) Converge(context.Context, any, string, roles.Reporter) (roles.Outcome, error) {
	d.converged++
	return roles.Outcome{Enabled: true}, nil
}

// A management failure is confined to its own role: DNS keeps converging and stays ready.
func TestAManagementFailureDoesNotTouchTheOtherRoles(t *testing.T) {
	ip := lanIP(t)
	dirs := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	taken, _ := net.Listen("tcp4", ip+":0")
	defer taken.Close()
	port := taken.Addr().(*net.TCPAddr).Port
	srv := adminaccess.New(nil)
	defer srv.Close()
	dns := &dnsRole{}
	m := roles.NewManager(dirs, log.New(io.Discard, "", 0), New(srv, "", 8443), dns)
	ctx := context.Background()
	if _, err := m.Put("dns", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Put("admin_access", specJSON(ip, port, upstream(t), ip+"/32")); err != nil {
		t.Fatal(err)
	}
	m.ConvergeNow(ctx, "admin_access")
	m.ConvergeNow(ctx, "dns")
	if m.Common("admin_access").State != "error" {
		t.Fatal("the busy port should have failed the management role")
	}
	if c := m.Common("dns"); c.State != "ready" || dns.converged != 1 {
		t.Fatalf("DNS must be unaffected by a management failure: %+v", c)
	}
}
