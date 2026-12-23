package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/capabilities"
	"adguard-admin/agent/internal/certdeliver"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/roles/adguard"
	"adguard-admin/agent/internal/roles/dohgateway"
	"adguard-admin/agent/internal/roles/keepalived"
	"adguard-admin/agent/internal/services"
)

func deliveryRig(t *testing.T) (*roles.Manager, *execx.Fake, *certdeliver.Engine) {
	t.Helper()
	d := config.Dirs{Config: t.TempDir(), State: t.TempDir()}
	_ = os.MkdirAll(d.Desired(), 0o700)
	_ = os.MkdirAll(d.Status(), 0o700)
	fake := &execx.Fake{Handler: func(string, []string) execx.Result { return execx.Result{} }}
	host := services.Host{R: fake}
	m := roles.NewManager(d, log.New(io.Discard, "", 0), adguard.New(host), keepalived.NewWithDirs(host, d), dohgateway.New(host))
	e := newCertDelivery(context.Background(), d, &config.Agent{Address: "192.0.2.10"}, m, host, log.New(io.Discard, "", 0))
	return m, fake, e
}

func put(t *testing.T, m *roles.Manager, role, spec string) {
	t.Helper()
	if _, err := m.Put(role, []byte(spec)); err != nil {
		t.Fatalf("%s: %v", role, err)
	}
}

func grantDoT(t *testing.T) {
	t.Helper()
	s := &activation.Store{Path: filepath.Join(t.TempDir(), "activation.json")}
	if err := s.Replace([]activation.Grant{{Kind: "dot", Scope: activation.ScopeTest, ID: "TEST", Expires: time.Now().Add(time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	activation.Install(s)
	t.Cleanup(func() { activation.Install(&activation.Store{Path: filepath.Join(t.TempDir(), "none")}) })
}

// A production build holds no grant: nothing is accepted and the manager is not even told that delivery exists.
func TestWithoutAGrantDeliveryIsRefusedAndNotListed(t *testing.T) {
	activation.Install(&activation.Store{Path: filepath.Join(t.TempDir(), "none")})
	_, _, e := deliveryRig(t)
	if _, ref := e.Submit(certdeliver.Request{}); ref == nil || ref.Reason != certdeliver.ReasonLocked {
		t.Fatalf("%+v", ref)
	}
	if slices.Contains(capabilities.Effective(), certdeliver.Capability) {
		t.Fatal("the capability is listed without a grant")
	}
	grantDoT(t)
	if !slices.Contains(capabilities.Effective(), certdeliver.Capability) {
		t.Fatal("the capability is not listed with a grant")
	}
	if _, ref := e.Submit(certdeliver.Request{}); ref == nil || ref.Reason != certdeliver.ReasonBadRequest {
		t.Fatalf("%+v", ref)
	}
}

func TestAnIPVSDirectorRefusesEveryDelivery(t *testing.T) {
	grantDoT(t)
	m, _, e := deliveryRig(t)
	vrrp := `{"enabled":true,"vip":"192.0.2.53/24","interface":"eth0","router_id":51,"priority":100,"auth_pass":"x","peers":[],"src_ip":"192.0.2.10","check_dns":"127.0.0.1:53"%s}`
	put(t, m, "keepalived", fmt.Sprintf(vrrp, ""))
	if _, ref := e.Submit(certdeliver.Request{}); ref == nil || ref.Reason != certdeliver.ReasonBadRequest {
		t.Fatalf("address failover without IPVS is not a director: %+v", ref)
	}
	put(t, m, "keepalived", fmt.Sprintf(vrrp, `,"ipvs":{"enabled":true,"vip":"192.0.2.53","algo":"wlc","ports":[53],"protocols":["udp","tcp"],"backends":[{"name":"b1","address":"192.0.2.21","port":53,"weight":1}]}`))
	if _, ref := e.Submit(certdeliver.Request{}); ref == nil || ref.Reason != certdeliver.ReasonDirector {
		t.Fatalf("%+v", ref)
	}
}

func TestTheTargetsAreTheHostsOwnRunningServices(t *testing.T) {
	m, _, _ := deliveryRig(t)
	if got := deliveryTargets(m, "192.0.2.10", nil); len(got) != 0 {
		t.Fatalf("no role, no target: %+v", got)
	}
	was, doh := adguard.EncryptedListenersAvailable, dohgateway.Available
	adguard.EncryptedListenersAvailable, dohgateway.Available = true, true
	defer func() { adguard.EncryptedListenersAvailable, dohgateway.Available = was, doh }()
	put(t, m, "adguard", `{"enabled":true,"install_method":"bare_metal","web_bind":"127.0.0.1","web_port":3000,"dns_bind":["0.0.0.0"],"dns_port":53,"admin_username":"a","admin_password":"b","network":"host","tls_listeners":{"server_name":"dns.test.invalid","store_dir":"/var/lib/adguard-admin-agent/certs","doq_port":853}}`)
	T := func(p, f, a, n string) certdeliver.Target {
		return certdeliver.Target{Protocol: p, Family: f, Addr: a, TLSName: n}
	}
	n := "dns.test.invalid"
	want := []certdeliver.Target{T("dot", "ipv4", "192.0.2.10:853", n), T("dot", "ipv6", "[2001:db8::10]:853", n), T("doq", "ipv4", "192.0.2.10:853", n), T("doq", "ipv6", "[2001:db8::10]:853", n), T("dns", "ipv4", "192.0.2.10:53", "")}
	if got := deliveryTargets(m, "192.0.2.10", []string{"2001:db8::10"}); !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	// no IPv6 on the host: still listed, with no address, so the report says "not present" instead of staying silent
	if got := deliveryTargets(m, "192.0.2.10", nil); got[1].Addr != "" || got[1].Family != "ipv6" {
		t.Fatalf("%+v", got)
	}
	put(t, m, "doh_gateway", `{"enabled":true,"tls_name":"dns.test.invalid","addresses":["192.0.2.10"],"port":443,"web_bind":"127.0.0.1","web_port":3000}`)
	got := deliveryTargets(m, "192.0.2.10", nil)
	if !slices.Contains(got, T("doh", "ipv4", "192.0.2.10:443", n)) || !slices.Contains(got, T("doh", "ipv6", "", "")) {
		t.Fatalf("%+v", got)
	}
}

// AdGuard Home is told to read its files again only when it serves from the store, and in the way its installation needs.
func TestTheReloadSignalGoesToTheManagedAdGuardHomeOnly(t *testing.T) {
	m, fake, e := deliveryRig(t)
	was := adguard.EncryptedListenersAvailable
	adguard.EncryptedListenersAvailable = true
	defer func() { adguard.EncryptedListenersAvailable = was }()
	base := `{"enabled":true,"install_method":"%s","web_bind":"127.0.0.1","web_port":3000,"dns_bind":["0.0.0.0"],"dns_port":53,"admin_username":"a","admin_password":"b","network":"host"%s}`
	listeners := `,"tls_listeners":{"server_name":"dns.test.invalid","store_dir":"/var/lib/adguard-admin-agent/certs"}`
	e.Reload()
	put(t, m, "adguard", fmt.Sprintf(base, "bare_metal", ""))
	e.Reload()
	if len(fake.Calls) != 0 {
		t.Fatalf("a signal without encrypted listeners: %+v", fake.Calls)
	}
	put(t, m, "adguard", fmt.Sprintf(base, "bare_metal", listeners))
	e.Reload()
	put(t, m, "adguard", fmt.Sprintf(base, "docker", listeners))
	e.Reload()
	if len(fake.Calls) != 2 || fake.Calls[0].Joined() != "systemctl kill --signal=HUP AdGuardHome" || fake.Calls[1].Joined() != "docker kill --signal=HUP adguardhome" {
		t.Fatalf("%+v", fake.Calls)
	}
}
