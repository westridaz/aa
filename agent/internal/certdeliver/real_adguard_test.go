//go:build realadguard

package certdeliver

// R6.4.3 against REAL AdGuard Home (both pinned releases): does it serve what was delivered, over IPv4 and IPv6, after the store's live link
// was switched? R5 left that question open. The certificates are synthetic; the instance has its own directory and loopback ports.

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/aghreal"
	"adguard-admin/agent/internal/dnsprobe"
)

func TestRealAdGuardHomeServesADeliveredCertificate(t *testing.T) {
	for _, f := range []struct {
		name, env string
		schema    int
	}{{"current", "AGH_BIN_CURRENT", 35}, {"legacy", "AGH_BIN_LEGACY", 33}} {
		t.Run(f.name, func(t *testing.T) {
			r := newRig(t)
			r.noSvc = true
			p1, _, _ := issue(r.inter, 60)
			if st := r.deliver(r.request(p1, 1)); st.Phase != PhaseStored {
				t.Fatalf("%+v", st)
			}
			st := r.e.Store
			i := aghreal.New(t, aghreal.Binary(t, f.env), f.schema, "")
			extra := fmt.Sprintf("tls:\n  enabled: true\n  server_name: %s\n  port_dns_over_tls: %d\n  port_dns_over_quic: 0\n  certificate_path: %s\n  private_key_path: %s\n",
				tlsName, i.DoTPort, st.LiveCertPath(), st.LiveKeyPath())
			raw := strings.Replace(string(i.Read()), "tls:\n", extra, 1)
			raw = strings.Replace(raw, "  bind_hosts:\n    - 127.0.0.1\n", "  bind_hosts:\n    - 127.0.0.1\n    - \"::1\"\n", 1)
			raw = strings.ReplaceAll(raw, "127.0.0.1:9\n", stubUpstream(t)+"\n") // a resolver that answers, so every probe gets a quick, real answer
			if err := os.WriteFile(i.YAML, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := i.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := i.Wait(context.Background()); err != nil {
				t.Fatal(err)
			}
			r.e.Plain, r.e.Poll = nil, 250*time.Millisecond
			r.extra = []Target{{dnsprobe.DoT, "ipv4", fmt.Sprintf("127.0.0.1:%d", i.DoTPort), tlsName}, {dnsprobe.DoT, "ipv6", fmt.Sprintf("[::1]:%d", i.DoTPort), tlsName},
				{"dns", "ipv4", fmt.Sprintf("127.0.0.1:%d", i.DNSPort), ""}}
			all := func(s Status) bool {
				return served(s, "dot", "ipv4") == "served" && served(s, "dot", "ipv6") == "served" && served(s, "dns", "ipv4") == "answers"
			}
			req := func(p pair, gen int) Request { q := r.request(p, gen); q.VerifySeconds = 30; return q }

			// the certificate it started with is recognised as served
			r.e.Reload = i.Reload
			if s := r.deliver(req(p1, 1)); s.Phase != PhaseVerified || !all(s) {
				t.Fatalf("start: %+v", s)
			}
			// a renewal
			p2, leaf, k := issue(r.inter, 90)
			if s := r.deliver(req(p2, 2)); s.Phase != PhaseVerified || !all(s) {
				t.Fatalf("renewal: %+v", s)
			}
			// the same leaf with a re-issued intermediate
			if s := r.deliver(req(assemble(leaf, k, makeCA(r.root, r.inter.key, "synthetic intermediate")), 3)); s.Phase != PhaseVerified || !all(s) {
				t.Fatalf("chain: %+v", s)
			}
			// an approved return to the first one
			back := req(p1, 1)
			back.AllowOlder = true
			if s := r.deliver(back); s.Phase != PhaseVerified || !all(s) {
				t.Fatalf("rollback: %+v", s)
			}
			// Without the signal the switched link goes unnoticed. This is the reason for the signal, kept as a measurement: if a later
			// AdGuard Home notices by itself, this line says so and the signal becomes redundant, not wrong.
			r.e.Reload = nil
			p4, _, _ := issue(r.inter, 120)
			q := req(p4, 4)
			q.VerifySeconds = 8
			s := r.deliver(q)
			t.Logf("MEASURED %s: without a reload signal the delivery ended as %s (%s), return proven: %v", f.name, s.Phase, served(s, "dot", "ipv4"), s.RollbackProven != nil && *s.RollbackProven)
			if s.Phase != PhaseVerified && (s.Phase != PhaseRolledBack || !*s.RollbackProven || !all(Status{Checks: mustLook(r)})) {
				t.Fatalf("%+v", s)
			}
			if !i.Running() || i.Starts != 1 {
				t.Fatal("AdGuard Home was restarted or died")
			}
			if b, _ := os.ReadFile(filepath.Join(i.Dir, "agh.log")); strings.Contains(string(b), "PRIVATE KEY") {
				t.Fatal("key material in the AdGuard Home log")
			}
		})
	}
}

func stubUpstream(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if n > 12 {
				b[2], b[3] = b[2]|0x80, 0x80 // the question back as an empty NOERROR answer
				_, _ = pc.WriteTo(b[:n], from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func mustLook(r *rig) []Check {
	g, err := r.e.Store.Live()
	if err != nil {
		r.t.Fatal(err)
	}
	c, _ := r.e.look(r.e.targets(), g.Info.Fingerprint, g.Info.ChainFP, map[string]bool{}, false)
	return c
}
