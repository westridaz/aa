package unbound

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The realistic `ss -H -lntup` lines of a host that already runs AdGuard Home on port 53 next to the normal systemd-resolved stub.
// Neither may block a fresh Unbound (which uses 127.0.0.1 and ::1 port 5335), and neither may be touched.
const port53Host = `tcp LISTEN 0 4096 0.0.0.0:53 0.0.0.0:* users:(("AdGuardHome",pid=9,fd=7))
udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:(("AdGuardHome",pid=9,fd=8))
tcp LISTEN 0 4096 [::]:53 [::]:* users:(("AdGuardHome",pid=9,fd=9))
udp UNCONN 0 0 [::]:53 [::]:* users:(("AdGuardHome",pid=9,fd=10))
tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=5,fd=14))
udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=5,fd=13))
tcp LISTEN 0 4096 127.0.0.54:53 0.0.0.0:* users:(("systemd-resolve",pid=5,fd=16))
udp UNCONN 0 0 127.0.0.54:53 0.0.0.0:* users:(("systemd-resolve",pid=5,fd=15))
tcp LISTEN 0 4096 127.0.0.1:3000 0.0.0.0:* users:(("AdGuardHome",pid=9,fd=6))
`

func TestSystemdResolvedStubParses(t *testing.T) {
	ls := ParseSS([]byte(port53Host))
	if len(ls) != 9 {
		t.Fatalf("parsed %d listeners, want 9: %+v", len(ls), ls)
	}
	var stub, wild6 bool
	for _, l := range ls {
		if l.Addr == "127.0.0.53" && l.Port == 53 && l.Process == "systemd-resolve" {
			stub = true // the %lo scope is stripped
		}
		if l.Addr == "::" && l.Port == 53 {
			wild6 = true
		}
	}
	if !stub || !wild6 {
		t.Fatalf("the stub (%v) and the IPv6 wildcard (%v) must both be read: %+v", stub, wild6, ls)
	}
}

func TestExistingPortFiftyThreeListenersAreNotConflicts(t *testing.T) {
	withMatrix(t, supported())
	for name, others := range map[string]string{
		"AdGuard Home on port 53 and the resolved stub": port53Host,
		"AdGuard Home on port 53 only":                  strings.Split(port53Host, "tcp LISTEN 0 4096 127.0.0.53%lo")[0],
		"the resolved stub only":                        `udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=5,fd=13))` + "\n",
		"AdGuard Home on loopback port 53":              `tcp LISTEN 0 4096 127.0.0.1:53 0.0.0.0:* users:(("AdGuardHome",pid=9,fd=7))` + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			h, env := newHost(t)
			h.others = others
			f, err := env.Gather(context.Background(), 5335)
			if err != nil {
				t.Fatal(err)
			}
			if len(f.Conflicts) != 0 || len(f.Existing) != 0 {
				t.Fatalf("a listener on port 53 must not count as a conflict or an existing Unbound: %+v %+v", f.Conflicts, f.Existing)
			}
			for _, r := range Refusals(f, Settings{Threads: 2, MsgCacheMiB: 128, RRsetMiB: 256, IPv6: "auto", Port: 5335}) {
				if r.Code == "port_conflict" {
					t.Fatalf("refused for port 53: %+v", r)
				}
			}
			if len(f.Listeners) == 0 {
				t.Fatal("the bystander listeners must be recorded for the before and after comparison")
			}
		})
	}
}

func TestInstallBesideAdGuardHomeAndTheResolvedStub(t *testing.T) {
	withMatrix(t, supported())
	h, r, s := newRole(t)
	h.others = port53Host
	before, _ := os.ReadFile(filepath.Join(h.root, "etc/resolv.conf"))
	if _, err := converge(t, r, s); err != nil {
		t.Fatalf("installation beside AdGuard Home and the stub: %v", err)
	}
	rec, _ := LoadRecord(r.StateDir)
	if rec == nil || rec.Phase != PhaseReady {
		t.Fatalf("record: %+v", rec)
	}
	after, _ := os.ReadFile(filepath.Join(h.root, "etc/resolv.conf"))
	if string(before) != string(after) {
		t.Fatal("resolv.conf changed")
	}
	h.mu.Lock()
	calls := append([]string(nil), h.calls...)
	h.mu.Unlock()
	for _, c := range calls {
		low := strings.ToLower(c)
		if strings.Contains(low, "adguardhome") {
			t.Errorf("the installation must not touch AdGuard Home: %q", c)
		}
		if strings.Contains(low, "resolved") {
			for _, verb := range []string{" stop", " start", " restart", " reload", " disable", " enable", " mask", " kill"} {
				if strings.Contains(low, verb) {
					t.Errorf("the installation must only read systemd-resolved, never change it: %q", c)
				}
			}
		}
	}
	// the other listeners are exactly as before
	ls, _ := r.Env.listeners(context.Background())
	n := 0
	for _, l := range ls {
		if l.Port == 53 && l.Process != "unbound" {
			n++
		}
	}
	if n != 8 {
		t.Fatalf("expected the 8 port-53 listeners to remain, found %d", n)
	}
}

func TestOnlyLoopbackFiveThreeThreeFiveStillRefuses(t *testing.T) {
	withMatrix(t, supported())
	h, env := newHost(t)
	h.others = port53Host + `tcp LISTEN 0 4096 127.0.0.1:5335 0.0.0.0:* users:(("something",pid=3,fd=3))` + "\n"
	f, _ := env.Gather(context.Background(), 5335)
	found := false
	for _, r := range Refusals(f, Settings{Threads: 2, MsgCacheMiB: 128, RRsetMiB: 256, IPv6: "auto", Port: 5335}) {
		found = found || r.Code == "port_conflict"
	}
	if !found {
		t.Fatal("a foreign listener on 127.0.0.1:5335 must still be refused beside port 53 listeners")
	}
}
