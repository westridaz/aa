package unbounddot

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/certstore"
)

// R6.4.4: whatever is in the public certificate's store, by either route (the receiver or the manager), the role neither uses nor copies it.
func TestThePublicStoreIsNeverASourceForUnbound(t *testing.T) {
	r := newRig(t)
	r.role.Env.Roots = nil // production: this host's own CA only
	r.grant("dot", 29*24*time.Hour)
	wildCert, wildKey := r.ca.issue(t, []string{dotName}, r.now.Add(90*24*time.Hour))
	info, _ := certstore.Structural(wildCert, wildKey)
	if _, err := (&certstore.Store{Dir: r.dirs.Certs()}).Promote(wildCert, wildKey, info); err != nil {
		t.Fatal(err)
	}
	if _, err := r.converge(r.spec()); err == nil || r.exists(DropIn) {
		t.Fatalf("the receiver's certificate was used: %v", err)
	}
	own := r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
	if _, err := r.converge(r.spec()); err != nil {
		t.Fatal(err)
	}
	if st := r.status(); st.Cert == nil || st.Cert.Fingerprint != own || st.Identity.Fingerprint != own || st.Identity.Name != dotName {
		t.Fatalf("%+v", st)
	}
	_ = filepath.Walk(filepath.Join(r.root, "etc"), func(p string, fi os.FileInfo, _ error) error {
		if fi != nil && fi.Mode().IsRegular() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, wildKey) {
				t.Fatalf("the public key is in %s", p)
			}
		}
		return nil
	})
}

// A copy an R6.3 agent made of the public certificate is withdrawn and deleted, also as the "last known good", before anything else.
func TestAnOldWildcardCopyIsWithdrawnAndDeleted(t *testing.T) {
	for _, haveOwn := range []bool{false, true} {
		r := newRig(t)
		r.role.Env.Roots = nil
		r.grant("dot", 29*24*time.Hour)
		public := newCA(t)
		public.cert.PermittedDNSDomains, public.cert.PermittedDNSDomainsCritical = nil, false
		public = reissue(t, public)
		cert, key := public.issue(t, []string{"*.dot.test"}, r.now.Add(90*24*time.Hour))
		info, err := certstore.Structural(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		dir := CertDir + "/gen-" + info.Fingerprint[:12]
		if err := writeGen(filepath.Join(r.root, dir), cert, key, 4242, r.role.Env); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(r.root, ConfDir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.root, DropIn), []byte(Generate(dir, []string{"127.0.0.1"})), 0o644); err != nil {
			t.Fatal(err)
		}
		r.listening = true
		if haveOwn {
			r.promote([]string{dotName}, r.now.Add(60*24*time.Hour))
		}
		_, err = r.converge(r.spec())
		if (err == nil) != haveOwn {
			t.Fatalf("own %v: %v", haveOwn, err)
		}
		if r.exists(dir) || r.exists(DropIn) != haveOwn {
			t.Fatalf("own %v: the old copy is still there", haveOwn)
		}
	}
}

func TestResolutionFollowsAdGuardHomesOwnView(t *testing.T) {
	r := newRig(t)
	view := AdGuardView{Root: "/proc/42/root", HostsFirst: true}
	var verr error
	r.role.Env.AdGuard = func(context.Context) (AdGuardView, error) { return view, verr }
	own := filepath.Join(r.root, "proc/42/root/etc/hosts")
	if err := os.MkdirAll(filepath.Dir(own), 0o755); err != nil {
		t.Fatal(err)
	}
	ask := func(hosts string, boot map[string][]string, list ...string) ResolveResult {
		r.resolver("127.0.0.1 "+dotName+"\n", boot) // the host's own file, which is not the one that counts
		if err := os.WriteFile(own, []byte(hosts), 0o644); err != nil {
			t.Fatal(err)
		}
		return r.role.Resolve(context.Background(), ResolveRequest{Name: dotName, Bootstrap: list})
	}
	good := "127.0.0.1 " + dotName + "\n"
	if got := ask(good, nil, "9.9.9.9"); !got.OK || !got.HostsFirst {
		t.Fatalf("a private name a bootstrap server does not know was refused: %+v", got)
	}
	if got := ask(good, nil); !got.OK {
		t.Fatalf("%+v", got)
	}
	if got := ask(good, map[string][]string{"9.9.9.9:53": {"203.0.113.5"}}, "9.9.9.9"); got.OK {
		t.Fatal("a public address for the name was accepted")
	}
	if got := ask("", nil, "9.9.9.9"); got.OK {
		t.Fatal("the name is only in the host's file, not in AdGuard Home's")
	}
	if got := ask("::1 "+dotName+"\n"+good, nil, "9.9.9.9"); got.OK || !strings.Contains(strings.Join(got.Reasons, " "), "does not listen") {
		t.Fatalf("an address without a listener was accepted: %+v", got)
	}
	if got := ask("127.0.0.53 "+dotName+"\n", nil, "9.9.9.9"); got.OK {
		t.Fatal("another loopback address was accepted")
	}
	view.HostsFirst = false
	if got := ask(good, nil, "9.9.9.9"); got.OK {
		t.Fatal("AdGuard Home does not use its hosts file, so the bootstrap server decides")
	}
	verr = errors.New("runs in a container")
	if got := ask(good, map[string][]string{"9.9.9.9:53": {"127.0.0.1"}}, "9.9.9.9"); got.OK {
		t.Fatal("an unreadable environment was accepted")
	}
}
