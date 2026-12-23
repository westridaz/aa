package unbounddot

import (
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/certstore"
)

// R6.4.3: a certificate the manager delivered is the public one. Its key is never copied where Unbound can read it.
// R6.4.4 (modified historical assertion): the role no longer reads that store at all, so the refusal now says the host has no certificate of
// its own; before, it named the public certificate. What must not happen (a copy, a drop-in) is asserted unchanged.
func TestTheManagedPublicCertificateIsNeverCopiedForUnbound(t *testing.T) {
	r := newRig(t)
	r.grant("dot", 29*24*time.Hour)
	cert, key := r.ca.issue(t, []string{dotName}, r.now.Add(60*24*time.Hour))
	info, err := certstore.Structural(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&certstore.Store{Dir: r.dirs.Certs()}).PromoteManaged(cert, key, info); err != nil {
		t.Fatal(err)
	}
	if _, err := r.converge(r.spec()); err == nil || !strings.Contains(err.Error(), "no DoT certificate of its own") {
		t.Fatalf("got %v", err)
	}
	if r.exists(CertDir+"/gen-"+info.Fingerprint[:12]) || r.exists(DropIn) {
		t.Fatal("something was installed")
	}
}
