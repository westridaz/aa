package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/mgmtcert/mgmtcerttest"
)

// R6.2.6: the management identity flow over the REAL control-plane API (mutual TLS, control-plane common name).
func TestManagementIdentityRequestAndInstallOverTheControlPlaneAPI(t *testing.T) {
	f := newFixture(t, nil)
	c := f.good(t)
	call := func(method, path, body string) (int, []byte) {
		req, _ := http.NewRequest(method, f.srv.URL+path, bytes.NewBufferString(body))
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	if code, _ := call("POST", "/v1/admin-access/csr", `{"purpose":"nonsense"}`); code != 400 {
		t.Fatalf("unknown purpose: %d", code)
	}
	code, raw := call("POST", "/v1/admin-access/csr", `{"purpose":"server"}`)
	if code != 200 || strings.Contains(string(raw), "PRIVATE") {
		t.Fatalf("csr: %d %s", code, raw)
	}
	var out map[string]string
	_ = json.Unmarshal(raw, &out)
	blk, _ := pem.Decode([]byte(out["csr_pem"]))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ca := mgmtcerttest.NewCA(t, "management ca")
	cert := ca.Issue(t, csr.PublicKey.(*ecdsaPub), false, []string{"192.0.2.10", "2001:db8::10"}, nil, nil, time.Now().Add(-time.Minute), time.Now().Add(30*24*time.Hour))
	body, _ := json.Marshal(map[string]string{"cert_pem": string(cert), "ca_pem": string(ca.PEM)})
	code, raw = call("PUT", "/v1/admin-access/certs/server", string(body))
	if code != 200 || strings.Contains(string(raw), "PRIVATE") || !strings.Contains(string(raw), "2001:db8::10") {
		t.Fatalf("install: %d %s", code, raw)
	}
	// the same certificate for another purpose is refused (a server certificate is not a hop identity)
	if code, _ = call("PUT", "/v1/admin-access/certs/hop-client", string(body)); code != 422 {
		t.Fatalf("a certificate must not install for a purpose it does not suit: %d", code)
	}
	if code, _ = call("DELETE", "/v1/admin-access/certs/server", ""); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	// an agent's own serverAuth certificate (another managed host) cannot use these routes at all
	other := f.client(t, "other-agent", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if resp, err := other.Post(f.srv.URL+"/v1/admin-access/csr", "application/json", strings.NewReader(`{"purpose":"server"}`)); err == nil && resp.StatusCode == 200 {
		t.Fatal("only the control plane may request management identities")
	}
}

type ecdsaPub = ecdsa.PublicKey
