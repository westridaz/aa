package adminaccess

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/mgmtcert"
)

// R6.2.6 boundary: certificates produced by the MANAGER's real issuer (backend/app/mgmt_pki.py, run as a separate Python
// process) are requested by, installed in and served by the REAL agent code. Skipped unless MANAGER_BACKEND_DIR names the
// backend directory (the boundary job in .github/scripts/agent_decode_check.sh sets it).

type signer struct {
	t     *testing.T
	dir   string
	state string
}

func newSigner(t *testing.T) *signer {
	dir := os.Getenv("MANAGER_BACKEND_DIR")
	if dir == "" {
		t.Skip("MANAGER_BACKEND_DIR not set: the manager/agent certificate boundary is exercised by the boundary job")
	}
	return &signer{t: t, dir: dir, state: t.TempDir()}
}

func (s *signer) issue(st *mgmtcert.Store, p mgmtcert.Purpose, ips, uris []string) {
	s.t.Helper()
	csr, err := st.CSR(p)
	if err != nil {
		s.t.Fatal(err)
	}
	req, _ := json.Marshal(map[string]any{"purpose": string(p), "csr_pem": string(csr), "ips": ips, "uris": uris})
	cmd := exec.Command("python3", "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); sys.argv = ['x', sys.argv[2]]; from tests import mgmt_sign_cli; mgmt_sign_cli.main()", s.dir, s.state)
	cmd.Dir = s.dir
	cmd.Stdin = bytes.NewReader(req)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.Env = append(os.Environ(), "SECRET_KEY=boundary-test", "FERNET_KEY=", "DATABASE_URL=sqlite://")
	if err := cmd.Run(); err != nil {
		s.t.Fatalf("the manager's issuer refused: %v\n%s", err, errb.String())
	}
	var res struct {
		Cert string `json:"cert_pem"`
		CA   string `json:"ca_pem"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		s.t.Fatalf("%v: %s", err, out.String())
	}
	if _, err := st.Install(p, []byte(res.Cert), []byte(res.CA)); err != nil {
		s.t.Fatalf("the agent refused the manager's %s certificate: %v", p, err)
	}
}

func (s *signer) caPool(p mgmtcert.Purpose, st *mgmtcert.Store) *x509.CertPool {
	b, err := os.ReadFile(fmt.Sprintf("%s/%s/ca.pem", st.Dir, p))
	if err != nil {
		s.t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(b)
	return pool
}

func TestManagerIssuedCertificatesWorkEndToEndInTheRealAgent(t *testing.T) {
	sg := newSigner(t)
	for _, f := range families(t) {
		t.Run(f.name, func(t *testing.T) {
			sg.t = t
			up, hits := fakeAdGuard(t)
			dirSt, backSt := newStore(t), newStore(t)
			sg.issue(backSt, mgmtcert.HopServer, []string{f.ip}, []string{"aa-mgmt-hop://backend/21"})
			sg.issue(dirSt, mgmtcert.HopClient, nil, []string{"aa-mgmt-hop://zone/3/director/11"})
			sg.issue(dirSt, mgmtcert.Server, []string{f.ip}, nil)
			back, dir := secureServer(backSt), secureServer(dirSt)
			defer back.Close()
			defer dir.Close()
			hp, vp := freePort(t, f.network, f.ip), freePort(t, f.network, f.ip)
			if err := back.Apply(&Spec{Enabled: true, Listeners: []Listener{{Name: "hop", Kind: KindDirect, Bind: f.ip, Port: hp, Scheme: "https", Cert: CertHop,
				HopClients: []string{"aa-mgmt-hop://zone/3/director/11"}, Trusted: []string{loopbackNet(f.ip)}, Upstream: up}}}); err != nil {
				t.Fatal(err)
			}
			if err := dir.Apply(&Spec{Enabled: true, Listeners: []Listener{{Name: "vip", Kind: KindVIP, Bind: f.ip, Port: vp, Scheme: "https", Cert: CertManagement,
				Trusted: []string{loopbackNet(f.ip)}, Upstream: net.JoinHostPort(f.ip, fmt.Sprint(hp)), UpstreamScheme: "https", UpstreamTLSName: f.ip,
				UpstreamMTLS: true, UpstreamIdentity: "aa-mgmt-hop://backend/21"}}}); err != nil {
				t.Fatal(err)
			}
			pool := sg.caPool(mgmtcert.Server, dirSt)
			code, body, err := get(t, hostURL("https", f.ip, vp, "/login.html"), httpsClient(pool))
			if err != nil || code != 200 || !strings.Contains(body, "AdGuard Home") || *hits == 0 {
				t.Fatalf("the manager's certificates must serve end to end: %d %v", code, err)
			}
			if _, _, err := get(t, hostURL("https", f.ip, vp, "/"), httpsClient(sg.caPool(mgmtcert.HopServer, backSt))); err == nil {
				t.Fatal("the hop CA must not be a trust anchor for browser-facing identities")
			}
			// the manager refuses to name anything but what it is given: the certificate carries exactly those names
			in := dirSt.Info(mgmtcert.Server)
			if len(in.Names) != 1 || !in.Covers(f.ip) || in.State != "ok" || in.DaysLeft < 29 {
				t.Fatalf("%+v", in)
			}
			// purpose and key usage as issued: client auth only for the hop client, server auth only for the others
			for p, wantClient := range map[mgmtcert.Purpose]bool{mgmtcert.HopClient: true, mgmtcert.Server: false, mgmtcert.HopServer: false} {
				st := dirSt
				if p == mgmtcert.HopServer {
					st = backSt
				}
				b, _ := os.ReadFile(fmt.Sprintf("%s/%s/cert.pem", st.Dir, p))
				blk, _ := pem.Decode(b)
				c, _ := x509.ParseCertificate(blk.Bytes)
				if c.IsCA || c.NotAfter.Sub(time.Now()) > 31*24*time.Hour {
					t.Fatalf("%s: unexpected CA flag or lifetime", p)
				}
				hasClient, hasServer := false, false
				for _, e := range c.ExtKeyUsage {
					hasClient = hasClient || e == x509.ExtKeyUsageClientAuth
					hasServer = hasServer || e == x509.ExtKeyUsageServerAuth
				}
				if hasClient != wantClient || hasServer == wantClient {
					t.Fatalf("%s: wrong key usage %v", p, c.ExtKeyUsage)
				}
			}
		})
	}
}
