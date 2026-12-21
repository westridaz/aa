package unbounddisc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"adguard-admin/agent/internal/execx"
)

// fixture is a prepared host: a directory standing in for / and scripted command output. It reproduces the observed TEST-DNS
// (Ubuntu 26.04, Unbound 1.24.2 from the distribution package, loopback listeners 5335 and 8535, a private local CA).
type fixture struct {
	t       *testing.T
	root    string
	fake    *execx.Fake
	tlsPort int
	ca      *x509.Certificate
	caKey   *ecdsa.PrivateKey
	leaf    []byte // DER
	leafKey *ecdsa.PrivateKey
	// scripted answers
	opts      map[string][]string
	checkconf int // exit status of the full validation
	checkOut  string
	ssLines   func(plain, tlsPort int) string
	unitState string
	dpkgOut   string
	dpkgS     string
	control   string
	closeTLS  func()

	keepControl bool // zones tests: leave the adopted host's control channel on

	// R6.3 OR-1: what the running process answers to list_forwards / list_stubs. Until a test sets runtimeAnswers the control channel is
	// unreachable, which is how every earlier test behaves (a refusal).
	runtimeAnswers bool
	forwardsOut    string
	stubsOut       string
	asked          []string // every unbound-control argument that was run, in order
}

func newFixture(t *testing.T) *fixture {
	// The test host has no "unbound" account: give it the primary group of the test process, so a mode of 0640 on a file the test
	// created is readable by it exactly as root:unbound 0640 is on the real host.
	old := account
	account = func(name string) (string, []string, bool) { return "424242", []string{fmt.Sprint(os.Getgid())}, true }
	t.Cleanup(func() { account = old })
	f := &fixture{t: t, root: t.TempDir(), unitState: "ActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=4064\nActiveEnterTimestamp=Thu 2026-12-10 11:02:13 CET\nExecMainStartTimestamp=@" + fmt.Sprint(time.Now().Add(time.Hour).Unix()) + "\nFragmentPath=/usr/lib/systemd/system/unbound.service\nDropInPaths=\nUser=\n"}
	f.mk("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\nPRETTY_NAME=\"Ubuntu 26.04.1 LTS\"\n", 0o644)
	f.mkdir("/run/systemd/system")
	f.mk("/usr/sbin/unbound", "#!/bin/sh\n", 0o755)
	f.mk("/etc/unbound/unbound.conf", "include-toplevel: \"/etc/unbound/unbound.conf.d/*.conf\"\n", 0o644)
	f.mk("/etc/unbound/unbound.conf.d/fournine.conf", "server:\n  interface: 127.0.0.1@5335\n  # password: hunter2-do-not-leak\n  tls-service-key: /etc/unbound/certs/unbound.key\n", 0o644)
	f.mk("/etc/unbound/unbound.conf.d/root-auto-trust-anchor-file.conf", "server:\n    auto-trust-anchor-file: \"/var/lib/unbound/root.key\"\n", 0o644)
	f.mk("/etc/unbound/unbound.conf.d/remote-control.conf", "remote-control:\n  control-enable: yes\n  control-interface: /run/unbound.ctl\n", 0o644)
	f.mk("/var/lib/unbound/root.key", "; autotrust trust anchor file\n", 0o644)
	f.mk("/usr/share/dns/root.hints", ".\t3600000\tNS\ta.root-servers.net.\n", 0o644)
	f.mkdir("/etc/unbound/certs")
	f.certs()
	f.symlink("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf")
	f.dpkgOut = "unbound\t1:1.24.2-1ubuntu2.4\tii \ndns-root-data\t2025080400build1\tii \n"
	f.dpkgS = "unbound: /usr/sbin/unbound\n"
	f.control = "version: 1.24.2\nverbosity: 1\nthreads: 2\nmodules: 2 [ validator iterator ]\nuptime: 230543 seconds\noptions: reuseport control(namedpipe)\nunbound (pid 4064) is running...\n"
	f.opts = map[string][]string{
		"interface": {"127.0.0.1@5335", "127.0.0.1@8535", "::1@5335", "::1@8535"}, "port": {"5335"}, "tls-port": {"8535"},
		"do-ip4": {"yes"}, "do-ip6": {"yes"}, "do-udp": {"yes"}, "do-tcp": {"yes"},
		"access-control": {"::1/128 allow", "127.0.0.0/8 allow"}, "num-threads": {"2"},
		"msg-cache-size": {"134217728"}, "rrset-cache-size": {"268435456"}, "prefetch": {"yes"}, "prefetch-key": {"yes"},
		"cache-min-ttl": {"0"}, "cache-max-ttl": {"86400"}, "serve-expired": {"yes"}, "qname-minimisation": {"yes"},
		"auto-trust-anchor-file": {"/var/lib/unbound/root.key"}, "root-hints": {"/usr/share/dns/root.hints"},
		"tls-service-pem": {"/etc/unbound/certs/unbound.crt"}, "tls-service-key": {"/etc/unbound/certs/unbound.key"},
		"so-reuseport": {"yes"}, "username": {"unbound"}, "control-enable": {"yes"}, "control-interface": {"/run/unbound.ctl"},
	}
	f.ssLines = func(plain, tlsPort int) string {
		var b strings.Builder
		for _, a := range []string{"127.0.0.1", "[::1]"} {
			for i := 0; i < 2; i++ { // two workers, so-reuseport
				fmt.Fprintf(&b, "udp UNCONN 0 0 %s:%d 0.0.0.0:* users:((\"unbound\",pid=4064,fd=%d))\n", a, plain, 3+i)
				fmt.Fprintf(&b, "tcp LISTEN 0 256 %s:%d 0.0.0.0:* users:((\"unbound\",pid=4064,fd=%d))\n", a, plain, 8+i)
				fmt.Fprintf(&b, "tcp LISTEN 0 256 %s:%d 0.0.0.0:* users:((\"unbound\",pid=4064,fd=%d))\n", a, tlsPort, 12+i)
			}
		}
		b.WriteString("udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=900,fd=13))\n")
		return b.String()
	}
	f.fake = &execx.Fake{Handler: f.handle}
	return f
}

func (f *fixture) p(p string) string { return filepath.Join(f.root, p) }

func (f *fixture) mk(path, content string, mode os.FileMode) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(f.p(path)), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.p(path), []byte(content), mode); err != nil {
		f.t.Fatal(err)
	}
	_ = os.Chmod(f.p(path), mode)
}

func (f *fixture) mkdir(path string) {
	if err := os.MkdirAll(f.p(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) symlink(target, link string) {
	if err := os.MkdirAll(filepath.Dir(f.p(link)), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(target, f.p(link)); err != nil {
		f.t.Fatal(err)
	}
}

// certs writes a private local CA, a leaf for CN=localhost with IP SANs 127.0.0.1 and ::1, and the key as a FIFO: a FIFO can be
// stat()ed but any attempt to open it for reading blocks, so a test that finishes proves the key was never opened.
func (f *fixture) certs() {
	t := f.t
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "FourNine Unbound Local CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	f.ca, f.caKey = ca, caKey
	f.mk("/etc/unbound/certs/local-ca.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), 0o600)
	f.mk("/etc/unbound/certs/local-ca.key", "-----BEGIN PRIVATE KEY-----\nTOP-SECRET-CA-KEY\n-----END PRIVATE KEY-----\n", 0o600)
	f.issueLeaf("localhost", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, time.Now().AddDate(1, 0, 0))
	if err := syscall.Mkfifo(f.p("/etc/unbound/certs/unbound.key"), 0o640); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) issueLeaf(cn string, dns []string, ips []net.IP, notAfter time.Time) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, DNSNames: dns, IPAddresses: ips,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, f.ca, &key.PublicKey, f.caKey)
	if err != nil {
		f.t.Fatal(err)
	}
	f.leaf, f.leafKey = der, key
	f.mk("/etc/unbound/certs/unbound.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), 0o644)
}

// serveTLS starts a real TLS listener on 127.0.0.1 with the fixture's leaf and returns its port.
func (f *fixture) serveTLS() int {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{f.leaf}, PrivateKey: f.leafKey}}})
	if err != nil {
		f.t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	f.t.Cleanup(func() { ln.Close() })
	f.tlsPort = ln.Addr().(*net.TCPAddr).Port
	return f.tlsPort
}

func (f *fixture) handle(name string, args []string) execx.Result {
	switch name {
	case "dpkg-query":
		return execx.Result{Stdout: f.dpkgOut}
	case "dpkg":
		if f.dpkgS == "" {
			return execx.Result{Err: fmt.Errorf("no path found")}
		}
		return execx.Result{Stdout: f.dpkgS}
	case "systemctl":
		if len(args) > 1 && strings.HasPrefix(args[1], "systemd-resolved") {
			return execx.Result{Stdout: "ActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=900\nActiveEnterTimestamp=\nFragmentPath=/usr/lib/systemd/system/systemd-resolved.service\nDropInPaths=\nUser=\n"}
		}
		return execx.Result{Stdout: f.unitState}
	case "ss":
		plain, tlsP := 5335, 8535
		if f.tlsPort != 0 {
			tlsP = f.tlsPort
		}
		return execx.Result{Stdout: f.ssLines(plain, tlsP)}
	case "unbound-checkconf":
		if len(args) == 3 {
			if v, ok := f.opts[args[1]]; ok {
				return execx.Result{Stdout: strings.Join(v, "\n") + "\n"}
			}
			return execx.Result{}
		}
		if f.checkconf != 0 {
			return execx.Result{Stderr: f.checkOut, Err: fmt.Errorf("exit status %d", f.checkconf)}
		}
		return execx.Result{Stdout: "unbound-checkconf: no errors in /etc/unbound/unbound.conf\n"}
	case "unbound-control":
		f.asked = append(f.asked, strings.Join(args, " "))
		switch args[0] {
		case "list_forwards", "list_stubs":
			if !f.runtimeAnswers {
				return execx.Result{Stderr: "error: connect: Connection refused for /run/unbound.ctl\n", Err: fmt.Errorf("unbound-control %s: exit status 1: connect: Connection refused", args[0])}
			}
			if args[0] == "list_forwards" {
				return execx.Result{Stdout: f.forwardsOut}
			}
			return execx.Result{Stdout: f.stubsOut}
		}
		return execx.Result{Stdout: f.control}
	}
	return execx.Result{Err: fmt.Errorf("unexpected command %s", name)}
}

func (f *fixture) env() Env {
	// The test host may have no IPv6: every loopback address is dialled on 127.0.0.1, while the TLS identity checked is still the
	// address that was reported ("::1" included).
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		var d net.Dialer
		return d.DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}
	return Env{Root: f.root, Run: Checked{Inner: f.fake}, Arch: "amd64", Now: func() time.Time { return time.Now() }, Dial: dial}
}

// startedAt scripts the time the running Unbound's main process started (unix seconds, as systemctl prints with --timestamp=unix).
func (f *fixture) startedAt(t time.Time) {
	var out []string
	for _, l := range strings.Split(f.unitState, "\n") {
		if strings.HasPrefix(l, "ExecMainStartTimestamp=") {
			l = "ExecMainStartTimestamp=@" + fmt.Sprint(t.Unix())
		}
		out = append(out, l)
	}
	f.unitState = strings.Join(out, "\n")
}
