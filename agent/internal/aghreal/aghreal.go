//go:build realadguard

package aghreal

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Binary returns the AdGuard Home executable named by an environment variable. The CI job sets
// them after verifying the pinned SHA-256 of the upstream release; a missing one fails the test
// (never skips), so the job cannot pass without exercising the real binary.
func Binary(t testing.TB, env string) string {
	t.Helper()
	p := os.Getenv(env)
	if p == "" {
		t.Fatalf("%s is not set: the real AdGuard Home integration tests need the pinned upstream binary", env)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("%s: %v", env, err)
	}
	return p
}

var (
	portMu   sync.Mutex
	portUsed = map[int]bool{}
)

// FreePort returns a loopback port no earlier call returned.
func FreePort(t testing.TB) int {
	t.Helper()
	for i := 0; i < 100; i++ {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		p := l.Addr().(*net.TCPAddr).Port
		l.Close()
		// A DNS port is used for UDP and TCP; make sure UDP is free too.
		u, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		u.Close()
		portMu.Lock()
		dup := portUsed[p]
		portUsed[p] = true
		portMu.Unlock()
		if !dup {
			return p
		}
	}
	t.Fatal("no unused port")
	return 0
}

// Instance is one real AdGuard Home with its own directory and ports.
type Instance struct {
	T                testing.TB
	Bin, Dir, YAML   string
	WebPort, DNSPort int
	DoTPort          int
	Starts, Stops    int
	cmd              *exec.Cmd
	done             chan struct{}
	logPath          string
}

// RewriteName and RewriteAnswer are the DNS rewrite every instance carries, so a query has a
// deterministic answer without any upstream.
const (
	RewriteName   = "rewrite.test"
	RewriteAnswer = "192.0.2.7"
)

// New writes a minimal configuration at the given schema_version and returns the instance.
// tlsExtra is appended, indented, to the tls: section; the section carries port_https: 0 (as the
// live DNS host does) unless tlsExtra sets it: a real instance fills in 443 when tls is absent.
func New(t testing.TB, bin string, schema int, tlsExtra string) *Instance {
	t.Helper()
	i := &Instance{T: t, Bin: bin, Dir: t.TempDir(), WebPort: FreePort(t), DNSPort: FreePort(t), DoTPort: FreePort(t)}
	i.YAML = filepath.Join(i.Dir, "AdGuardHome.yaml")
	i.logPath = filepath.Join(i.Dir, "agh.log")
	if err := os.MkdirAll(filepath.Join(i.Dir, "work"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tlsExtra, "port_https") {
		tlsExtra = "  port_https: 0\n" + tlsExtra
	}
	cfg := fmt.Sprintf(`http:
  address: 127.0.0.1:%d
users:
  - name: admin
    password: $2a$10$QXZyXw0yS9r2y9bYk2n8IuGq6Q1kU6lZCjk0qlZtqkyJmZJ0oV2Zy
dns:
  bind_hosts:
    - 127.0.0.1
  port: %d
  upstream_dns:
    - 127.0.0.1:9
  bootstrap_dns:
    - 127.0.0.1:9
  enable_dnssec: true
filtering:
  rewrites:
    - domain: %s
      answer: %s
      enabled: true
tls:
%sschema_version: %d
`, i.WebPort, i.DNSPort, RewriteName, RewriteAnswer, tlsExtra, schema)
	if err := os.WriteFile(i.YAML, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = i.Stop(context.Background())
		if t.Failed() {
			if b, err := os.ReadFile(i.logPath); err == nil {
				t.Logf("AdGuard Home log:\n%s", tail(string(b), 4000))
			}
		}
	})
	return i
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// Read returns the current AdGuardHome.yaml.
func (i *Instance) Read() []byte {
	b, err := os.ReadFile(i.YAML)
	if err != nil {
		i.T.Fatal(err)
	}
	return b
}

// Start launches the process (it does not wait for readiness).
func (i *Instance) Start(context.Context) error {
	if i.cmd != nil {
		return errors.New("already running")
	}
	logf, err := os.OpenFile(i.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command(i.Bin, "-c", i.YAML, "-w", filepath.Join(i.Dir, "work"), "--no-check-update")
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		logf.Close()
		return err
	}
	i.Starts++
	i.cmd, i.done = cmd, make(chan struct{})
	go func() { _ = cmd.Wait(); logf.Close(); close(i.done) }()
	return nil
}

// Stop sends SIGTERM and waits for the process to exit, which is when AdGuard Home rewrites
// its configuration file.
func (i *Instance) Stop(context.Context) error {
	if i.cmd == nil {
		return nil
	}
	_ = i.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-i.done:
	case <-time.After(20 * time.Second):
		_ = i.cmd.Process.Kill()
		<-i.done
	}
	i.cmd = nil
	i.Stops++
	return nil
}

// Reload sends SIGHUP, on which AdGuard Home reads its certificate files again.
func (i *Instance) Reload() {
	if i.cmd != nil {
		_ = i.cmd.Process.Signal(syscall.SIGHUP)
	}
}

// Running reports whether the process is alive.
func (i *Instance) Running() bool {
	if i.cmd == nil {
		return false
	}
	select {
	case <-i.done:
		return false
	default:
		return true
	}
}

// WebBase is the loopback URL of the web interface and of the plain-HTTP DoH endpoint.
func (i *Instance) WebBase() string { return fmt.Sprintf("http://127.0.0.1:%d", i.WebPort) }

// Wait blocks until the web interface answers.
func (i *Instance) Wait(ctx context.Context) error {
	deadline := time.Now().Add(40 * time.Second)
	c := &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for time.Now().Before(deadline) {
		resp, err := c.Get(i.WebBase() + "/control/status")
		if err == nil {
			resp.Body.Close()
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("AdGuard Home did not answer on %s", i.WebBase())
}

// BringUp starts the instance and waits for it, then stops it again so AdGuard Home has
// rewritten the file in its own format (the state an installed instance is in).
func (i *Instance) BringUp(settle bool) {
	i.T.Helper()
	ctx := context.Background()
	if err := i.Start(ctx); err != nil {
		i.T.Fatal(err)
	}
	if err := i.Wait(ctx); err != nil {
		i.T.Fatal(err)
	}
	if settle {
		_ = i.Stop(ctx)
		if err := i.Start(ctx); err != nil {
			i.T.Fatal(err)
		}
		if err := i.Wait(ctx); err != nil {
			i.T.Fatal(err)
		}
	}
	i.Starts, i.Stops = 0, 0
}

// Query builds an A query for name.
func Query(id uint16, name string) []byte {
	msg := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		msg = append(msg, byte(len(l)))
		msg = append(msg, l...)
	}
	return append(msg, 0, 0, 1, 0, 1)
}

// Answer is what the tests read from a DNS response.
type Answer struct {
	ID    uint16
	Rcode int
	AD    bool
	A     []netip.Addr
}

// ParseAnswer reads the header and the A records of a DNS response.
func ParseAnswer(msg []byte) (Answer, error) {
	var a Answer
	if len(msg) < 12 {
		return a, errors.New("short DNS message")
	}
	a.ID = binary.BigEndian.Uint16(msg)
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 {
		return a, errors.New("not a response")
	}
	a.Rcode, a.AD = int(flags&0xf), flags&0x20 != 0
	qd, an := int(binary.BigEndian.Uint16(msg[4:])), int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	skip := func() error {
		for {
			if off >= len(msg) {
				return errors.New("truncated name")
			}
			l := int(msg[off])
			switch {
			case l == 0:
				off++
				return nil
			case l&0xc0 == 0xc0:
				off += 2
				return nil
			default:
				off += 1 + l
			}
		}
	}
	for ; qd > 0; qd-- {
		if err := skip(); err != nil {
			return a, err
		}
		off += 4
	}
	for ; an > 0; an-- {
		if err := skip(); err != nil {
			return a, err
		}
		if off+10 > len(msg) {
			return a, errors.New("truncated record")
		}
		typ, rdlen := binary.BigEndian.Uint16(msg[off:]), int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			return a, errors.New("truncated rdata")
		}
		if typ == 1 && rdlen == 4 {
			ip, _ := netip.AddrFromSlice(msg[off : off+4])
			a.A = append(a.A, ip)
		}
		off += rdlen
	}
	return a, nil
}

// WantRewrite fails the test unless a is a NOERROR answer carrying the rewrite address.
func WantRewrite(t testing.TB, a Answer, where string) {
	t.Helper()
	if a.Rcode != 0 || len(a.A) != 1 || a.A[0].String() != RewriteAnswer {
		t.Fatalf("%s: rcode %d, A %v, want NOERROR %s", where, a.Rcode, a.A, RewriteAnswer)
	}
}
