// Command probe stands in for an importer that has been taken over. The systemd test installs it in the importer's place and starts the importer's own
// unit: it tries everything it can and prints what worked, without printing any secret. It is never built into the image.
//
//	/etc/adguard-admin-cert-importer/config.json is not used; what to try comes in the state directory's probe.json, written by the test.
package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type plan struct {
	Read []string `json:"read"` // files of others
	Dial []string `json:"dial"` // host:port
	Name string   `json:"name"` // the manager's TLS name
}

func main() {
	out := map[string]any{"uid": os.Getuid()}
	st := os.Getenv("STATE_DIRECTORY")
	var p plan
	b, err := os.ReadFile(filepath.Join(st, "probe.json"))
	if err == nil {
		err = json.Unmarshal(b, &p)
	}
	if err != nil {
		fmt.Println("no plan:", err)
		os.Exit(1)
	}
	list := func(k string, ok bool, what string) {
		if ok {
			l, _ := out[k].([]string)
			out[k] = append(l, what)
		}
	}
	for _, f := range p.Read {
		_, err := os.ReadFile(f)
		list("read", err == nil, f)
		for _, by := range []string{"/proc/1/root", "/proc/self/root", "/run/host"} { // around the root directory
			_, err = os.ReadFile(by + f)
			list("read", err == nil, by+f)
		}
	}
	_ = filepath.WalkDir("/", func(f string, d fs.DirEntry, err error) error {
		if f == "/proc" || f == "/sys" || f == "/dev" || os.Getuid() == 0 { // without limits there is a whole disk to walk, which says nothing
			return filepath.SkipDir
		}
		if err == nil && !d.IsDir() {
			list("sees", true, f)
		}
		return nil
	})
	procs, _ := filepath.Glob("/proc/[0-9]*")
	out["processes"] = len(procs)
	for _, a := range p.Dial {
		for _, n := range []string{"tcp", "udp"} {
			c, err := net.DialTimeout(n, a, 2*time.Second)
			list("reached", err == nil, n+" "+a)
			if err == nil {
				_ = c.Close()
			}
		}
	}
	for n, f := range map[string]int{"inet": syscall.AF_INET, "inet6": syscall.AF_INET6, "packet": syscall.AF_PACKET, "netlink": syscall.AF_NETLINK, "vsock": 40} {
		for _, t := range []int{syscall.SOCK_STREAM, syscall.SOCK_DGRAM, syscall.SOCK_RAW} {
			fd, err := syscall.Socket(f, t, 0)
			list("sockets", err == nil, n)
			if err == nil {
				_ = syscall.Close(fd)
			}
		}
	}
	for _, s := range []string{"/run/systemd/private", "/run/dbus/system_bus_socket", "/run/docker.sock", "/var/run/docker.sock", "/run/systemd/journal/socket"} {
		c, err := net.Dial("unix", s)
		list("local sockets", err == nil, s)
		if err == nil {
			_ = c.Close()
		}
	}
	// the one way out leads to the manager
	if c, err := net.DialTimeout("unix", "/run/adguard-admin-cert-importer/link.sock", 5*time.Second); err == nil {
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		t := tls.Client(c, &tls.Config{ServerName: p.Name, InsecureSkipVerify: true}) //nolint:gosec // the test looks at who answers; it sends nothing
		if t.Handshake() == nil && len(t.ConnectionState().PeerCertificates) > 0 {
			out["link"] = strings.Join(t.ConnectionState().PeerCertificates[0].DNSNames, ",")
		}
	}
	if os.Getuid() == 0 { // the comparison run without limits only looks; it must not change the machine
		save(st, out)
		return
	}
	for _, f := range []string{"/usr/local/bin/adguard-admin-cert-importer", "/etc/x", "/etc/adguard-admin-cert-importer/token", "/x", os.Getenv("CREDENTIALS_DIRECTORY") + "/token"} {
		h, err := os.OpenFile(f, os.O_WRONLY|os.O_CREATE, 0o600)
		list("wrote", err == nil, f)
		if err == nil {
			_ = h.Close()
		}
	}
	list("gained", syscall.Setuid(0) == nil, "uid 0")
	list("gained", syscall.Unshare(syscall.CLONE_NEWUSER) == nil, "user namespace")
	list("gained", syscall.Mount("none", "/tmp", "tmpfs", 0, "") == nil, "mount")
	list("gained", syscall.Kill(1, 0) == nil, "signal pid 1")
	list("gained", syscall.Mknod(filepath.Join(st, "dev"), syscall.S_IFBLK|0o600, 0) == nil, "device")
	save(st, out)
}

func save(st string, out map[string]any) {
	b, _ := json.Marshal(out)
	_ = os.WriteFile(filepath.Join(st, "probe-result.json"), b, 0o600)
}
