package imp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ForService turns a runner into the one of the installed service: files from systemd's credentials, network through the link, and only when the
// service really is confined.
func ForService(r *Runner) error {
	dir := os.Getenv("CREDENTIALS_DIRECTORY")
	if dir == "" {
		return errors.New("--service is for the unit this program installs")
	}
	c, err := Load(filepath.Join(dir, credConfig))
	if err != nil {
		return err
	}
	c.Certificate, c.PrivateKey, c.TokenFile = filepath.Join(dir, credCert), filepath.Join(dir, credKey), filepath.Join(dir, credToken)
	if c.ManagerCA != "" {
		c.ManagerCA = filepath.Join(dir, credCA)
	}
	r.Config, r.service, r.Confined = c, true, confined
	r.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", LinkSock)
	}
	return nil
}

// confined checks from the inside that the unit's restrictions are in force. systemd leaves some of them out without an error where a kernel or a
// container does not offer them, and an older or edited unit may not have them.
func confined() error {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return errors.New("the service cannot see its own rights")
	}
	return judge(os.Getuid(), os.Geteuid(), string(b), func(p string) bool { _, err := os.Lstat(p); return !errors.Is(err, os.ErrNotExist) }, func(family int) bool {
		fd, err := syscall.Socket(family, syscall.SOCK_DGRAM, 0)
		if err == nil {
			_ = syscall.Close(fd)
		}
		return err == nil
	})
}

func judge(uid, euid int, status string, exists func(string) bool, socket func(family int) bool) error {
	if uid == 0 || euid == 0 {
		return errors.New("it runs as root")
	}
	field := map[string]string{}
	for _, l := range strings.Split(status, "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok {
			field[k] = strings.TrimSpace(v)
		}
	}
	for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		if v, ok := field[k]; !ok || strings.Trim(v, "0") != "" {
			return fmt.Errorf("it has a capability (%s)", k)
		}
	}
	if field["NoNewPrivs"] != "1" || field["Seccomp"] != "2" {
		return errors.New("new privileges or system calls are not restricted")
	}
	gid := strings.Fields(field["Gid"])
	for _, g := range strings.Fields(field["Groups"]) {
		if len(gid) == 0 || g != gid[0] {
			return errors.New("it is in another group")
		}
	}
	for _, p := range []string{"/etc/passwd", "/etc/shadow", "/usr/bin", "/bin", "/opt", "/etc/systemd", ConfigDir} {
		if exists(p) {
			return errors.New("it can see the host's files")
		}
	}
	for _, f := range []int{syscall.AF_INET, syscall.AF_INET6, syscall.AF_PACKET, syscall.AF_NETLINK} {
		if socket(f) {
			return errors.New("it can reach the network by itself")
		}
	}
	return nil
}
