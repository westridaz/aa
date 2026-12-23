//go:build linux

package certdeliver

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"time"
)

func ownerOf(fi os.FileInfo) (int, int) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid)
	}
	return os.Geteuid(), os.Getegid()
}

// ReadableBy asks the kernel, as the named user with that user's groups and no privileges, whether it may read path. It opens nothing
// and prints nothing: `test -r` only. It is a measurement on this host, so directory permissions, groups and ACLs all count.
func ReadableBy(name, path string) string {
	u, err := user.Lookup(name)
	if err != nil {
		return "no_such_user"
	}
	uid, e1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, e2 := strconv.ParseUint(u.Gid, 10, 32)
	if e1 != nil || e2 != nil || os.Geteuid() != 0 {
		return "not_measured"
	}
	var groups []uint32
	if ids, err := u.GroupIds(); err == nil {
		for _, g := range ids {
			if n, err := strconv.ParseUint(g, 10, 32); err == nil {
				groups = append(groups, uint32(n))
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/test", "-r", path)
	cmd.Dir, cmd.Env = "/", []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}}
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return "readable"
	case errors.As(err, &ee) && ee.ExitCode() == 1:
		return "not_readable"
	}
	return "not_measured"
}
