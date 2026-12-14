//go:build linux

package certstore

import (
	"os"
	"syscall"
)

func ownedByRootOrSelf(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return st.Uid == 0 || int(st.Uid) == os.Geteuid()
}
