//go:build !linux

package certstore

import "os"

func ownedByRootOrSelf(os.FileInfo) bool { return true }
