//go:build !linux

package certdeliver

import "os"

func ownerOf(os.FileInfo) (int, int) { return os.Geteuid(), os.Getegid() }

// ReadableBy is measured on Linux only.
func ReadableBy(string, string) string { return "not_measured" }
