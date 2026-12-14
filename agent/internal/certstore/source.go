package certstore

import (
	"errors"
	"os"
)

// Source is the receiver's pair of files, treated as untrusted input.
type Source struct{ CertPath, KeyPath string }

// Read returns the candidate PEMs. The key must be a regular file that nobody but its owner can
// read or write, owned by root (or by the agent's own user); the certificate must not be
// writable by group or others. A violation is refused with ReasonSourcePerms, never repaired:
// the files are the receiver's, and loosened permissions are a finding, not something to hide.
func (s Source) Read() (certPEM, keyPEM []byte, reason string, err error) {
	if err := checkFile(s.KeyPath, 0o077, MaxKeyBytes); err != nil {
		return nil, nil, reasonOf(err), err
	}
	if err := checkFile(s.CertPath, 0o022, MaxCertBytes); err != nil {
		return nil, nil, reasonOf(err), err
	}
	if certPEM, err = os.ReadFile(s.CertPath); err != nil {
		return nil, nil, ReasonUnreadable, errors.New("the certificate file cannot be read")
	}
	if keyPEM, err = os.ReadFile(s.KeyPath); err != nil {
		return nil, nil, ReasonUnreadable, errors.New("the key file cannot be read")
	}
	return certPEM, keyPEM, "", nil
}

type srcErr struct{ reason, msg string }

func (e srcErr) Error() string { return e.msg }

func reasonOf(err error) string {
	var s srcErr
	if errors.As(err, &s) {
		return s.reason
	}
	return ReasonUnreadable
}

func checkFile(path string, forbidden os.FileMode, max int64) error {
	fi, err := os.Stat(path) // follows a symlink: the receiver may link current -> release
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return srcErr{ReasonNoSource, "a certificate source file does not exist"}
		}
		return srcErr{ReasonUnreadable, "a certificate source file cannot be read"}
	}
	if !fi.Mode().IsRegular() {
		return srcErr{ReasonSourcePerms, "a certificate source is not a regular file"}
	}
	if fi.Size() > max || fi.Size() == 0 {
		return srcErr{ReasonTooLarge, "a certificate source file has an implausible size"}
	}
	if fi.Mode().Perm()&forbidden != 0 {
		return srcErr{ReasonSourcePerms, "a certificate source file is accessible to other users"}
	}
	if !ownedByRootOrSelf(fi) {
		return srcErr{ReasonSourcePerms, "a certificate source file is owned by another user"}
	}
	return nil
}
