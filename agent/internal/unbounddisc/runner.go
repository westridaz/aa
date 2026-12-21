// Package unbounddisc is the read-only discovery of an existing Unbound installation (R6.3 C1).
//
// It observes; it never changes anything. The rules, each enforced in code and tested:
//   - Only commands in the fixed allow-list below can run, with fixed argument shapes. Nothing in a request chooses a command,
//     an argument or a path.
//   - Every command has a deadline and its output is capped before it is looked at.
//   - Configuration is never reported as text. Allow-listed option values come from `unbound-checkconf -o`, file facts are
//     owner, mode, size and (for configuration files only) a content hash.
//   - Private keys are never opened, hashed or reported: a key file gets owner, mode and size from stat and nothing else.
//     Certificates are reported as public metadata, and only from files that decode as CERTIFICATE blocks and hold no key material.
//   - It starts, stops, reloads, installs and enables nothing, runs no package manager and no trust-anchor maintenance command.
package unbounddisc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"adguard-admin/agent/internal/execx"
)

// MaxOutput caps what is read from any one command.
const MaxOutput = 256 << 10

// CommandTimeout bounds every command.
const CommandTimeout = 6 * time.Second

// ErrNotAllowed is returned for any command that is not in the allow-list. It is a programming error, never a runtime condition.
var ErrNotAllowed = errors.New("command not in the discovery allow-list")

// Checked wraps a runner so that only allow-listed commands can run.
type Checked struct{ Inner execx.Runner }

// optionNames are the only options asked of `unbound-checkconf -o`.
var optionNames = map[string]bool{}

func init() {
	for _, o := range Options {
		optionNames[o] = true
	}
}

// Options is the allow-list of configuration options that are read (their effective values) and reported.
var Options = []string{
	"interface", "port", "tls-port", "do-ip4", "do-ip6", "do-udp", "do-tcp", "access-control",
	"num-threads", "msg-cache-size", "rrset-cache-size", "key-cache-size", "neg-cache-size",
	"prefetch", "prefetch-key", "cache-min-ttl", "cache-max-ttl", "serve-expired", "serve-expired-ttl",
	"qname-minimisation", "harden-dnssec-stripped", "val-permissive-mode",
	"auto-trust-anchor-file", "trust-anchor-file", "root-hints", "tls-service-pem", "tls-service-key",
	"chroot", "username", "so-reuseport", "log-queries", "verbosity", "use-syslog",
	"control-enable", "control-interface", "control-port", "control-use-cert",
	// R6.3 C4: the options C3 could not report, so the Configuration page can show their effective values.
	"harden-glue", "hide-identity", "hide-version", "harden-below-nxdomain", "log-replies", "log-servfail",
}

var systemctlProps = map[string]bool{
	"ActiveState": true, "SubState": true, "UnitFileState": true, "MainPID": true, "ActiveEnterTimestamp": true,
	"FragmentPath": true, "DropInPaths": true, "User": true, "ExecMainStartTimestamp": true,
}

var systemctlUnits = map[string]bool{"unbound": true, "unbound.service": true, "systemd-resolved": true, "systemd-resolved.service": true}

// allowed decides whether name+args is one of the fixed commands.
func allowed(name string, args []string) bool {
	switch name {
	case "dpkg-query":
		// dpkg-query -W -f '<fixed format>' <fixed package patterns>
		if len(args) < 4 || args[0] != "-W" || args[1] != "-f" || args[2] != PackageFormat {
			return false
		}
		for _, a := range args[3:] {
			if !packagePatterns[a] {
				return false
			}
		}
		return true
	case "dpkg":
		// dpkg -S <the unbound binary>: which package owns it
		return len(args) == 2 && args[0] == "-S" && args[1] == "/usr/sbin/unbound"
	case "systemctl":
		// systemctl show <unit> [--timestamp=unix] -p A -p B ...
		if len(args) < 4 || args[0] != "show" || !systemctlUnits[args[1]] {
			return false
		}
		rest := args[2:]
		if rest[0] == "--timestamp=unix" {
			rest = rest[1:]
		}
		if len(rest)%2 != 0 {
			return false
		}
		for i := 0; i < len(rest); i += 2 {
			if rest[i] != "-p" || !systemctlProps[rest[i+1]] {
				return false
			}
		}
		return true
	case "ss":
		return len(args) == 2 && args[0] == "-H" && args[1] == "-lntup"
	case "unbound-checkconf":
		// the validation of the default configuration, or one effective option from it
		if len(args) == 1 {
			return args[0] == MainConfig
		}
		if len(args) == 3 && args[0] == "-o" && optionNames[args[1]] && args[2] == MainConfig {
			return true
		}
		return false
	case "unbound-control":
		// read-only commands over the local control channel. The command word is fixed, there is never a second argument, and nothing
		// that changes state (forward_add, forward_remove, stub_add, reload, flush*, set_option, stop) can be expressed. list_forwards and
		// list_stubs are R6.3 OR-1.
		return len(args) == 1 && (args[0] == "status" || args[0] == "list_forwards" || args[0] == "list_stubs")
	}
	return false
}

// MainConfig is the only configuration file discovery follows from. It is never taken from a request.
const MainConfig = "/etc/unbound/unbound.conf"

// PackageFormat is the fixed dpkg-query format.
const PackageFormat = "${Package}\t${Version}\t${db:Status-Abbrev}\n"

var packagePatterns = map[string]bool{"unbound": true, "unbound-anchor": true, "libunbound*": true, "dns-root-data": true, "unbound-host": true}

// PackagePatterns are the package names asked of dpkg-query, in order.
var PackagePatterns = []string{"unbound", "unbound-anchor", "libunbound*", "dns-root-data", "unbound-host"}

// Run runs an allow-listed command with a deadline and returns its capped stdout. The error is returned with any output so a
// failing `unbound-checkconf` can still be read.
func (c Checked) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	if !allowed(name, args) {
		return "", "", fmt.Errorf("%w: %s", ErrNotAllowed, name)
	}
	ctx, cancel := context.WithTimeout(ctx, CommandTimeout)
	defer cancel()
	out, errb, err := c.Inner.Run(ctx, name, args...)
	if ctx.Err() != nil && err == nil {
		err = ctx.Err()
	}
	return capped(out), capped(errb), err
}

func capped(b []byte) string {
	if len(b) > MaxOutput {
		b = b[:MaxOutput]
	}
	return strings.ToValidUTF8(string(b), "?")
}
