// Package unboundadopt is the adoption of an EXISTING, operator-managed Unbound (R6.3 C3).
//
// What it may do, and nothing else:
//   - observe: record what was seen, bound to the discovery hash; the host is not touched.
//   - fragment: own exactly one file, /etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf, holding only the allow-listed,
//     reload-safe options the operator accepted in an exact preview. Every operator file stays byte-for-byte what it was.
//
// What it never does: take over the configuration, restart Unbound, replace a certificate, change a listener, a port or an AdGuard Home
// upstream, or act without an approval bound to the exact observation and preview. Every action is an explicit request; converge never
// calls anything here.
package unboundadopt

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Fragment and tree locations. The fragment name sorts after every conventional operator file name, so for the usual
// "include: /etc/unbound/unbound.conf.d/*.conf" its values win; the preview proves that with the effective value, never by assumption.
const (
	TreeDir      = "/etc/unbound"
	MainConfig   = "/etc/unbound/unbound.conf"
	FragmentPath = "/etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf"
	// ManagedFragmentPath is the file of a MANAGED (C2) installation; an instance that has it is not adoptable.
	ManagedFragmentPath = "/etc/unbound/unbound.conf.d/90-adguard-admin.conf"
	// Marker begins the fragment; a file of that name without it was not written by this agent and is never overwritten.
	Marker = "# Managed by AdGuard Admin (adoption of an existing Unbound)."
)

// Level of an adoption.
const (
	LevelObserve  = "observe"
	LevelFragment = "fragment"
)

type optSpec struct {
	canon func(string) (string, error)
	help  string
}

func yesNo(v string) (string, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "yes" || v == "no" {
		return v, nil
	}
	return "", errors.New("must be yes or no")
}

func intRange(lo, hi int64) func(string) (string, error) {
	return func(v string) (string, error) {
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < lo || n > hi {
			return "", fmt.Errorf("must be a whole number from %d to %d", lo, hi)
		}
		return strconv.FormatInt(n, 10), nil
	}
}

var sizeRe = regexp.MustCompile(`^([0-9]{1,6})([kKmMgG]?)$`)

// sizeBytes renders a size the way `unbound-checkconf -o` prints it (bytes), within sane bounds.
func sizeBytes(v string) (string, error) {
	m := sizeRe.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return "", errors.New("must be a size such as 64m")
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	switch strings.ToLower(m[2]) {
	case "k":
		n <<= 10
	case "m":
		n <<= 20
	case "g":
		n <<= 30
	}
	if n < 1<<20 || n > 64<<30 {
		return "", errors.New("must be between 1m and 64g")
	}
	return strconv.FormatInt(n, 10), nil
}

// Allowed is the whole list of options the fragment can hold. Each is single-valued and takes effect on a reload (C0 evidence,
// encrypted-dns-r63-c0-findings.md section 4). Anything that moves a listener, a port, a thread count, a certificate, an interface or an
// access rule needs a restart or can lock the operator out, and is not available in this release.
var Allowed = map[string]optSpec{
	"msg-cache-size":         {sizeBytes, "message cache size"},
	"rrset-cache-size":       {sizeBytes, "RRset cache size"},
	"prefetch":               {yesNo, "refresh popular answers before they expire"},
	"prefetch-key":           {yesNo, "refresh DNSSEC keys before they expire"},
	"qname-minimisation":     {yesNo, "send only the labels each server needs"},
	"harden-glue":            {yesNo, "refuse glue that is out of the zone"},
	"harden-dnssec-stripped": {yesNo, "treat missing DNSSEC data as bogus"},
	"hide-identity":          {yesNo, "do not answer id.server"},
	"hide-version":           {yesNo, "do not answer version.server"},
	"cache-min-ttl":          {intRange(0, 86400), "lowest cache lifetime in seconds"},
	"cache-max-ttl":          {intRange(0, 604800), "highest cache lifetime in seconds"},
	"verbosity":              {intRange(0, 5), "log verbosity"},
}

// AllowedNames is the sorted option list, for messages.
func AllowedNames() []string {
	out := make([]string, 0, len(Allowed))
	for k := range Allowed {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// multiValued options accumulate: every occurrence in every file adds to the effective value instead of replacing it.
var multiValued = map[string]bool{
	"interface": true, "outgoing-interface": true, "access-control": true, "access-control-view": true, "auto-trust-anchor-file": true,
	"trust-anchor-file": true, "trust-anchor": true, "local-zone": true, "local-data": true, "local-data-ptr": true,
	"private-address": true, "private-domain": true, "domain-insecure": true, "do-not-query-address": true, "stub-zone": true,
	"forward-zone": true, "root-hints": true, "tls-additional-port": true, "tls-session-ticket-keys": true,
}

// normalizeOptions validates every requested option and returns canonical comparison values and the text to write.
func normalizeOptions(req map[string]string) (names []string, canonVal, text map[string]string, problems map[string]string) {
	canonVal, text, problems = map[string]string{}, map[string]string{}, map[string]string{}
	for k, v := range req {
		spec, ok := Allowed[k]
		switch {
		case !ok && multiValued[k]:
			problems[k] = "this option accumulates across files and cannot be managed safely beside the operator's own settings"
		case !ok:
			problems[k] = "not available in this release (a change to it needs a restart or could lock the operator out); available: " + strings.Join(AllowedNames(), ", ")
		default:
			if strings.ContainsAny(v, "\r\n\"'#") {
				problems[k] = "the value contains characters that are not allowed"
				names = append(names, k)
				continue
			}
			c, err := spec.canon(v)
			if err != nil {
				problems[k] = err.Error()
				names = append(names, k)
				continue
			}
			canonVal[k] = c
			t := strings.ToLower(strings.TrimSpace(v))
			text[k] = t
		}
		names = append(names, k)
	}
	sort.Strings(names)
	return
}
