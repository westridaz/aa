package unboundadopt

import (
	"fmt"
	"sort"
	"strings"
)

// R6.3 C4: the configuration catalog. Only these options can be edited, only in the one agent-owned file of the host, and only with a
// typed, bounded value. Every one of them is classified reload-class: the live test (cfg_live_test.go) changes each on a real Unbound
// under real systemd and proves that the main PID and the unit start time stay the same and that the running process reports the new
// value. An option that fails that proof is removed from this list before a release.

// Option groups, in the order the page shows them.
const (
	GroupPerformance = "performance"
	GroupBehaviour   = "behaviour"
	GroupSecurity    = "security"
	GroupLogging     = "logging"
)

// CatalogEntry describes one editable option.
type CatalogEntry struct {
	Name       string `json:"name"`
	Label      string `json:"label"`
	Group      string `json:"group"`
	Kind       string `json:"kind"` // yesno | int | size
	Constraint string `json:"constraint"`
	Reload     string `json:"reload"` // always "reload" in C4: no catalog option needs a restart
	Help       string `json:"help"`
	// Refuse lists the canonical values the agent will not write, with the reason (a change that weakens DNSSEC validation).
	Refuse map[string]string `json:"refuse,omitempty"`
	// Flag lists values that are allowed but shown as a privacy change in the preview.
	Flag map[string]string `json:"flag,omitempty"`
	spec optSpec
}

var catalog = []CatalogEntry{
	{Name: "msg-cache-size", Label: "Message cache size", Group: GroupPerformance, Kind: "size", Constraint: "1m to 64g", Help: "Memory for cached answers.", spec: Allowed["msg-cache-size"]},
	{Name: "rrset-cache-size", Label: "RRset cache size", Group: GroupPerformance, Kind: "size", Constraint: "1m to 64g", Help: "Memory for cached record sets.", spec: Allowed["rrset-cache-size"]},
	{Name: "prefetch", Label: "Refresh popular answers before they expire", Group: GroupPerformance, Kind: "yesno", Constraint: "yes or no", spec: Allowed["prefetch"]},
	{Name: "prefetch-key", Label: "Refresh DNSSEC keys before they expire", Group: GroupPerformance, Kind: "yesno", Constraint: "yes or no", spec: Allowed["prefetch-key"]},
	{Name: "cache-min-ttl", Label: "Lowest cache lifetime (seconds)", Group: GroupPerformance, Kind: "int", Constraint: "0 to 86400", spec: Allowed["cache-min-ttl"]},
	{Name: "cache-max-ttl", Label: "Highest cache lifetime (seconds)", Group: GroupPerformance, Kind: "int", Constraint: "0 to 604800", spec: Allowed["cache-max-ttl"]},
	{Name: "serve-expired", Label: "Answer from an expired cache entry while it is refreshed", Group: GroupPerformance, Kind: "yesno", Constraint: "yes or no", spec: optSpec{yesNo, "serve expired answers"}},
	{Name: "qname-minimisation", Label: "Send only the labels each server needs", Group: GroupBehaviour, Kind: "yesno", Constraint: "yes or no", spec: Allowed["qname-minimisation"]},
	{Name: "harden-below-nxdomain", Label: "Treat names below a non-existent name as non-existent", Group: GroupBehaviour, Kind: "yesno", Constraint: "yes or no", spec: optSpec{yesNo, "harden below nxdomain"}},
	{Name: "harden-glue", Label: "Refuse glue that is out of the zone", Group: GroupSecurity, Kind: "yesno", Constraint: "yes or no", spec: Allowed["harden-glue"]},
	{Name: "harden-dnssec-stripped", Label: "Treat missing DNSSEC data as bogus", Group: GroupSecurity, Kind: "yesno", Constraint: "yes (no is refused: it weakens DNSSEC validation)", spec: Allowed["harden-dnssec-stripped"],
		Refuse: map[string]string{"no": "turning this off weakens DNSSEC validation; nothing in this release weakens validation"}},
	{Name: "hide-identity", Label: "Do not answer id.server", Group: GroupSecurity, Kind: "yesno", Constraint: "yes or no", spec: Allowed["hide-identity"],
		Flag: map[string]string{"no": "answering id.server reveals the name of this resolver to its clients"}},
	{Name: "hide-version", Label: "Do not answer version.server", Group: GroupSecurity, Kind: "yesno", Constraint: "yes or no", spec: Allowed["hide-version"],
		Flag: map[string]string{"no": "answering version.server reveals the Unbound version to its clients"}},
	{Name: "verbosity", Label: "Log verbosity (0 to 5)", Group: GroupLogging, Kind: "int", Constraint: "0 to 5", spec: Allowed["verbosity"]},
	{Name: "log-queries", Label: "Log every query", Group: GroupLogging, Kind: "yesno", Constraint: "yes or no", spec: optSpec{yesNo, "log queries"},
		Flag: map[string]string{"yes": "every client query will be written to the system log (a privacy change)"}},
	{Name: "log-replies", Label: "Log every reply", Group: GroupLogging, Kind: "yesno", Constraint: "yes or no", spec: optSpec{yesNo, "log replies"},
		Flag: map[string]string{"yes": "every reply will be written to the system log (a privacy change)"}},
	{Name: "log-servfail", Label: "Log the reason for a SERVFAIL", Group: GroupLogging, Kind: "yesno", Constraint: "yes or no", spec: optSpec{yesNo, "log servfail"}},
}

func init() {
	for i := range catalog {
		catalog[i].Reload = "reload"
	}
}

// ReadOnlyEntry is a setting that is shown but never editable, with the reason.
type ReadOnlyEntry struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// readOnly lists what the page shows as read-only. It is documentation of the boundary, not a list of what is refused: anything not
// in the catalog is refused whatever its name.
var readOnly = []ReadOnlyEntry{
	{"port", "a port change moves listeners and needs a restart (not available in this release)"},
	{"interface", "listeners are loopback-only and are never changed here"},
	{"tls-port", "DNS over TLS is managed in a later release"},
	{"tls-service-pem", "certificates are managed in a later release"},
	{"tls-service-key", "certificates are managed in a later release"},
	{"access-control", "an access rule can lock the operator out"},
	{"num-threads", "a thread change needs a restart"},
	{"so-reuseport", "needs a restart"},
	{"do-ip4", "changes the listeners"}, {"do-ip6", "changes the listeners"}, {"do-udp", "changes the listeners"}, {"do-tcp", "changes the listeners"},
	{"auto-trust-anchor-file", "the DNSSEC trust anchor is never edited here"},
	{"trust-anchor-file", "the DNSSEC trust anchor is never edited here"},
	{"root-hints", "never edited here"},
	{"val-permissive-mode", "it would weaken DNSSEC validation"},
	{"chroot", "needs a restart"}, {"username", "needs a restart"},
}

// Catalog returns the editable options, in display order.
func Catalog() []CatalogEntry {
	out := make([]CatalogEntry, len(catalog))
	copy(out, catalog)
	return out
}

// ReadOnlyOptions returns the documented read-only list.
func ReadOnlyOptions() []ReadOnlyEntry { return append([]ReadOnlyEntry(nil), readOnly...) }

func catalogEntry(name string) (CatalogEntry, bool) {
	for _, c := range catalog {
		if c.Name == name {
			return c, true
		}
	}
	return CatalogEntry{}, false
}

// CatalogNames is the sorted list, for messages.
func CatalogNames() []string {
	var n []string
	for _, c := range catalog {
		n = append(n, c.Name)
	}
	sort.Strings(n)
	return n
}

// checkValue validates one requested value for the catalog and returns the canonical comparison value and the text to write.
func checkValue(name, v string) (canon, text string, err error) {
	c, ok := catalogEntry(name)
	switch {
	case !ok && multiValued[name]:
		return "", "", fmt.Errorf("this option accumulates across files and cannot be managed beside the operator's own settings")
	case !ok:
		for _, r := range readOnly {
			if r.Name == name {
				return "", "", fmt.Errorf("read-only: %s", r.Reason)
			}
		}
		return "", "", fmt.Errorf("not editable in this release; editable options: %s", strings.Join(CatalogNames(), ", "))
	}
	if strings.ContainsAny(v, "\r\n\"'#\x00") {
		return "", "", fmt.Errorf("the value contains characters that are not allowed")
	}
	canon, err = c.spec.canon(v)
	if err != nil {
		return "", "", err
	}
	text = strings.ToLower(strings.TrimSpace(v))
	if why, bad := c.Refuse[text]; bad {
		return "", "", fmt.Errorf("%s", why)
	}
	return canon, text, nil
}

// flagFor returns the privacy note for a value, if any.
func flagFor(name, text string) string {
	if c, ok := catalogEntry(name); ok {
		return c.Flag[text]
	}
	return ""
}
