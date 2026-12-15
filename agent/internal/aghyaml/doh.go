package aghyaml

// The AdGuardHome.yaml settings the restricted DoH gateway relies on (R3.1).
//
// The gateway forwards DNS messages to AdGuard Home's own /dns-query over loopback and
// states the client address in X-Forwarded-For. AdGuard Home honours that header only
// from a trusted proxy, and answers plain-HTTP DoH only when tls.allow_unencrypted_doh
// is set. Both settings are edited here, in place, leaving every other key, comment and
// ordering untouched. tls.port_https is never changed: a non-zero value makes AdGuard
// Home serve its administration interface (and DoH) over HTTPS on that port, so it is
// reported and refused instead of silently rewritten.

import (
	"errors"
	"fmt"
	"strconv"

	"gopkg.in/yaml.v3"
)

// LoopbackProxies are the networks the gateway connects from.
var LoopbackProxies = []string{"127.0.0.0/8", "::1/128"}

// Where the "answer plain-HTTP DoH" switch lives depends on the configuration schema. Verified against
// upstream's changelog (v0.107.74: "the schema version has changed from 33 to 34", tls.allow_unencrypted_doh
// moved to http.doh.insecure_enabled, routes added) and, for the released binaries, by the real-binary
// integration tests (agent/integration/adguardhome). AdGuard Home v1.0.x runs schema 35. Writing the wrong
// key is not harmless: AdGuard Home rewrites the file on start and silently drops the key it no longer
// knows, which is the R6.2.2 live failure.
const (
	SchemaMinSupported = 23 // http.address (the admin interface settings this package reads) exists from schema 23
	SchemaDoHMoved     = 34 // first schema with http.doh.insecure_enabled; tls.allow_unencrypted_doh is gone
	SchemaMaxVerified  = 35 // the newest schema verified (AdGuard Home v1.0.x); anything newer is refused, not guessed

	SettingLegacy = "tls.allow_unencrypted_doh"
	SettingHTTP   = "http.doh.insecure_enabled"
)

// SettingFor names the key that carries the switch in a schema.
func SettingFor(schema int) string {
	if schema >= SchemaDoHMoved {
		return SettingHTTP
	}
	return SettingLegacy
}

// DoHPolicy is what the file says today.
type DoHPolicy struct {
	// AllowUnencryptedDoH is the EFFECTIVE value of the schema's switch (see SettingFor); the name is kept
	// from the single-schema version of this type.
	AllowUnencryptedDoH bool
	TrustedProxies      []string
	PortHTTPS           int
	HTTPAddress         string
	SchemaVersion       int    // 0 when the file has none
	Setting             string // the key that carries the switch for SchemaVersion
}

// SchemaError says why a file's schema cannot be edited safely.
type SchemaError struct {
	Kind    string // SchemaMissing, SchemaTooOld, SchemaTooNew
	Version int
}

const (
	SchemaMissing = "schema_missing"
	SchemaTooOld  = "schema_too_old"
	SchemaTooNew  = "schema_unsupported_newer"
)

func (e *SchemaError) Error() string {
	switch e.Kind {
	case SchemaMissing:
		return "AdGuardHome.yaml has no valid schema_version: the agent will not guess where AdGuard Home keeps the DoH setting"
	case SchemaTooOld:
		return fmt.Sprintf("AdGuardHome.yaml has schema_version %d; the agent supports %d to %d: upgrade AdGuard Home first", e.Version, SchemaMinSupported, SchemaMaxVerified)
	default:
		return fmt.Sprintf("AdGuard Home configuration schema %d is newer than the newest this agent has verified (%d): the DoH setting cannot be edited safely; use a release of the agent that supports it", e.Version, SchemaMaxVerified)
	}
}

// SchemaError reports whether the schema is one this package may edit. Nil means yes.
func (p DoHPolicy) SchemaError() error {
	switch {
	case p.SchemaVersion <= 0:
		return &SchemaError{Kind: SchemaMissing}
	case p.SchemaVersion < SchemaMinSupported:
		return &SchemaError{Kind: SchemaTooOld, Version: p.SchemaVersion}
	case p.SchemaVersion > SchemaMaxVerified:
		return &SchemaError{Kind: SchemaTooNew, Version: p.SchemaVersion}
	}
	return nil
}

// Policy problem classes (a fixed vocabulary).
const (
	ProblemUnencryptedDoHOff = "allow_unencrypted_doh_off"
	ProblemLoopbackUntrusted = "loopback_not_a_trusted_proxy"
	ProblemPortHTTPSSet      = "tls_port_https_set"
	ProblemSchema            = "schema_unsupported"
)

// ReadDoHPolicy parses the current values; absent keys read as their zero value.
func ReadDoHPolicy(raw []byte) (DoHPolicy, error) {
	var doc struct {
		SchemaVersion int `yaml:"schema_version"`
		HTTP          struct {
			Address string `yaml:"address"`
			DoH     struct {
				InsecureEnabled bool `yaml:"insecure_enabled"`
			} `yaml:"doh"`
		} `yaml:"http"`
		DNS struct {
			TrustedProxies []string `yaml:"trusted_proxies"`
		} `yaml:"dns"`
		TLS struct {
			AllowUnencryptedDoH bool `yaml:"allow_unencrypted_doh"`
			PortHTTPS           int  `yaml:"port_https"`
		} `yaml:"tls"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return DoHPolicy{}, err
	}
	on := doc.TLS.AllowUnencryptedDoH
	if doc.SchemaVersion >= SchemaDoHMoved {
		on = doc.HTTP.DoH.InsecureEnabled
	}
	return DoHPolicy{AllowUnencryptedDoH: on, TrustedProxies: doc.DNS.TrustedProxies, PortHTTPS: doc.TLS.PortHTTPS,
		HTTPAddress: doc.HTTP.Address, SchemaVersion: doc.SchemaVersion, Setting: SettingFor(doc.SchemaVersion)}, nil
}

// Problems lists what stops the gateway from working or makes the file unsafe for it.
func (p DoHPolicy) Problems() []string {
	var out []string
	if p.SchemaError() != nil {
		out = append(out, ProblemSchema)
	}
	if !p.AllowUnencryptedDoH {
		out = append(out, ProblemUnencryptedDoHOff)
	}
	have := map[string]bool{}
	for _, t := range p.TrustedProxies {
		have[t] = true
	}
	for _, want := range LoopbackProxies {
		if !have[want] {
			out = append(out, ProblemLoopbackUntrusted)
			break
		}
	}
	if p.PortHTTPS != 0 {
		out = append(out, ProblemPortHTTPSSet)
	}
	return out
}

// ErrPortHTTPS is returned instead of changing tls.port_https.
var ErrPortHTTPS = errors.New("tls.port_https is set: AdGuard Home would serve its administration interface over HTTPS there; the agent does not change it, clear it first")

// ApplyDoHBackendPolicy returns raw with the schema's plain-HTTP DoH switch true (see SettingFor) and the loopback
// networks present in dns.trusted_proxies (existing entries are kept). changed is false,
// and the returned bytes are raw itself, when nothing needed to change. A file with
// tls.port_https set is refused untouched.
func ApplyDoHBackendPolicy(raw []byte) (out []byte, changed bool, err error) {
	cur, err := ReadDoHPolicy(raw)
	if err != nil {
		return nil, false, err
	}
	if cur.PortHTTPS != 0 {
		return nil, false, ErrPortHTTPS
	}
	if err := cur.SchemaError(); err != nil {
		return nil, false, err
	}
	needProxies := false
	for _, p := range cur.Problems() {
		if p == ProblemLoopbackUntrusted {
			needProxies = true
		}
	}
	if cur.AllowUnencryptedDoH && !needProxies {
		return raw, false, nil
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, false, err
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, false, errors.New("AdGuardHome.yaml is not a mapping document")
	}
	top := root.Content[0]
	if !cur.AllowUnencryptedDoH {
		on := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(true)}
		if cur.SchemaVersion >= SchemaDoHMoved {
			// Schema 34 and later: http.doh.insecure_enabled. Only this key is set; existing routes and
			// every other http setting are left exactly as they are, and the old tls key is NOT written.
			setKey(ensureMap(ensureMap(top, "http"), "doh"), "insecure_enabled", on)
		} else {
			setKey(ensureMap(top, "tls"), "allow_unencrypted_doh", on)
		}
	}
	if needProxies {
		dns := ensureMap(top, "dns")
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		have := map[string]bool{}
		for _, t := range cur.TrustedProxies {
			have[t] = true
			seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: t})
		}
		for _, t := range LoopbackProxies {
			if !have[t] {
				seq.Content = append(seq.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: t})
			}
		}
		setKey(dns, "trusted_proxies", seq)
	}
	b, err := yaml.Marshal(&root)
	if err != nil {
		return nil, false, fmt.Errorf("render AdGuardHome.yaml: %w", err)
	}
	return b, true, nil
}
