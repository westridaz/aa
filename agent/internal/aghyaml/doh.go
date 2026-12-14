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

// DoHPolicy is what the file says today.
type DoHPolicy struct {
	AllowUnencryptedDoH bool
	TrustedProxies      []string
	PortHTTPS           int
	HTTPAddress         string
}

// Policy problem classes (a fixed vocabulary).
const (
	ProblemUnencryptedDoHOff = "allow_unencrypted_doh_off"
	ProblemLoopbackUntrusted = "loopback_not_a_trusted_proxy"
	ProblemPortHTTPSSet      = "tls_port_https_set"
)

// ReadDoHPolicy parses the current values; absent keys read as their zero value.
func ReadDoHPolicy(raw []byte) (DoHPolicy, error) {
	var doc struct {
		HTTP struct {
			Address string `yaml:"address"`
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
	return DoHPolicy{AllowUnencryptedDoH: doc.TLS.AllowUnencryptedDoH, TrustedProxies: doc.DNS.TrustedProxies,
		PortHTTPS: doc.TLS.PortHTTPS, HTTPAddress: doc.HTTP.Address}, nil
}

// Problems lists what stops the gateway from working or makes the file unsafe for it.
func (p DoHPolicy) Problems() []string {
	var out []string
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

// ApplyDoHBackendPolicy returns raw with tls.allow_unencrypted_doh true and the loopback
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
		tls := ensureMap(top, "tls")
		setKey(tls, "allow_unencrypted_doh", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(true)})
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
