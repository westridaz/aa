package aghyaml

// AdGuard Home's own encrypted listeners (DoT and DoQ) and the certificate files they use (R5).
//
// AdGuard Home reloads certificates it was given by file path when those files change, so the
// integration needs no reload call: tls.certificate_path / tls.private_key_path point at the
// agent's certificate store (the LIVE generation link), never at the receiver's raw files, and
// the agent replaces the generation atomically only with a validated renewal. Editing is minimal
// and in place; the file's other keys, comments and ordering are untouched. Two situations are
// refused instead of rewritten, because rewriting them would silently change something the
// operator owns:
//   - tls.port_https set: AdGuard Home would serve its administration interface on that port;
//   - an embedded certificate_chain or private_key: those take precedence over the paths, so the
//     store would be ignored while looking configured.

import (
	"errors"
	"fmt"
	"strconv"

	"gopkg.in/yaml.v3"
)

// EncryptedSettings is what the agent wants in the tls: section.
type EncryptedSettings struct {
	ServerName string
	CertPath   string
	KeyPath    string
	DoTPort    int // tls.port_dns_over_tls
	DoQPort    int // tls.port_dns_over_quic (0 = off)
}

// EncryptedState is what the file says today.
type EncryptedState struct {
	Enabled      bool
	ServerName   string
	CertPath     string
	KeyPath      string
	DoTPort      int
	DoQPort      int
	PortHTTPS    int
	EmbeddedCert bool
	EmbeddedKey  bool
}

// Problem classes for the encrypted listeners (a fixed vocabulary).
const (
	ProblemTLSDisabled      = "tls_disabled"
	ProblemServerName       = "server_name_differs"
	ProblemCertPath         = "certificate_path_differs"
	ProblemKeyPath          = "private_key_path_differs"
	ProblemDoTPort          = "dot_port_differs"
	ProblemDoQPort          = "doq_port_differs"
	ProblemEmbeddedMaterial = "embedded_certificate_or_key"
)

var (
	// ErrEmbeddedMaterial is returned instead of overriding an operator's embedded certificate or key.
	ErrEmbeddedMaterial = errors.New("tls.certificate_chain or tls.private_key is set in AdGuardHome.yaml: it takes precedence over the certificate paths, so the agent's certificate store would be ignored; clear it first")
)

// ReadEncrypted parses the tls: section; absent keys read as their zero value.
func ReadEncrypted(raw []byte) (EncryptedState, error) {
	var doc struct {
		TLS struct {
			Enabled     bool   `yaml:"enabled"`
			ServerName  string `yaml:"server_name"`
			PortHTTPS   int    `yaml:"port_https"`
			PortDoT     int    `yaml:"port_dns_over_tls"`
			PortDoQ     int    `yaml:"port_dns_over_quic"`
			CertChain   string `yaml:"certificate_chain"`
			PrivateKey  string `yaml:"private_key"`
			CertPath    string `yaml:"certificate_path"`
			PrivKeyPath string `yaml:"private_key_path"`
		} `yaml:"tls"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return EncryptedState{}, err
	}
	t := doc.TLS
	return EncryptedState{Enabled: t.Enabled, ServerName: t.ServerName, CertPath: t.CertPath, KeyPath: t.PrivKeyPath,
		DoTPort: t.PortDoT, DoQPort: t.PortDoQ, PortHTTPS: t.PortHTTPS, EmbeddedCert: t.CertChain != "", EmbeddedKey: t.PrivateKey != ""}, nil
}

// Problems lists how the file differs from the wanted settings.
func (s EncryptedState) Problems(w EncryptedSettings) []string {
	var out []string
	if !s.Enabled {
		out = append(out, ProblemTLSDisabled)
	}
	if s.ServerName != w.ServerName {
		out = append(out, ProblemServerName)
	}
	if s.CertPath != w.CertPath {
		out = append(out, ProblemCertPath)
	}
	if s.KeyPath != w.KeyPath {
		out = append(out, ProblemKeyPath)
	}
	if s.DoTPort != w.DoTPort {
		out = append(out, ProblemDoTPort)
	}
	if s.DoQPort != w.DoQPort {
		out = append(out, ProblemDoQPort)
	}
	if s.EmbeddedCert || s.EmbeddedKey {
		out = append(out, ProblemEmbeddedMaterial)
	}
	if s.PortHTTPS != 0 {
		out = append(out, ProblemPortHTTPSSet)
	}
	return out
}

// ApplyEncryptedListeners returns raw with the encrypted listener settings applied. changed is false,
// and the bytes are raw itself, when the file already matches. It refuses a file with tls.port_https
// set or with embedded certificate material, untouched.
func ApplyEncryptedListeners(raw []byte, w EncryptedSettings) ([]byte, bool, error) {
	if w.ServerName == "" || w.CertPath == "" || w.KeyPath == "" || w.DoTPort < 1 || w.DoTPort > 65535 || w.DoQPort < 0 || w.DoQPort > 65535 {
		return nil, false, errors.New("incomplete encrypted listener settings")
	}
	cur, err := ReadEncrypted(raw)
	if err != nil {
		return nil, false, err
	}
	if cur.PortHTTPS != 0 {
		return nil, false, ErrPortHTTPS
	}
	if cur.EmbeddedCert || cur.EmbeddedKey {
		return nil, false, ErrEmbeddedMaterial
	}
	if len(cur.Problems(w)) == 0 {
		return raw, false, nil
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, false, err
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, false, errors.New("AdGuardHome.yaml is not a mapping document")
	}
	tls := ensureMap(root.Content[0], "tls")
	str := func(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }
	num := func(v int) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(v)} }
	setKey(tls, "enabled", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
	setKey(tls, "server_name", str(w.ServerName))
	setKey(tls, "port_dns_over_tls", num(w.DoTPort))
	setKey(tls, "port_dns_over_quic", num(w.DoQPort))
	setKey(tls, "certificate_path", str(w.CertPath))
	setKey(tls, "private_key_path", str(w.KeyPath))
	out, err := yaml.Marshal(&root)
	if err != nil {
		return nil, false, fmt.Errorf("render AdGuardHome.yaml: %w", err)
	}
	return out, true, nil
}
