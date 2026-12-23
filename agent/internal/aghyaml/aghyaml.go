// Package aghyaml edits the three AdGuardHome.yaml settings a bind change
// needs, leaving everything else in the file untouched.
package aghyaml

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Binds is what the agent reads and writes.
type Binds struct {
	DNSBindHosts []string
	DNSPort      int
	HTTPAddress  string // "host:port"
}

// Read parses the current values.
func Read(raw []byte) (Binds, error) {
	var doc struct {
		DNS struct {
			BindHosts []string `yaml:"bind_hosts"`
			Port      int      `yaml:"port"`
		} `yaml:"dns"`
		HTTP struct {
			Address string `yaml:"address"`
		} `yaml:"http"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return Binds{}, err
	}
	return Binds{DNSBindHosts: doc.DNS.BindHosts, DNSPort: doc.DNS.Port, HTTPAddress: doc.HTTP.Address}, nil
}

// Lookup is what AdGuard Home's configuration says about finding and using upstreams (R6.4.4).
type Lookup struct {
	HostsFile bool     // it uses the hosts file (its default)
	Upstreams []string // every upstream, fallback and private upstream it names
	File      string   // upstream_dns_file, when set
}

// ReadLookup reads it.
func ReadLookup(raw []byte) (Lookup, error) {
	var doc struct {
		DNS struct {
			HostsFile *bool    `yaml:"hostsfile_enabled"`
			Upstream  []string `yaml:"upstream_dns"`
			Fallback  []string `yaml:"fallback_dns"`
			Private   []string `yaml:"local_ptr_upstreams"`
			File      string   `yaml:"upstream_dns_file"`
		} `yaml:"dns"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return Lookup{}, err
	}
	l := Lookup{HostsFile: doc.DNS.HostsFile == nil || *doc.DNS.HostsFile, File: doc.DNS.File}
	l.Upstreams = append(append(append(l.Upstreams, doc.DNS.Upstream...), doc.DNS.Fallback...), doc.DNS.Private...)
	return l, nil
}

// Apply rewrites raw with the given binds, preserving the rest of the document
// (comments included, thanks to the yaml.v3 node API).
func Apply(raw []byte, b Binds) ([]byte, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, err
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return nil, fmt.Errorf("AdGuardHome.yaml is not a mapping document")
	}
	top := root.Content[0]
	if top.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("AdGuardHome.yaml top level is not a mapping")
	}
	dns := ensureMap(top, "dns")
	hosts := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, h := range b.DNSBindHosts {
		hosts.Content = append(hosts.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: h})
	}
	setKey(dns, "bind_hosts", hosts)
	setKey(dns, "port", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: fmt.Sprint(b.DNSPort)})
	httpm := ensureMap(top, "http")
	setKey(httpm, "address", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: b.HTTPAddress})
	return yaml.Marshal(&root)
}

// ApplyFile reads, edits and writes a file in place (mode preserved).
func ApplyFile(path string, b Binds) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	out, err := Apply(raw, b)
	if err != nil {
		return err
	}
	return os.WriteFile(path, out, st.Mode().Perm())
}

// SetUserPassword makes `hash` (a bcrypt hash) the password of the AdGuard
// user `name`, adding the user when the file has none by that name. The rest of
// the document is preserved. It reports whether anything changed.
func SetUserPassword(raw []byte, name, hash string) ([]byte, bool, error) {
	if name == "" || hash == "" {
		return nil, false, fmt.Errorf("a user name and a password hash are required")
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, false, err
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, false, fmt.Errorf("AdGuardHome.yaml is not a mapping document")
	}
	top := root.Content[0]
	var users *yaml.Node
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value == "users" {
			if top.Content[i+1].Kind != yaml.SequenceNode {
				top.Content[i+1] = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			}
			users = top.Content[i+1]
			break
		}
	}
	if users == nil {
		users = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		top.Content = append(top.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "users"}, users)
	}
	scalar := func(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }
	for _, u := range users.Content {
		if u.Kind != yaml.MappingNode {
			continue
		}
		var cur *yaml.Node
		match := false
		for i := 0; i+1 < len(u.Content); i += 2 {
			switch u.Content[i].Value {
			case "name":
				match = u.Content[i+1].Value == name
			case "password":
				cur = u.Content[i+1]
			}
		}
		if !match {
			continue
		}
		if cur != nil && cur.Value == hash {
			return raw, false, nil
		}
		setKey(u, "password", scalar(hash))
		out, err := yaml.Marshal(&root)
		return out, err == nil, err
	}
	entry := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	entry.Content = append(entry.Content, scalar("name"), scalar(name), scalar("password"), scalar(hash))
	users.Content = append(users.Content, entry)
	out, err := yaml.Marshal(&root)
	return out, err == nil, err
}

// SetUserPasswordFile applies SetUserPassword to a file in place (mode kept).
func SetUserPasswordFile(path, name, hash string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	st, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	out, changed, err := SetUserPassword(raw, name, hash)
	if err != nil || !changed {
		return false, err
	}
	return true, os.WriteFile(path, out, st.Mode().Perm())
}

func ensureMap(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			if m.Content[i+1].Kind != yaml.MappingNode {
				m.Content[i+1] = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			}
			return m.Content[i+1]
		}
	}
	k := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	v := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	m.Content = append(m.Content, k, v)
	return v
}

func setKey(m *yaml.Node, key string, val *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			// Keep the comment attached to the key line.
			val.HeadComment = m.Content[i+1].HeadComment
			val.LineComment = m.Content[i+1].LineComment
			m.Content[i+1] = val
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, val)
}
