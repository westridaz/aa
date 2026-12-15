package aghyaml

import (
	"errors"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// R6.2.2: the plain-HTTP DoH switch moved with schema 34 (v0.107.74). AdGuard Home v1.0.x (schema 35)
// silently drops tls.allow_unencrypted_doh when it rewrites the file, which is the live failure.

const schema35 = `# AdGuard Home config
http:
  pprof:
    port: 6060
    enabled: false
  address: 127.0.0.1:3000
  session_ttl: 720h
  doh:
    routes:
      - GET /dns-query
      - POST /dns-query
      - GET /dns-query/{ClientID}
      - POST /dns-query/{ClientID}
    insecure_enabled: false
users:
  - name: admin
    password: $2a$10$hash
dns:
  bind_hosts:
    - 0.0.0.0
  port: 53
  trusted_proxies:
    - 192.0.2.1/32
  ratelimit: 20
tls:
  enabled: true
  server_name: dns.example.net
  port_https: 0
  port_dns_over_tls: 853
  certificate_path: /var/lib/c/live/fullchain.pem
  private_key_path: /var/lib/c/live/privkey.pem
filters:
  - enabled: true
    url: https://example.org/list.txt
    name: list
    id: 1
schema_version: 35
`

func schemaDoc(v string) string {
	return strings.Replace(schema35, "schema_version: 35", "schema_version: "+v, 1)
}

func TestSettingMovesAtSchema34(t *testing.T) {
	for v, want := range map[int]string{23: SettingLegacy, 29: SettingLegacy, 33: SettingLegacy, 34: SettingHTTP, 35: SettingHTTP} {
		if got := SettingFor(v); got != want {
			t.Errorf("schema %d: %s, want %s", v, got, want)
		}
	}
}

func TestSchema35ReadsTheHTTPDoHSwitch(t *testing.T) {
	p, err := ReadDoHPolicy([]byte(schema35))
	if err != nil || p.SchemaVersion != 35 || p.Setting != SettingHTTP || p.AllowUnencryptedDoH {
		t.Fatalf("%+v %v", p, err)
	}
	on := strings.Replace(schema35, "insecure_enabled: false", "insecure_enabled: true", 1)
	p, _ = ReadDoHPolicy([]byte(on))
	if !p.AllowUnencryptedDoH {
		t.Fatal("insecure_enabled true must read as enabled")
	}
	// A stale legacy key in a schema-35 file is not the switch.
	stale := strings.Replace(schema35, "port_https: 0", "port_https: 0\n  allow_unencrypted_doh: true", 1)
	p, _ = ReadDoHPolicy([]byte(stale))
	if p.AllowUnencryptedDoH {
		t.Fatal("the legacy key must not count under schema 35")
	}
}

func TestSchema35ApplyWritesOnlyTheNewKeyAndKeepsEverythingElse(t *testing.T) {
	out, changed, err := ApplyDoHBackendPolicy([]byte(schema35))
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	text := string(out)
	if strings.Contains(text, "allow_unencrypted_doh") {
		t.Fatalf("the legacy key must not be written under schema 35:\n%s", text)
	}
	var doc struct {
		HTTP struct {
			Address string `yaml:"address"`
			DoH     struct {
				Insecure bool     `yaml:"insecure_enabled"`
				Routes   []string `yaml:"routes"`
			} `yaml:"doh"`
		} `yaml:"http"`
		DNS struct {
			Proxies []string `yaml:"trusted_proxies"`
		} `yaml:"dns"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	if !doc.HTTP.DoH.Insecure || len(doc.HTTP.DoH.Routes) != 4 || doc.HTTP.DoH.Routes[0] != "GET /dns-query" {
		t.Fatalf("routes and switch: %+v", doc.HTTP.DoH)
	}
	if got := strings.Join(doc.DNS.Proxies, ","); got != "192.0.2.1/32,127.0.0.0/8,::1/128" {
		t.Fatalf("existing trusted proxy kept, loopback added: %s", got)
	}
	for _, keep := range []string{"# AdGuard Home config", "session_ttl: 720h", "$2a$10$hash", "ratelimit: 20", "port_dns_over_tls: 853",
		"certificate_path: /var/lib/c/live/fullchain.pem", "url: https://example.org/list.txt", "schema_version: 35", "pprof:"} {
		if !strings.Contains(text, keep) {
			t.Errorf("lost %q:\n%s", keep, text)
		}
	}
	if p, _ := ReadDoHPolicy(out); len(p.Problems()) != 0 {
		t.Fatalf("problems after apply: %v", p.Problems())
	}
}

func TestSchema34And35ApplyIsIdempotent(t *testing.T) {
	for _, v := range []string{"34", "35"} {
		once, changed, err := ApplyDoHBackendPolicy([]byte(schemaDoc(v)))
		if err != nil || !changed {
			t.Fatal(v, err)
		}
		again, changed, err := ApplyDoHBackendPolicy(once)
		if err != nil || changed || string(again) != string(once) {
			t.Fatalf("schema %s: a second apply must change nothing (changed=%v err=%v)", v, changed, err)
		}
	}
}

func TestSchema35WithoutAnHTTPDoHSectionGetsOnlyTheSwitch(t *testing.T) {
	bare := "http:\n  address: 127.0.0.1:3000\ndns:\n  trusted_proxies:\n    - 127.0.0.0/8\n    - ::1/128\nschema_version: 35\n"
	out, changed, err := ApplyDoHBackendPolicy([]byte(bare))
	if err != nil || !changed || !strings.Contains(string(out), "insecure_enabled: true") || strings.Contains(string(out), "allow_unencrypted_doh") {
		t.Fatalf("%v %v\n%s", changed, err, out)
	}
}

func TestLegacySchemasStillUseTheTLSKey(t *testing.T) {
	legacy := strings.Replace(strings.Replace(schemaDoc("29"), "  doh:\n    routes:\n      - GET /dns-query\n      - POST /dns-query\n      - GET /dns-query/{ClientID}\n      - POST /dns-query/{ClientID}\n    insecure_enabled: false\n", "", 1), "port_https: 0", "port_https: 0\n  allow_unencrypted_doh: false", 1)
	out, changed, err := ApplyDoHBackendPolicy([]byte(legacy))
	if err != nil || !changed || !strings.Contains(string(out), "allow_unencrypted_doh: true") || strings.Contains(string(out), "insecure_enabled") {
		t.Fatalf("%v %v\n%s", changed, err, out)
	}
	if p, _ := ReadDoHPolicy(out); p.Setting != SettingLegacy || len(p.Problems()) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestUnsupportedAndMalformedSchemasAreRefusedUntouched(t *testing.T) {
	for name, tc := range map[string]struct{ doc, kind string }{
		"missing":   {"http:\n  address: 127.0.0.1:3000\n", SchemaMissing},
		"zero":      {"schema_version: 0\n", SchemaMissing},
		"negative":  {"schema_version: -3\n", SchemaMissing},
		"too old":   {"schema_version: 20\nhttp:\n  address: 127.0.0.1:3000\n", SchemaTooOld},
		"too new":   {schemaDoc("36"), SchemaTooNew},
		"far newer": {schemaDoc("99"), SchemaTooNew},
	} {
		out, changed, err := ApplyDoHBackendPolicy([]byte(tc.doc))
		var se *SchemaError
		if !errors.As(err, &se) || se.Kind != tc.kind || changed || out != nil {
			t.Errorf("%s: err=%v kind=%v changed=%v", name, err, se, changed)
		}
		if p, _ := ReadDoHPolicy([]byte(tc.doc)); !contains(p.Problems(), ProblemSchema) {
			t.Errorf("%s: problems must name the schema: %v", name, p.Problems())
		}
	}
	if _, err := ReadDoHPolicy([]byte("schema_version: [1, 2\n")); err == nil {
		t.Error("a document that is not YAML must be an error")
	}
	if _, err := ReadDoHPolicy([]byte("schema_version: banana\n")); err == nil {
		t.Error("a non-integer schema_version must be an error")
	}
}

func TestPortHTTPSIsStillRefusedAtEverySchema(t *testing.T) {
	for _, v := range []string{"29", "34", "35"} {
		doc := strings.Replace(schemaDoc(v), "port_https: 0", "port_https: 443", 1)
		if _, _, err := ApplyDoHBackendPolicy([]byte(doc)); !errors.Is(err, ErrPortHTTPS) {
			t.Errorf("schema %s: %v", v, err)
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
