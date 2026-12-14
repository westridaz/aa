package aghyaml

import (
	"strings"
	"testing"
)

const sample = `# AdGuard Home config
http:
  pprof:
    port: 6060
    enabled: false
  address: 0.0.0.0:3000
  session_ttl: 720h
users:
  - name: admin
    password: $2a$10$hash
dns:
  bind_hosts:
    - 0.0.0.0
  port: 53
  anonymize_client_ip: false
  ratelimit: 20
filtering:
  protection_enabled: true
schema_version: 29
`

func TestReadAndApply(t *testing.T) {
	b, err := Read([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if b.DNSPort != 53 || b.HTTPAddress != "0.0.0.0:3000" || len(b.DNSBindHosts) != 1 || b.DNSBindHosts[0] != "0.0.0.0" {
		t.Fatalf("read: %+v", b)
	}
	out, err := Apply([]byte(sample), Binds{DNSBindHosts: []string{"127.0.0.1", "::1"}, DNSPort: 5335, HTTPAddress: "127.0.0.1:3000"})
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, want := range []string{"# AdGuard Home config", "port: 5335", "- 127.0.0.1", "- ::1", "address: 127.0.0.1:3000", "ratelimit: 20", "schema_version: 29", "password: $2a$10$hash"} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	back, _ := Read(out)
	if back.DNSPort != 5335 || len(back.DNSBindHosts) != 2 || back.HTTPAddress != "127.0.0.1:3000" {
		t.Fatalf("round trip: %+v", back)
	}
}

func TestApplyCreatesMissingSections(t *testing.T) {
	out, err := Apply([]byte("schema_version: 29\n"), Binds{DNSBindHosts: []string{"0.0.0.0"}, DNSPort: 53, HTTPAddress: "0.0.0.0:3000"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Read(out)
	if b.DNSPort != 53 || b.HTTPAddress != "0.0.0.0:3000" {
		t.Fatalf("%+v\n%s", b, out)
	}
}

func TestSetUserPasswordReplacesTheHashAndKeepsTheRest(t *testing.T) {
	out, changed, err := SetUserPassword([]byte(sample), "admin", "$2b$10$newhashnewhash")
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	text := string(out)
	for _, want := range []string{"# AdGuard Home config", "password: $2b$10$newhashnewhash", "ratelimit: 20", "schema_version: 29", "- name: admin"} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "$2a$10$hash\n") {
		t.Errorf("the old hash is still there:\n%s", text)
	}
	again, changed, err := SetUserPassword(out, "admin", "$2b$10$newhashnewhash")
	if err != nil || changed || string(again) != text {
		t.Fatalf("second pass should be a no-op: changed=%v err=%v", changed, err)
	}
}

func TestSetUserPasswordAddsMissingUserAndSection(t *testing.T) {
	out, changed, err := SetUserPassword([]byte("users:\n  - name: other\n    password: $2a$10$x\nschema_version: 29\n"), "admin", "$2b$10$h")
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	text := string(out)
	if !strings.Contains(text, "name: other") || !strings.Contains(text, "name: admin") || !strings.Contains(text, "password: $2b$10$h") {
		t.Fatalf("users not as expected:\n%s", text)
	}
	out, changed, err = SetUserPassword([]byte("schema_version: 29\n"), "admin", "$2b$10$h")
	if err != nil || !changed || !strings.Contains(string(out), "users:") || !strings.Contains(string(out), "name: admin") {
		t.Fatalf("no users section: changed=%v err=%v\n%s", changed, err, out)
	}
}

func TestSetUserPasswordRefusesEmptyInput(t *testing.T) {
	if _, _, err := SetUserPassword([]byte(sample), "", "$2b$10$h"); err == nil {
		t.Fatal("empty name accepted")
	}
	if _, _, err := SetUserPassword([]byte(sample), "admin", ""); err == nil {
		t.Fatal("empty hash accepted")
	}
}

// ---- R3: the DoH backend policy ------------------------------------------------------

func TestDoHPolicyIsAppliedMinimallyAndIdempotently(t *testing.T) {
	out, changed, err := ApplyDoHBackendPolicy([]byte(sample))
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	p, err := ReadDoHPolicy(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Problems()) != 0 {
		t.Fatalf("still has problems: %v\n%s", p.Problems(), out)
	}
	// Everything that was not the policy is preserved, comments included.
	for _, keep := range []string{"# AdGuard Home config", "session_ttl: 720h", "anonymize_client_ip: false", "ratelimit: 20", "protection_enabled: true", "schema_version: 29", "$2a$10$hash"} {
		if !strings.Contains(string(out), keep) {
			t.Fatalf("lost %q:\n%s", keep, out)
		}
	}
	again, changed, err := ApplyDoHBackendPolicy(out)
	if err != nil || changed || string(again) != string(out) {
		t.Fatalf("not idempotent: changed=%v err=%v", changed, err)
	}
}

func TestDoHPolicyKeepsExistingTrustedProxies(t *testing.T) {
	in := sample + "tls:\n  enabled: true\n  server_name: dns.example.test\n  port_https: 0\n"
	in = strings.Replace(in, "  ratelimit: 20\n", "  ratelimit: 20\n  trusted_proxies:\n    - 203.0.113.0/24\n", 1)
	out, changed, err := ApplyDoHBackendPolicy([]byte(in))
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	p, _ := ReadDoHPolicy(out)
	if len(p.TrustedProxies) != 3 || p.TrustedProxies[0] != "203.0.113.0/24" {
		t.Fatalf("existing proxy not kept first: %v", p.TrustedProxies)
	}
	if !strings.Contains(string(out), "server_name: dns.example.test") || !strings.Contains(string(out), "enabled: true") {
		t.Fatalf("the user's TLS settings changed:\n%s", out)
	}
}

func TestDoHPolicyRefusesToChangeAnHTTPSAdminPort(t *testing.T) {
	in := sample + "tls:\n  enabled: true\n  port_https: 443\n"
	if _, _, err := ApplyDoHBackendPolicy([]byte(in)); err != ErrPortHTTPS {
		t.Fatalf("got %v", err)
	}
	p, _ := ReadDoHPolicy([]byte(in))
	found := false
	for _, x := range p.Problems() {
		found = found || x == ProblemPortHTTPSSet
	}
	if !found {
		t.Fatalf("the problem is not reported: %v", p.Problems())
	}
}

func TestDoHPolicyReportsEachProblem(t *testing.T) {
	p, err := ReadDoHPolicy([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(p.Problems(), ",")
	if got != ProblemUnencryptedDoHOff+","+ProblemLoopbackUntrusted {
		t.Fatalf("%q", got)
	}
	if p.HTTPAddress != "0.0.0.0:3000" {
		t.Fatalf("admin address %q", p.HTTPAddress)
	}
}

func TestDoHPolicyRejectsABrokenFile(t *testing.T) {
	if _, _, err := ApplyDoHBackendPolicy([]byte("- a\n- b\n")); err == nil {
		t.Fatal("a list document was accepted")
	}
	if _, _, err := ApplyDoHBackendPolicy([]byte("a: [unterminated")); err == nil {
		t.Fatal("invalid YAML was accepted")
	}
}

// ---- R5: AdGuard Home's encrypted listeners -------------------------------------------

var encWant = EncryptedSettings{ServerName: "dns-test.example.test", CertPath: "/var/lib/adguard-admin-agent/certs/live/fullchain.pem",
	KeyPath: "/var/lib/adguard-admin-agent/certs/live/privkey.pem", DoTPort: 853, DoQPort: 853}

func TestEncryptedListenersAreAppliedMinimallyAndIdempotently(t *testing.T) {
	in := sample + "tls:\n  enabled: false\n  port_https: 0\n  allow_unencrypted_doh: true\n  force_https: false\n"
	out, changed, err := ApplyEncryptedListeners([]byte(in), encWant)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	st, err := ReadEncrypted(out)
	if err != nil {
		t.Fatal(err)
	}
	if p := st.Problems(encWant); len(p) != 0 {
		t.Fatalf("%v\n%s", p, out)
	}
	for _, keep := range []string{"# AdGuard Home config", "$2a$10$hash", "ratelimit: 20", "allow_unencrypted_doh: true", "force_https: false", "schema_version: 29"} {
		if !strings.Contains(string(out), keep) {
			t.Fatalf("lost %q:\n%s", keep, out)
		}
	}
	again, changed, err := ApplyEncryptedListeners(out, encWant)
	if err != nil || changed || string(again) != string(out) {
		t.Fatalf("not idempotent: %v %v", changed, err)
	}
}

func TestEncryptedListenersCreateTheTLSSectionWhenAbsent(t *testing.T) {
	out, changed, err := ApplyEncryptedListeners([]byte(sample), encWant)
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	st, _ := ReadEncrypted(out)
	if len(st.Problems(encWant)) != 0 || !strings.Contains(string(out), "$2a$10$hash") {
		t.Fatalf("%v\n%s", st.Problems(encWant), out)
	}
}

func TestEncryptedListenersRefuseAnHTTPSAdminPortAndEmbeddedMaterial(t *testing.T) {
	if _, _, err := ApplyEncryptedListeners([]byte(sample+"tls:\n  port_https: 443\n"), encWant); err != ErrPortHTTPS {
		t.Fatalf("%v", err)
	}
	for _, key := range []string{"certificate_chain: abc", "private_key: abc"} {
		in := sample + "tls:\n  enabled: true\n  " + key + "\n"
		out, _, err := ApplyEncryptedListeners([]byte(in), encWant)
		if err != ErrEmbeddedMaterial || out != nil {
			t.Fatalf("%s: %v", key, err)
		}
	}
	for _, bad := range []EncryptedSettings{{}, {ServerName: "x", CertPath: "/c", KeyPath: "/k", DoTPort: 0}, {ServerName: "x", CertPath: "/c", KeyPath: "/k", DoTPort: 853, DoQPort: 70000}} {
		if _, _, err := ApplyEncryptedListeners([]byte(sample), bad); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
}

func TestEncryptedProblemsAreReported(t *testing.T) {
	in := sample + "tls:\n  enabled: true\n  server_name: other.example.test\n  port_dns_over_tls: 8853\n  certificate_path: /etc/old.pem\n"
	st, _ := ReadEncrypted([]byte(in))
	got := strings.Join(st.Problems(encWant), ",")
	want := ProblemServerName + "," + ProblemCertPath + "," + ProblemKeyPath + "," + ProblemDoTPort + "," + ProblemDoQPort
	if got != want {
		t.Fatalf("%q != %q", got, want)
	}
	if _, _, err := ApplyEncryptedListeners([]byte("- a\n"), encWant); err == nil {
		t.Fatal("a list document was accepted")
	}
}
