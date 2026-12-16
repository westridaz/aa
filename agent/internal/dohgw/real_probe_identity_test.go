//go:build realadguard

package dohgw

// R6.2.7: the gateway's readiness probe as an identified client of a REAL AdGuard Home, on both pinned releases.
// Needs AGH_BIN_CURRENT and AGH_BIN_LEGACY; runs in the dedicated CI job only.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"adguard-admin/agent/internal/aghreal"
	"adguard-admin/agent/internal/aghyaml"
)

const (
	probeID    = "aa-health-probe"
	probeName  = "AdGuard Admin health check"
	apiUser    = "admin"
	apiPass    = "probe-test-pw"
	apiBcrypt  = "$2b$10$tMv5dxYrHMilar/z7TNBFuZLgbHIeTPefwKzIAJbXjMS7O7SKemsu"
	aghDefHash = "$2a$10$QXZyXw0yS9r2y9bYk2n8IuGq6Q1kU6lZCjk0qlZtqkyJmZJ0oV2Zy"
)

// apiBackend is realBackend with a password the test knows, so the control API can be used.
func apiBackend(t *testing.T, env string, schema int) *aghreal.Instance {
	t.Helper()
	i := aghreal.New(t, aghreal.Binary(t, env), schema, "")
	raw, err := os.ReadFile(i.YAML)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(aghDefHash), []byte(apiBcrypt), 1)
	// The minimal test configuration carries neither section, and an absent one means "off": a real instance has both on.
	// The default upstream is a dead port, and AdGuard Home does not log a query it could not resolve: give it an
	// upstream that answers every query, so probes and ordinary queries are real, completed lookups.
	raw = bytes.Replace(raw, []byte("    - 127.0.0.1:9\n"), []byte("    - "+echoUpstream(t)+"\n"), 1)
	raw = append(raw, []byte("querylog:\n  enabled: true\n  file_enabled: true\n  interval: 24h\n  size_memory: 1000\nstatistics:\n  enabled: true\n  interval: 24h\n")...)
	if err := os.WriteFile(i.YAML, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	i.BringUp(true)
	ctx := context.Background()
	if err := i.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	next, changed, err := aghyaml.ApplyDoHBackendPolicy(i.Read())
	if err != nil || !changed {
		t.Fatalf("apply: changed=%v err=%v", changed, err)
	}
	if err := os.WriteFile(i.YAML, next, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := i.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := i.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	return i
}

// echoUpstream serves UDP DNS on a loopback port and answers every query with an empty NOERROR response.
func echoUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n >= 12 {
				r := append([]byte(nil), buf[:n]...)
				r[2], r[3] = 0x81, 0x80
				_, _ = pc.WriteTo(r, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

type agh struct {
	t *testing.T
	i *aghreal.Instance
}

func (a agh) api(method, path string, body any) (int, []byte) {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, a.i.WebBase()+path, rd)
	req.SetBasicAuth(apiUser, apiPass)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (a agh) stats() int {
	a.t.Helper()
	_, b := a.api("GET", "/control/stats", nil)
	var s struct {
		N int `json:"num_dns_queries"`
	}
	_ = json.Unmarshal(b, &s)
	return s.N
}

// logged counts entries in AdGuard Home's own query log whose client_id is id, and total entries.
func (a agh) logged(id string) (withID, total int) {
	a.t.Helper()
	code, b := a.api("GET", "/control/querylog?limit=500", nil)
	if code != 200 {
		a.t.Fatalf("querylog: %d %s", code, b)
	}
	var l struct {
		Data []struct {
			ClientID string `json:"client_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(b, &l)
	for _, e := range l.Data {
		if e.ClientID == id {
			withID++
		}
	}
	return withID, len(l.Data)
}

func (a agh) clients() []map[string]any {
	a.t.Helper()
	_, b := a.api("GET", "/control/clients", nil)
	var c struct {
		Clients []map[string]any `json:"clients"`
	}
	_ = json.Unmarshal(b, &c)
	return c.Clients
}

func (a agh) doh(path string, name string) int {
	a.t.Helper()
	resp, err := http.Post(a.i.WebBase()+path, "application/dns-message", bytes.NewReader(aghreal.Query(0x4141, name)))
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func managedClient(logIgnore, statsIgnore bool) map[string]any {
	return map[string]any{"name": probeName, "ids": []string{probeID}, "use_global_settings": true, "use_global_blocked_services": true,
		"filtering_enabled": true, "parental_enabled": false, "safebrowsing_enabled": false, "safesearch_enabled": false,
		"tags": []string{}, "upstreams": []string{}, "ignore_querylog": logIgnore, "ignore_statistics": statsIgnore}
}

func eventually(t *testing.T, what string, d time.Duration, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("timed out: %s", what)
}

func TestRealProbeIdentityExcludesOnlyTheProbeOnBothReleases(t *testing.T) {
	for _, f := range []struct {
		name, env string
		schema    int
	}{{"v1.0.2 schema 35", "AGH_BIN_CURRENT", 35}, {"v0.107.73 schema 33", "AGH_BIN_LEGACY", 33}} {
		t.Run(f.name, func(t *testing.T) {
			a := agh{t, apiBackend(t, f.env, f.schema)}
			ctx := context.Background()
			// An operator-made client that must survive everything below untouched.
			operator := map[string]any{"name": "Kitchen tablet", "ids": []string{"192.0.2.99"}, "use_global_settings": false, "use_global_blocked_services": true,
				"filtering_enabled": true, "parental_enabled": false, "safebrowsing_enabled": false, "safesearch_enabled": false,
				"tags": []string{}, "upstreams": []string{}, "ignore_querylog": true, "ignore_statistics": false}
			if code, b := a.api("POST", "/control/clients/add", operator); code != 200 {
				t.Fatalf("operator client: %d %s", code, b)
			}
			g := startGateway(t, func(c *Config) {
				c.Listen = []string{fmt.Sprintf("127.0.0.2:%d", freePort(t))}
				c.Upstream = a.i.WebBase()
				c.AdminPorts = []int{a.i.WebPort}
				c.ProbeClientID = probeID
			})
			// 1. The identified probe works with NO persistent client at all: identified, ready, and (still) logged.
			eventually(t, "identified probe", 10*time.Second, func() bool { p := g.s.Status().Probe; return p != nil && p.Identity == "identified" })
			if g.s.Status().State != "ready" {
				t.Fatalf("%+v", g.s.Status())
			}
			eventually(t, "probes are logged before the client exists", 10*time.Second, func() bool { n, _ := a.logged(probeID); return n > 0 })

			// 2. Provision the managed client: exclusion from the native log and statistics, ordinary traffic untouched.
			if code, b := a.api("POST", "/control/clients/add", managedClient(true, true)); code != 200 {
				t.Fatalf("add: %d %s", code, b)
			}
			time.Sleep(1500 * time.Millisecond) // let in-flight probes land
			logBefore, _ := a.logged(probeID)
			statsBefore := a.stats()
			// ordinary queries: through the gateway (client path, plain /dns-query), direct with another ClientID, and a plain one
			resp := doPOST(t, g.client(false), aghreal.Query(0x5151, aghreal.RewriteName))
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatal(resp.StatusCode)
			}
			if code := a.doh("/dns-query/other-client", aghreal.RewriteName); code != 200 {
				t.Fatal(code)
			}
			if code := a.doh("/dns-query", aghreal.RewriteName); code != 200 {
				t.Fatal(code)
			}
			time.Sleep(2 * time.Second) // ~20 probes at the test interval
			if n, _ := a.logged(probeID); n != logBefore {
				t.Fatalf("probe entries kept being logged: %d -> %d", logBefore, n)
			}
			if d := a.stats() - statsBefore; d != 3 {
				t.Fatalf("statistics counted %d queries, want exactly the 3 ordinary ones (probes must not count)", d)
			}
			if st := g.s.Status(); st.State != "ready" || st.Probe.Identity != "identified" {
				t.Fatalf("%+v %+v", st, st.Probe)
			}
			if n, _ := a.logged("other-client"); n == 0 {
				t.Fatal("ordinary ClientID queries must stay visible in the query log")
			}

			// 3. Persistence across an AdGuard Home restart; the gateway recovers and exclusion still holds.
			if err := a.i.Stop(ctx); err != nil {
				t.Fatal(err)
			}
			g.waitState(t, "not_ready") // an unreachable backend is still detected
			if err := a.i.Start(ctx); err != nil {
				t.Fatal(err)
			}
			if err := a.i.Wait(ctx); err != nil {
				t.Fatal(err)
			}
			g.waitState(t, "ready")
			found := 0
			for _, c := range a.clients() {
				if c["name"] == probeName {
					found++
					if c["ignore_querylog"] != true || c["ignore_statistics"] != true {
						t.Fatalf("flags lost: %v", c)
					}
				}
			}
			if found != 1 {
				t.Fatalf("managed client count %d", found)
			}
			s0 := a.stats()
			time.Sleep(1500 * time.Millisecond)
			if d := a.stats() - s0; d != 0 {
				t.Fatalf("after a restart %d probe queries were counted", d)
			}

			// 4. Access lists: read-only for us. An allow-list that does not admit the ID refuses the identified probe;
			// readiness is decided by the plain probe exactly as before, and the identity is reported as refused.
			if code, b := a.api("POST", "/control/access/set", map[string]any{"allowed_clients": []string{"192.0.2.250"}, "disallowed_clients": []string{}, "blocked_hosts": []string{}}); code != 200 {
				t.Fatalf("access: %d %s", code, b)
			}
			eventually(t, "identity reported refused", 10*time.Second, func() bool { return g.s.Status().Probe.Identity == "refused" })
			if g.s.Status().State != "ready" {
				t.Fatalf("an access list on the identity must not change readiness: %+v", g.s.Status())
			}
			if code, b := a.api("POST", "/control/access/set", map[string]any{"allowed_clients": []string{probeID}, "disallowed_clients": []string{}, "blocked_hosts": []string{}}); code != 200 {
				t.Fatalf("access: %d %s", code, b)
			}
			eventually(t, "identity admitted by the allow-list", 10*time.Second, func() bool { return g.s.Status().Probe.Identity == "identified" })
			if code, b := a.api("POST", "/control/access/set", map[string]any{"allowed_clients": []string{}, "disallowed_clients": []string{probeID}, "blocked_hosts": []string{}}); code != 200 {
				t.Fatalf("access: %d %s", code, b)
			}
			eventually(t, "identity denied by the deny-list", 10*time.Second, func() bool { return g.s.Status().Probe.Identity == "refused" })
			if code, b := a.api("POST", "/control/access/set", map[string]any{"allowed_clients": []string{}, "disallowed_clients": []string{}, "blocked_hosts": []string{}}); code != 200 {
				t.Fatalf("access: %d %s", code, b)
			}
			eventually(t, "identity back", 10*time.Second, func() bool { return g.s.Status().Probe.Identity == "identified" })

			// 5. Turning the exclusion off restores logging and counting.
			upd := map[string]any{"name": probeName, "data": managedClient(false, false)}
			if code, b := a.api("POST", "/control/clients/update", upd); code != 200 {
				t.Fatalf("update: %d %s", code, b)
			}
			time.Sleep(500 * time.Millisecond)
			s1, n1 := a.stats(), 0
			n1, _ = a.logged(probeID)
			time.Sleep(2 * time.Second)
			if a.stats()-s1 < 5 {
				t.Fatalf("with the exclusion off probes should be counted again, delta %d", a.stats()-s1)
			}
			if n2, _ := a.logged(probeID); n2 <= n1 {
				t.Fatal("with the exclusion off probes should be logged again")
			}

			// 6. The operator's client is exactly as it was.
			var seen bool
			for _, c := range a.clients() {
				if c["name"] == "Kitchen tablet" {
					seen = true
					if c["ignore_querylog"] != true || c["ignore_statistics"] != false || c["use_global_settings"] != false || strings.Join(toStrings(c["ids"]), ",") != "192.0.2.99" {
						t.Fatalf("operator client changed: %v", c)
					}
				}
			}
			if !seen {
				t.Fatal("operator client lost")
			}
			// 7. Removing the managed client leaves the identity working (still identified, simply logged).
			if code, b := a.api("POST", "/control/clients/delete", map[string]any{"name": probeName}); code != 200 {
				t.Fatalf("delete: %d %s", code, b)
			}
			time.Sleep(500 * time.Millisecond)
			if g.s.Status().State != "ready" || g.s.Status().Probe.Identity != "identified" {
				t.Fatalf("%+v", g.s.Status())
			}
		})
	}
}

func toStrings(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, fmt.Sprint(x))
		}
	}
	return out
}
