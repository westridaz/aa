//go:build realadguard

package dohgw

// The restricted DoH gateway in front of a REAL AdGuard Home (pinned upstream release), R6.2.2.
// Needs AGH_BIN_CURRENT and AGH_BIN_LEGACY; runs in the dedicated CI job only.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"adguard-admin/agent/internal/aghreal"
	"adguard-admin/agent/internal/aghyaml"
)

// realBackend brings a real AdGuard Home up with the agent's DoH policy applied and PERSISTED across a
// real restart, and returns it running.
func realBackend(t *testing.T, env string, schema int) *aghreal.Instance {
	t.Helper()
	i := aghreal.New(t, aghreal.Binary(t, env), schema, "")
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
	p, err := aghyaml.ReadDoHPolicy(i.Read())
	if err != nil || !p.AllowUnencryptedDoH || len(p.Problems()) != 0 {
		t.Fatalf("AdGuard Home did not keep the policy: %+v %v", p, err)
	}
	return i
}

func TestRealGatewayServesDoHAndDeniesManagement(t *testing.T) {
	for _, f := range []struct {
		name, env string
		schema    int
	}{{"v1.0.2 schema 35", "AGH_BIN_CURRENT", 35}, {"v0.107.73 schema 33", "AGH_BIN_LEGACY", 33}} {
		t.Run(f.name, func(t *testing.T) {
			ag := realBackend(t, f.env, f.schema)
			port := freePort(t)
			// The gateway listens on its own loopback address; AdGuard Home's web interface stays on 127.0.0.1.
			g := startGateway(t, func(c *Config) {
				c.Listen = []string{fmt.Sprintf("127.0.0.2:%d", port)}
				c.Upstream = ag.WebBase()
				c.AdminPorts = []int{ag.WebPort}
			})
			for name, c := range map[string]*http.Client{"http/1.1": g.client(false), "h2": g.h2client()} {
				for method, do := range map[string]func(*testing.T, *http.Client, []byte) *http.Response{"POST": doPOST, "GET": doGET} {
					t.Run(name+" "+method, func(t *testing.T) {
						resp := do(t, c, aghreal.Query(0x5151, aghreal.RewriteName))
						body, _ := io.ReadAll(resp.Body)
						resp.Body.Close()
						if resp.StatusCode != 200 {
							t.Fatalf("HTTP %d %q", resp.StatusCode, body)
						}
						if err := ValidateResponse(body, 0x5151); err != nil {
							t.Fatal(err)
						}
						a, err := aghreal.ParseAnswer(body)
						if err != nil {
							t.Fatal(err)
						}
						aghreal.WantRewrite(t, a, "through the gateway")
					})
				}
			}
			// Management paths of the REAL AdGuard Home stay unreachable through the gateway.
			for _, target := range []string{"/", "/control/status", "/login.html", "/install.html", "/control/dns_config", "/dns-query/"} {
				resp := g.raw(t, "GET "+target+" HTTP/1.1\r\nHost: "+testName+"\r\nConnection: close\r\n\r\n")
				if !strings.Contains(statusLine(resp), " 404 ") {
					t.Fatalf("GET %s: %q", target, statusLine(resp))
				}
				low := strings.ToLower(resp)
				if strings.Contains(low, "adguard") || strings.Contains(low, "www-authenticate") {
					t.Fatalf("GET %s reached the management interface", target)
				}
			}
			// The management interface does not answer on the client-facing address.
			if resp, err := (&http.Client{Timeout: 2e9}).Get(fmt.Sprintf("http://127.0.0.2:%d/control/status", ag.WebPort)); err == nil {
				resp.Body.Close()
				t.Fatalf("the admin interface answered on the client-facing address (HTTP %d)", resp.StatusCode)
			}
		})
	}
}
