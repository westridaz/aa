package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"adguard-admin/agent/internal/certdeliver"
	"adguard-admin/agent/internal/certstore"
)

// R6.4.3 over the real control-plane API (mutual TLS). The engine's behaviour is tested in its own package; this is the door.
func TestCertificateDeliveryIsBehindTheControlPlaneAndNeverEchoesTheRequest(t *testing.T) {
	f := newFixture(t, nil)
	call := func(c *http.Client, method, body, query string) (int, string) {
		req, _ := http.NewRequest(method, f.srv.URL+"/v1/certificates/delivery"+query, bytes.NewBufferString(body))
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	good := f.good(t)
	if code, _ := call(good, "GET", "", ""); code != 404 {
		t.Fatalf("a build without delivery answered %d", code)
	}
	var logs bytes.Buffer
	f.server.Logger = log.New(&logs, "", 0)
	allowed := false
	f.server.CertDelivery = &certdeliver.Engine{Store: &certstore.Store{Dir: f.dirs.Certs()}, StatePath: filepath.Join(f.dirs.State, "d.json"),
		Allowed: func() bool { return allowed }}
	if code, _ := call(f.client(t, "someone-else", nil), "GET", "", ""); code != 403 {
		t.Fatalf("another certificate name: %d", code)
	}
	code, body := call(good, "GET", "", "")
	var st certdeliver.Status
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil || st.Phase != certdeliver.PhaseIdle || st.Authorized {
		t.Fatalf("%d %s", code, body)
	}
	const secret = "-----BEGIN PRIVATE KEY-----\\nSECRETBYTES\\n-----END PRIVATE KEY-----"
	for name, c := range map[string]struct {
		body, query string
		allow       bool
		code        int
		word        string
	}{
		"locked":        {`{"private_key_pem":"` + secret + `"}`, "", false, 403, certdeliver.ReasonLocked},
		"bad json":      {`{"private_key_pem":"` + secret, "", true, 400, certdeliver.ReasonBadRequest},
		"unknown field": {`{"SECRETBYTES":1}`, "", true, 400, certdeliver.ReasonBadRequest},
		"wrong type":    {`{"generation":"SECRETBYTES"}`, "", true, 400, certdeliver.ReasonBadRequest},
		"two objects":   {`{} {}`, "", true, 400, certdeliver.ReasonBadRequest},
		"a parameter":   {`{}`, "?path=/etc", true, 400, certdeliver.ReasonBadRequest},
		"incomplete":    {`{"private_key_pem":"` + secret + `"}`, "", true, 400, certdeliver.ReasonBadRequest},
		"too large":     {strings.Repeat("x", certdeliver.MaxBody+1), "", true, 413, "too_large"},
	} {
		allowed = c.allow
		code, body := call(good, "POST", c.body, c.query)
		if code != c.code || !strings.Contains(body, c.word) || strings.Contains(body, "SECRETBYTES") {
			t.Fatalf("%s: %d %s", name, code, body)
		}
	}
	if strings.Contains(logs.String(), "SECRETBYTES") || strings.Contains(logs.String(), "PRIVATE") {
		t.Fatalf("the log holds request content: %s", logs.String())
	}
}
