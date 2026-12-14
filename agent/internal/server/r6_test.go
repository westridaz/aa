package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestInfoSeparatesArtifactCapabilityFromWhatIsAuthorized(t *testing.T) {
	f := newFixture(t, nil)
	resp, err := f.good(t).Get(f.srv.URL + "/v1/info")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var info map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	art := strings.Join(anyStrings(info["artifact_capabilities"]), ",")
	eff := strings.Join(anyStrings(info["capabilities"]), ",")
	for _, c := range []string{"ipvs.dot-probe.v1", "ipvs.doh.v1", "ipvs.doq.v1"} {
		if !strings.Contains(art, c) {
			t.Errorf("the artifact list lacks %s: %s", c, art)
		}
		if strings.Contains(eff, c) {
			t.Errorf("an unauthorized agent lists %s as effective: %s", c, eff)
		}
	}
	if b, ok := info["build"].(map[string]any); !ok || b["version"] != Version || b["goarch"] == "" || b["commit"] == nil {
		t.Fatalf("build identity missing: %v", info["build"])
	}
	if a, _ := info["activation"].([]any); len(a) != 0 {
		t.Fatalf("grants present by default: %v", a)
	}
}

func TestConfirmWithNothingPendingIsHarmlessAndRollbackWithoutAPreservedBinaryIsRefused(t *testing.T) {
	f := newFixture(t, nil)
	c := f.good(t)
	resp, err := c.Post(f.srv.URL+"/v1/self-update/confirm", "application/json", strings.NewReader("{}"))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%v %v", resp, err)
	}
	resp.Body.Close()
	resp, err = c.Post(f.srv.URL+"/v1/self-update/rollback", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status %d, want 409", resp.StatusCode)
	}
}

func TestSelfUpdateRoutesNeedTheManagersCertificate(t *testing.T) {
	f := newFixture(t, nil)
	for _, p := range []string{"/v1/self-update/confirm", "/v1/self-update/rollback"} {
		if resp, err := (&http.Client{}).Post(f.srv.URL+p, "application/json", strings.NewReader("{}")); err == nil && resp.StatusCode == 200 {
			t.Fatalf("%s answered an anonymous client", p)
		}
	}
}

func TestEncryptedRolesAreRoutedForTheManagerOnly(t *testing.T) {
	// The routes exist (the manager needs them); an anonymous client gets nothing from them.
	f := newFixture(t, nil)
	for _, path := range []string{"/v1/activation", "/v1/certificates", "/v1/doh-gateway"} {
		resp, err := f.good(t).Get(f.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
			t.Errorf("GET %s is not routed (%d)", path, resp.StatusCode)
		}
		if anon, err := (&http.Client{}).Get(f.srv.URL + path); err == nil && anon.StatusCode == 200 {
			t.Errorf("%s answered an anonymous client", path)
		}
	}
}
