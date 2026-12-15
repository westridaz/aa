package adguard

import (
	"adguard-admin/agent/internal/aghyaml"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Fingerprint is the cheap look at the inputs of a held deterministic failure (roles.Fingerprinter):
// the configuration schema and the DoH-relevant settings in AdGuardHome.yaml, the AdGuard Home
// build (the binary of a native install, the image of a container) and the certificate generation
// the encrypted listeners use. When any of them changes, the held failure is tried again; when none
// has, repeating it would only restart a healthy DNS service for the same result.
func (r *Role) Fingerprint(ctx context.Context, spec any) string {
	s, _ := spec.(*Spec)
	if s == nil {
		return ""
	}
	h := sha256.New()
	put := func(k string, v any) { fmt.Fprintf(h, "%s=%v\n", k, v) }
	var yamlPath string
	if s.InstallMethod == "docker" {
		yamlPath, _ = r.confVolumeYAML(ctx)
		if out, _, err := r.Host.R.Run(ctx, "docker", "inspect", "-f", "{{.Image}}", ContainerName); err == nil {
			put("image", strings.TrimSpace(string(out)))
		}
	} else {
		yamlPath = filepath.Join(r.BareDir, "AdGuardHome.yaml")
		if fi, err := os.Stat(filepath.Join(r.BareDir, "AdGuardHome")); err == nil {
			put("binary", fmt.Sprintf("%d/%d", fi.Size(), fi.ModTime().UnixNano()))
		}
	}
	if raw, err := os.ReadFile(yamlPath); err == nil {
		p, perr := readPolicy(raw)
		put("policy", p)
		put("policy_err", perr)
	} else {
		put("yaml", "unreadable")
	}
	if s.TLS != nil {
		if fi, err := os.Stat(filepath.Join(s.TLS.StoreDir, "live", "fullchain.pem")); err == nil {
			put("cert", fmt.Sprintf("%d/%d", fi.Size(), fi.ModTime().UnixNano()))
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// readPolicy renders the settings a failure depends on.
func readPolicy(raw []byte) (string, error) {
	p, err := aghyaml.ReadDoHPolicy(raw)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("schema=%d setting=%s on=%v port_https=%d admin=%s proxies=%v",
		p.SchemaVersion, p.Setting, p.AllowUnencryptedDoH, p.PortHTTPS, p.HTTPAddress, p.TrustedProxies), nil
}
