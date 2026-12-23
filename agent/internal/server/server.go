// Package server is the agent's mTLS HTTP API.
package server

import (
	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/aghtrust"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"adguard-admin/agent/internal/capabilities"
	"adguard-admin/agent/internal/certdeliver"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/mgmtcert"
	"adguard-admin/agent/internal/pki"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/roles/adguard"
	"adguard-admin/agent/internal/roles/dnsdist"
	"adguard-admin/agent/internal/roles/keepalived"
	"adguard-admin/agent/internal/roles/unbound"
	"adguard-admin/agent/internal/roles/unbounddot"
	"adguard-admin/agent/internal/selfupdate"
	"adguard-admin/agent/internal/services"
	"adguard-admin/agent/internal/sysinfo"
	"adguard-admin/agent/internal/unboundadopt"
	"adguard-admin/agent/internal/unbounddisc"
	"adguard-admin/agent/internal/unboundlife"
)

// Version is set by the build (ldflags) and read by /v1/info.
var Version = "0.1.0-dev"

// Commit is the build commit, set by ldflags with the release version (R6.4). The
// version identifies the release; the commit says exactly which source it was built from.
var Commit = "unknown"

// Server holds everything the handlers need.
type Server struct {
	Dirs    config.Dirs
	Cfg     *config.Agent
	Host    services.Host
	Manager *roles.Manager
	Holder  *pki.Holder
	Logger  *log.Logger
	// Updater swaps the binary on POST /v1/self-update; nil builds a default.
	Updater *selfupdate.Updater
	// MgmtCerts holds the management identities (R6.2.6); nil on a build without them.
	MgmtCerts *mgmtcert.Store
	// UnboundDiscovery observes an existing Unbound (R6.3 C1, read-only); nil runs the real discovery. Tests replace it.
	UnboundDiscovery func(context.Context) unbounddisc.Observation
	// UnboundAdopt is the adoption of an existing Unbound (R6.3 C3); nil builds the real one from Host and Dirs. Tests replace it.
	UnboundAdopt *unboundadopt.Env
	// UnboundLife is the Unbound lifecycle (R6.3 C7); nil builds the real one. Tests replace it.
	UnboundLife *unboundlife.Env
	// CertDelivery takes certificates the manager delivers (R6.4.3); nil on a build without it.
	CertDelivery *certdeliver.Engine
	// DotTrust makes a native AdGuard Home trust the private DoT CA (R6.4.4); nil on a build without it.
	DotTrust *aghtrust.Env

	unboundMu sync.Mutex

	renewMu    sync.Mutex
	pendingKey *ecdsa.PrivateKey
}

// Handler builds the routed handler, with the client-certificate policy in front.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/info", s.info)
	mux.HandleFunc("GET /v1/health", s.health)
	mux.HandleFunc("GET /v1/resolver/unbound", s.unboundDiscovery)
	mux.HandleFunc("GET /v1/unbound/adopt", s.adoptStatus)
	mux.HandleFunc("POST /v1/unbound/adopt/preview", s.adoptAction("preview"))
	mux.HandleFunc("POST /v1/unbound/adopt/apply", s.adoptAction("apply"))
	mux.HandleFunc("POST /v1/unbound/adopt/rollback", s.adoptAction("rollback"))
	mux.HandleFunc("POST /v1/unbound/adopt/release", s.adoptAction("release"))
	mux.HandleFunc("GET /v1/unbound/upstream-proof", s.unboundUpstreamProof)
	mux.HandleFunc("GET /v1/unbound/config", s.cfgView)
	mux.HandleFunc("POST /v1/unbound/config/preview", s.cfgPreview)
	mux.HandleFunc("POST /v1/unbound/config/apply", s.cfgApply)
	mux.HandleFunc("GET /v1/unbound/config/operations", s.cfgOperations)
	mux.HandleFunc("GET /v1/unbound/config/operations/{id}", s.cfgOperation)
	mux.HandleFunc("GET /v1/unbound/lifecycle", s.lifeFacts)
	mux.HandleFunc("POST /v1/unbound/lifecycle/check-updates", s.lifeCheck)
	mux.HandleFunc("POST /v1/unbound/lifecycle/preview", s.lifePreview)
	mux.HandleFunc("POST /v1/unbound/lifecycle/apply", s.lifeApply)
	mux.HandleFunc("GET /v1/unbound/lifecycle/operations", s.lifeOperations)
	mux.HandleFunc("GET /v1/unbound/lifecycle/operations/{id}", s.lifeOperation)
	mux.HandleFunc("PUT /v1/adguard", s.putRole("adguard"))
	mux.HandleFunc("GET /v1/adguard", s.getRole("adguard"))
	mux.HandleFunc("POST /v1/adguard/update", s.adguardUpdate)
	mux.HandleFunc("POST /v1/adguard/retry", s.retryRole("adguard"))
	mux.HandleFunc("POST /v1/doh-gateway/retry", s.retryRole("doh_gateway"))
	mux.HandleFunc("POST /v1/adguard/reset", s.adguardReset)
	mux.HandleFunc("POST /v1/self-update", s.selfUpdate)
	mux.HandleFunc("POST /v1/self-update/confirm", s.selfUpdateConfirm)
	mux.HandleFunc("POST /v1/self-update/rollback", s.selfUpdateRollback)
	mux.HandleFunc("/v1/adguard/api/", s.adguardProxy)
	mux.HandleFunc("PUT /v1/dnsdist", s.putRole("dnsdist"))
	mux.HandleFunc("GET /v1/dnsdist", s.getRole("dnsdist"))
	mux.HandleFunc("POST /v1/dnsdist/backends/{name}/drain", s.drain(true))
	mux.HandleFunc("POST /v1/dnsdist/backends/{name}/undrain", s.drain(false))
	mux.HandleFunc("PUT /v1/keepalived", s.putRole("keepalived"))
	mux.HandleFunc("GET /v1/keepalived", s.getRole("keepalived"))
	mux.HandleFunc("POST /v1/keepalived/backends/{name}/drain", s.ipvsDrain(true))
	mux.HandleFunc("POST /v1/keepalived/backends/{name}/undrain", s.ipvsDrain(false))
	mux.HandleFunc("PUT /v1/unbound", s.putRole("unbound"))
	mux.HandleFunc("GET /v1/unbound", s.getRole("unbound"))
	mux.HandleFunc("POST /v1/unbound/retry", s.retryRole("unbound"))
	mux.HandleFunc("PUT /v1/unbound-dot", s.putRole("unbound_dot"))
	mux.HandleFunc("GET /v1/unbound-dot", s.getRole("unbound_dot"))
	mux.HandleFunc("POST /v1/unbound-dot/retry", s.retryRole("unbound_dot"))
	mux.HandleFunc("POST /v1/unbound-dot/resolution", s.dotResolution)
	mux.HandleFunc("GET /v1/unbound-dot/check", s.dotCheck)
	mux.HandleFunc("POST /v1/unbound-dot/csr", s.dotCSR)
	mux.HandleFunc("PUT /v1/unbound-dot/identity", s.dotIdentity)
	mux.HandleFunc("GET /v1/unbound-dot/trust", s.dotTrust)
	mux.HandleFunc("POST /v1/unbound-dot/trust/preview", s.dotTrustPreview)
	mux.HandleFunc("POST /v1/unbound-dot/trust/apply", s.dotTrustApply)
	mux.HandleFunc("PUT /v1/ipvs-backend", s.putRole("ipvs_backend"))
	mux.HandleFunc("GET /v1/ipvs-backend", s.getRole("ipvs_backend"))
	// Encrypted-DNS roles (R6.1). Reachable, but each refuses to act until its protocol is
	// authorized by the activation role, so exposing the route changes nothing by itself.
	mux.HandleFunc("PUT /v1/activation", s.putRole("activation"))
	mux.HandleFunc("GET /v1/activation", s.getRole("activation"))
	mux.HandleFunc("PUT /v1/certificates", s.putRole("certificates"))
	mux.HandleFunc("GET /v1/certificates", s.getRole("certificates"))
	mux.HandleFunc("GET /v1/certificates/delivery", s.certDeliveryStatus)
	mux.HandleFunc("POST /v1/certificates/delivery", s.certDeliver)
	mux.HandleFunc("PUT /v1/doh-gateway", s.putRole("doh_gateway"))
	mux.HandleFunc("GET /v1/doh-gateway", s.getRole("doh_gateway"))
	mux.HandleFunc("PUT /v1/admin-access", s.putRole("admin_access"))
	mux.HandleFunc("GET /v1/admin-access", s.getRole("admin_access"))
	mux.HandleFunc("POST /v1/admin-access/retry", s.retryRole("admin_access"))
	mux.HandleFunc("POST /v1/admin-access/csr", s.mgmtCSR)
	mux.HandleFunc("PUT /v1/admin-access/certs/{purpose}", s.mgmtCertPut)
	mux.HandleFunc("DELETE /v1/admin-access/certs/{purpose}", s.mgmtCertDelete)
	mux.HandleFunc("POST /v1/services/{name}/restart", s.restart)
	mux.HandleFunc("GET /v1/logs", s.logs)
	mux.HandleFunc("POST /v1/cert/renew", s.certRenew)
	mux.HandleFunc("PUT /v1/cert", s.certPut)
	return pki.RequireControlPlane(mux)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rolesOn := []string{}
	hashes := map[string]any{}
	for _, name := range s.Manager.Names() {
		h := s.Manager.DesiredHash(name)
		if h == nil {
			hashes[name] = nil
			continue
		}
		hashes[name] = *h
		if enabled(s.Manager.Spec(name)) {
			rolesOn = append(rolesOn, name)
		}
	}
	var notAfter any
	if t := s.Holder.NotAfter(); !t.IsZero() {
		notAfter = t.UTC().Format(time.RFC3339)
	}
	writeJSON(w, 200, map[string]any{
		"agent_version": Version, "agent_id": s.Cfg.AgentID, "name": s.Cfg.Name,
		"hostname": sysinfo.Hostname(), "os": sysinfo.OS(), "arch": sysinfo.Arch(),
		"kernel": sysinfo.Kernel(), "uptime_s": sysinfo.Uptime(),
		"ipv6_addresses": sysinfo.IPv6Addrs(),
		"docker":         s.Host.HasDocker(ctx), "systemd": s.Host.HasSystemd(),
		"package_manager": s.Host.PackageManager(),
		"listen":          s.Cfg.Listen, "cert_not_after": notAfter,
		"roles": rolesOn, "desired_hashes": hashes,
		// What this build can apply. The control plane gates new spec features on
		// this list, never on agent_version; an older agent has no such key.
		"capabilities": capabilities.Effective(),
		"build":        map[string]any{"version": Version, "commit": Commit, "goarch": runtime.GOARCH, "goos": runtime.GOOS, "go_version": runtime.Version()},
		"upgrade":      s.upgradeRecord(),
		// R6.3: what the binary contains versus what the operator has authorized. A binary that
		// contains a protocol does not run it: only an unexpired per-protocol grant does.
		"artifact_capabilities": capabilities.Artifact(),
		"activation":            activation.Reported(), // [] only for a confirmed empty store; null when unconfirmed
	})
}

func enabled(spec any) bool {
	switch t := spec.(type) {
	case *adguard.Spec:
		return t != nil && t.Enabled
	case *dnsdist.Spec:
		return t != nil && t.Enabled
	case interface{ IsEnabled() bool }:
		return t.IsEnabled()
	}
	// keepalived and anything else: reflect through JSON.
	raw, err := json.Marshal(spec)
	if err != nil || spec == nil {
		return false
	}
	var v struct {
		Enabled *bool `json:"enabled"`
	}
	_ = json.Unmarshal(raw, &v)
	return v.Enabled != nil && *v.Enabled
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	total, avail := sysinfo.Mem()
	disks := []any{}
	if d, ok := sysinfo.DiskUsage("/"); ok {
		disks = append(disks, d)
	}
	if s.Host.HasDocker(ctx) {
		if root := s.Host.DockerRootDir(ctx); root != "" && root != "/" {
			if d, ok := sysinfo.DiskUsage(root); ok {
				disks = append(disks, d)
			}
		}
	}
	svcs := map[string]any{}
	for _, name := range []string{"adguard", "dnsdist", "keepalived"} {
		st := s.Host.Probe(ctx, name)
		if c := s.Manager.Common(name); c.Version != "" && st.Present {
			v := c.Version
			st.Version = &v
		}
		svcs[name] = st
	}
	writeJSON(w, 200, map[string]any{
		"time":  time.Now().UTC().Format(time.RFC3339),
		"load":  sysinfo.Load(),
		"mem":   map[string]uint64{"total_bytes": total, "available_bytes": avail},
		"disks": disks, "services": svcs,
	})
}

func (s *Server) putRole(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		hash, err := s.Manager.Put(name, raw)
		if err != nil {
			writeErr(w, 422, err)
			return
		}
		writeJSON(w, 202, map[string]any{"accepted": true, "hash": hash})
	}
}

// retryRole asks a role to make one attempt now, ending a held deterministic failure for that
// attempt only (R6.2.2). The attempt runs in the role's converge loop, not in the request.
func (s *Server) retryRole(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		held := s.Manager.Held(name)
		if !s.Manager.Retry(name) {
			writeErr(w, 404, fmt.Errorf("unknown role %q", name))
			return
		}
		writeJSON(w, 202, map[string]any{"accepted": true, "role": name, "was_held": held != nil})
	}
}

func (s *Server) getRole(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := s.Manager.Status(r.Context(), name)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, body)
	}
}

func (s *Server) adguardRole() (*adguard.Role, *adguard.Spec) {
	role, _ := s.Manager.Role("adguard")
	ar, _ := role.(*adguard.Role)
	spec, _ := s.Manager.Spec("adguard").(*adguard.Spec)
	return ar, spec
}

func (s *Server) adguardUpdate(w http.ResponseWriter, r *http.Request) {
	ar, spec := s.adguardRole()
	if ar == nil || spec == nil {
		writeErr(w, 409, errors.New("adguard is not managed on this host"))
		return
	}
	hash := ""
	if h := s.Manager.DesiredHash("adguard"); h != nil {
		hash = *h
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	started, msg, err := ar.Update(ctx, spec, hash)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"started": started, "message": msg})
}

// adguardReset wipes the install and lets the converge loop rebuild it from
// the spec, so the first-run wizard runs again with the control plane's
// credentials. Refused while a converge holds the role, rather than queued
// behind it: the operator asked for a wipe now, not in ten minutes.
func (s *Server) adguardReset(w http.ResponseWriter, r *http.Request) {
	ar, spec := s.adguardRole()
	if ar == nil || spec == nil {
		writeErr(w, 409, errors.New("adguard is not managed on this host"))
		return
	}
	unlock, ok := s.Manager.TryLockConverge("adguard")
	if !ok {
		writeErr(w, 409, errors.New("a converge is in flight for adguard; retry shortly"))
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	err := ar.Reset(ctx, spec)
	unlock()
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	s.Logger.Printf("adguard: install wiped on request; converging from scratch")
	s.Manager.ResetApplied("adguard")
	s.Manager.Wake("adguard")
	writeJSON(w, 200, map[string]any{"ok": true})
}

// selfUpdate replaces the agent binary and, under systemd, exits one second
// after replying so the service manager starts the new one.
func (s *Server) selfUpdate(w http.ResponseWriter, r *http.Request) {
	var req selfupdate.Request
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	if s.Updater == nil {
		s.Updater = &selfupdate.Updater{Version: Version, Logger: s.Logger}
	}
	resp, uerr := s.Updater.Apply(r.Context(), req)
	if uerr != nil {
		writeErr(w, uerr.Status, uerr.Err)
		return
	}
	writeJSON(w, 200, resp)
	if resp.Restarting {
		s.Updater.ScheduleRestart()
	}
}

var hopByHop = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailers", "Transfer-Encoding", "Upgrade"}

func (s *Server) adguardProxy(w http.ResponseWriter, r *http.Request) {
	_, spec := s.adguardRole()
	if spec == nil || s.Manager.Common("adguard").State != "ready" {
		writeErr(w, 503, errors.New("adguard is not ready"))
		return
	}
	target, _ := url.Parse(spec.LocalBase())
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.URL.Path = "/" + strings.TrimPrefix(strings.TrimPrefix(req.URL.Path, "/v1/adguard/api"), "/")
			req.URL.RawPath = ""
			req.Host = target.Host
			for _, h := range hopByHop {
				req.Header.Del(h)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeErr(w, 502, fmt.Errorf("adguard did not answer: %w", err))
		},
		FlushInterval: -1,
	}
	proxy.ServeHTTP(w, r)
}

func (s *Server) drain(drain bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		role, _ := s.Manager.Role("dnsdist")
		dr, _ := role.(*dnsdist.Role)
		if dr == nil {
			writeErr(w, 500, errors.New("dnsdist role missing"))
			return
		}
		name := r.PathValue("name")
		err := dr.SetDrained(r.Context(), s.Manager.Spec("dnsdist"), name, drain)
		if err != nil {
			status := 500
			if strings.Contains(err.Error(), "no backend named") {
				status = 404
			}
			writeErr(w, status, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	}
}

func (s *Server) ipvsDrain(drain bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		role, _ := s.Manager.Role("keepalived")
		kr, _ := role.(*keepalived.Role)
		if kr == nil {
			writeErr(w, 500, errors.New("keepalived role missing"))
			return
		}
		name := r.PathValue("name")
		err := kr.SetDrained(r.Context(), s.Manager.Spec("keepalived"), name, drain)
		if err != nil {
			status := 500
			if strings.Contains(err.Error(), "no backend named") {
				status = 404
			} else if strings.Contains(err.Error(), "not managed") {
				status = 409
			}
			writeErr(w, status, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	}
}

func (s *Server) restart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := services.Table[name]; !ok || name == "agent" {
		writeErr(w, 404, fmt.Errorf("unknown service %q", name))
		return
	}
	if err := s.Host.Restart(r.Context(), name); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "message": name + " restarted"})
}

func (s *Server) logs(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("service")
	if _, ok := services.Table[name]; !ok {
		writeErr(w, 400, errors.New("service must be adguard, dnsdist, keepalived or agent"))
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	out, err := s.Host.Logs(r.Context(), name, lines)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"lines": out})
}

func (s *Server) certRenew(w http.ResponseWriter, r *http.Request) {
	key, err := pki.GenerateKey()
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	csr, err := pki.CSR(key, s.Cfg.Name, s.Cfg.Address)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	s.renewMu.Lock()
	s.pendingKey = key
	s.renewMu.Unlock()
	writeJSON(w, 200, map[string]string{"csr_pem": string(csr)})
}

func (s *Server) certPut(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CertPEM string `json:"cert_pem"`
		CAPEM   string `json:"ca_pem"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, 400, err)
		return
	}
	s.renewMu.Lock()
	key := s.pendingKey
	s.renewMu.Unlock()
	if key == nil {
		writeErr(w, 409, errors.New("no certificate renewal is pending; call POST /v1/cert/renew first"))
		return
	}
	cert, err := pki.ParseCert([]byte(body.CertPEM))
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	if !pki.PublicKeyMatches(cert, key) {
		writeErr(w, 400, errors.New("certificate does not match the pending key"))
		return
	}
	keyPEM, err := pki.EncodeKey(key)
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	if err := s.Holder.Load([]byte(body.CertPEM), keyPEM); err != nil {
		writeErr(w, 400, err)
		return
	}
	if err := config.WriteFileAtomic(s.Dirs.KeyFile(), keyPEM, 0o600); err != nil {
		writeErr(w, 500, err)
		return
	}
	if err := config.WriteFileAtomic(s.Dirs.CertFile(), []byte(body.CertPEM), 0o644); err != nil {
		writeErr(w, 500, err)
		return
	}
	if body.CAPEM != "" {
		_ = config.WriteFileAtomic(s.Dirs.CAFile(), []byte(body.CAPEM), 0o644)
	}
	s.renewMu.Lock()
	s.pendingKey = nil
	s.renewMu.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true, "not_after": cert.NotAfter.UTC().Format(time.RFC3339)})
}

// ListenAndServe runs the mTLS server until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	caPEM, err := os.ReadFile(s.Dirs.CAFile())
	if err != nil {
		return err
	}
	pool, err := pki.Pool(caPEM)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              s.Cfg.Listen,
		Handler:           s.Handler(),
		TLSConfig:         pki.ServerTLSConfig(s.Holder, pool),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          s.Logger,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	s.Logger.Printf("listening on %s (mTLS)", s.Cfg.Listen)
	err = srv.ListenAndServeTLS("", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// BuildInfo is what `adguard-admin-agent info` prints and what a candidate binary is probed for.
func BuildInfo() selfupdate.Info {
	return selfupdate.Info{Version: Version, Commit: Commit, GoArch: runtime.GOARCH, GoOS: runtime.GOOS,
		GoVersion: runtime.Version(), Artifact: capabilities.Artifact(), FormatInfo: 1}
}

func (s *Server) upgradeRecord() any {
	r, err := selfupdate.ReadRecord(s.Dirs.State)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	if r == nil {
		return nil
	}
	return r
}

// selfUpdateConfirm is called by the control plane once it has freshly verified this agent's
// runtime after an upgrade. Until then the previous binary stays ready to be restored.
func (s *Server) selfUpdateConfirm(w http.ResponseWriter, r *http.Request) {
	rec, err := selfupdate.Confirm(s.Dirs.State, Version)
	if err != nil {
		writeErr(w, 409, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "upgrade": rec})
}

// selfUpdateRollback restores the preserved previous binary, unless that would drop a
// capability the active configuration needs (the same downgrade refusal as an upgrade).
func (s *Server) selfUpdateRollback(w http.ResponseWriter, r *http.Request) {
	exe, err := os.Executable()
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	if s.Updater != nil && s.Updater.Required != nil {
		if rec, _ := selfupdate.ReadRecord(s.Dirs.State); rec != nil && rec.PrevPath != "" {
			info, ierr := s.Updater.ProbeInfoOrDefault(r.Context(), rec.PrevPath)
			if ierr != nil {
				writeErr(w, 409, fmt.Errorf("the preserved binary cannot describe itself: %w", ierr))
				return
			}
			have := map[string]bool{}
			for _, c := range info.Artifact {
				have[c] = true
			}
			for _, c := range s.Updater.Required() {
				if !have[c] {
					writeErr(w, 409, fmt.Errorf("unsupported downgrade: the preserved binary lacks %s, which the active configuration needs", c))
					return
				}
			}
		}
	}
	rec, rerr := selfupdate.Rollback(s.Dirs.State, exe, "requested by the control plane")
	if rerr != nil {
		writeErr(w, 409, rerr)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "upgrade": rec, "restarting": s.Updater != nil && s.Updater.UnderSystemd != nil && s.Updater.UnderSystemd()})
	if s.Updater != nil {
		s.Updater.ScheduleRestart()
	}
}

// mgmtCSR creates a key for one management purpose on THIS host and returns a request carrying only its public key. The
// manager signs it with the names it has authorized for this agent; nothing in the request decides them.
func (s *Server) mgmtCSR(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Purpose string `json:"purpose"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || !mgmtcert.Valid(body.Purpose) {
		writeErr(w, 400, errors.New("purpose must be server, hop-server or hop-client"))
		return
	}
	if s.MgmtCerts == nil {
		writeErr(w, 501, errors.New("this agent build has no management identities"))
		return
	}
	csr, err := s.MgmtCerts.CSR(mgmtcert.Purpose(body.Purpose))
	if err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]string{"csr_pem": string(csr)})
}

// mgmtCertPut installs a management certificate if it chains to the trust anchor sent with it, suits the purpose and matches
// the key created for it. A certificate that fails any check changes nothing.
func (s *Server) mgmtCertPut(w http.ResponseWriter, r *http.Request) {
	p := r.PathValue("purpose")
	var body struct {
		CertPEM string `json:"cert_pem"`
		CAPEM   string `json:"ca_pem"`
	}
	if !mgmtcert.Valid(p) {
		writeErr(w, 404, errors.New("unknown purpose"))
		return
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, 400, err)
		return
	}
	if s.MgmtCerts == nil {
		writeErr(w, 501, errors.New("this agent build has no management identities"))
		return
	}
	info, err := s.MgmtCerts.Install(mgmtcert.Purpose(p), []byte(body.CertPEM), []byte(body.CAPEM))
	if err != nil {
		writeErr(w, 422, err)
		return
	}
	writeJSON(w, 200, info)
}

func (s *Server) mgmtCertDelete(w http.ResponseWriter, r *http.Request) {
	p := r.PathValue("purpose")
	if !mgmtcert.Valid(p) || s.MgmtCerts == nil {
		writeErr(w, 404, errors.New("unknown purpose"))
		return
	}
	if err := s.MgmtCerts.Remove(mgmtcert.Purpose(p)); err != nil {
		writeErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"removed": true})
}

// TryHoldUnbound is the agent's own background installation check asking whether the host is free of a discovery, an adoption change
// or a configuration change. It never waits.
func (s *Server) TryHoldUnbound() (func(), bool) {
	if !s.unboundMu.TryLock() {
		return nil, false
	}
	return s.unboundMu.Unlock, true
}

// unboundDiscovery is the read-only observation of an existing Unbound (R6.3 C1). It takes no input at all: no path, command or
// option comes from the request. One discovery runs at a time; a second request while one is running is refused, so a client cannot
// pile up work on the host.
func (s *Server) unboundDiscovery(w http.ResponseWriter, r *http.Request) {
	if !s.unboundMu.TryLock() {
		writeErr(w, http.StatusTooManyRequests, errors.New("a discovery is already running"))
		return
	}
	defer s.unboundMu.Unlock()
	if r.URL.RawQuery != "" {
		writeErr(w, http.StatusBadRequest, errors.New("this endpoint takes no parameters"))
		return
	}
	run := s.UnboundDiscovery
	if run == nil {
		run = func(ctx context.Context) unbounddisc.Observation {
			return unbounddisc.Discover(ctx, unbounddisc.Env{Run: unbounddisc.Checked{Inner: s.Host.R}, Arch: runtime.GOARCH})
		}
	}
	writeJSON(w, 200, run(r.Context()))
}

// unboundUpstreamProof is the fresh, read-only proof asked for before AdGuard Home is pointed at the managed Unbound (R6.3 C5-R1). No input:
// the request carries no path, command or option. One Unbound action runs at a time on the host; a second request is refused, never queued.
func (s *Server) unboundUpstreamProof(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeErr(w, http.StatusBadRequest, errors.New("this endpoint takes no parameters"))
		return
	}
	if !s.unboundMu.TryLock() {
		writeErr(w, http.StatusTooManyRequests, errors.New("another Unbound action is already running"))
		return
	}
	defer s.unboundMu.Unlock()
	role, _ := s.Manager.Role("unbound")
	ur, _ := role.(*unbound.Role)
	spec, _ := s.Manager.Spec("unbound").(*unbound.Spec)
	if ur == nil || spec == nil {
		writeErr(w, http.StatusConflict, unbound.ErrNotInstalled)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	probe, err := ur.Probe(ctx, spec)
	switch {
	case errors.Is(err, unbound.ErrNotInstalled):
		writeErr(w, http.StatusConflict, err)
		return
	case err != nil:
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	zones := unbounddisc.Zones(ctx, unbounddisc.Env{Run: unbounddisc.Checked{Inner: s.Host.R}, Arch: runtime.GOARCH})
	writeJSON(w, 200, map[string]any{"checked_at": time.Now().UTC().Format(time.RFC3339), "verification": probe.Report, "listeners": probe.Listeners, "zones": zones})
}

// adoptEnv is the adoption environment of this agent.
func (s *Server) adoptEnv() unboundadopt.Env {
	if s.UnboundAdopt != nil {
		return *s.UnboundAdopt
	}
	return unboundadopt.Env{R: s.Host.R, StateDir: filepath.Join(s.Dirs.State, "unbound"), Arch: runtime.GOARCH}
}

// adoptStatus reports the adoption record and cheap drift checks. It takes no input and repairs nothing.
func (s *Server) adoptStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeErr(w, http.StatusBadRequest, errors.New("this endpoint takes no parameters"))
		return
	}
	writeJSON(w, 200, s.adoptEnv().Status(r.Context()))
}

// adoptAction runs one explicit adoption action. Every action is a request of its own: nothing here is reached from convergence, the
// request names no path or command, and one action runs at a time on the host (shared with discovery and the managed role).
func (s *Server) adoptAction(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawQuery != "" {
			writeErr(w, http.StatusBadRequest, errors.New("this endpoint takes no parameters"))
			return
		}
		if !s.unboundMu.TryLock() {
			writeErr(w, http.StatusTooManyRequests, errors.New("another Unbound action is already running"))
			return
		}
		defer s.unboundMu.Unlock()
		var req unboundadopt.Request
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("bad request: %w", err))
			return
		}
		env := s.adoptEnv()
		var (
			out any
			err error
		)
		switch action {
		case "preview":
			out, err = env.Preview(r.Context(), req)
		case "apply":
			out, err = env.Apply(r.Context(), req)
		case "rollback":
			out, err = env.Rollback(r.Context(), req)
		case "release":
			out, err = env.Release(r.Context(), req)
		}
		switch {
		case errors.Is(err, unboundadopt.ErrStale):
			writeErr(w, http.StatusConflict, err)
		case errors.Is(err, unboundadopt.ErrRefused):
			writeErr(w, http.StatusUnprocessableEntity, err)
		case err != nil:
			writeErr(w, http.StatusInternalServerError, err)
		default:
			writeJSON(w, 200, out)
		}
	}
}

// ---- R6.3 C4: managed Unbound configuration -------------------------------------------------------------------------- //

// cfgView is the configuration document. It reads only. While another action holds the host it still answers, without settling interrupted
// operations (which is a write), so a client polling during a change always gets an answer.
func (s *Server) cfgView(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeErr(w, http.StatusBadRequest, errors.New("this endpoint takes no parameters"))
		return
	}
	env := s.adoptEnv()
	if s.unboundMu.TryLock() {
		defer s.unboundMu.Unlock()
	} else {
		env.NoRecover = true
	}
	writeJSON(w, 200, env.Config(r.Context()))
}

func decodeCfgRequest(w http.ResponseWriter, r *http.Request) (unboundadopt.CfgRequest, bool) {
	var req unboundadopt.CfgRequest
	if r.URL.RawQuery != "" {
		writeErr(w, http.StatusBadRequest, errors.New("this endpoint takes no parameters"))
		return req, false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("bad request: %w", err))
		return req, false
	}
	return req, true
}

func cfgErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, unboundadopt.ErrStale):
		writeErr(w, http.StatusConflict, err)
	case errors.Is(err, unboundadopt.ErrRefused):
		writeErr(w, http.StatusUnprocessableEntity, err)
	case errors.Is(err, unboundadopt.ErrNotFound):
		writeErr(w, http.StatusNotFound, err)
	default:
		writeErr(w, http.StatusInternalServerError, err)
	}
}

// cfgPreview plans a change and writes nothing.
func (s *Server) cfgPreview(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeCfgRequest(w, r)
	if !ok {
		return
	}
	if !s.unboundMu.TryLock() {
		writeErr(w, http.StatusTooManyRequests, errors.New("another Unbound action is already running"))
		return
	}
	defer s.unboundMu.Unlock()
	pv, err := s.adoptEnv().CfgPreviewOf(r.Context(), req)
	if err != nil {
		cfgErr(w, err)
		return
	}
	writeJSON(w, 200, pv)
}

// cfgApply validates the approval and records the operation, then runs it in the background and answers 202 with the record. 202 is the
// start of the change, never its result: the manager polls the operation until it has an outcome. A repeated operation id answers with the
// existing record and starts nothing.
func (s *Server) cfgApply(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeCfgRequest(w, r)
	if !ok {
		return
	}
	env := s.adoptEnv()
	// A replay of a known operation id is answered without the host lock: it only reads the record.
	if old, err := env.CfgOperation(req.OperationID); err == nil {
		writeJSON(w, 200, old)
		return
	}
	if !s.unboundMu.TryLock() {
		writeErr(w, http.StatusTooManyRequests, errors.New("another Unbound action is already running"))
		return
	}
	op, existing, err := env.CfgBegin(r.Context(), req)
	if err != nil {
		s.unboundMu.Unlock()
		cfgErr(w, err)
		return
	}
	if existing || op.Terminal() {
		s.unboundMu.Unlock()
		writeJSON(w, 200, op)
		return
	}
	go func() {
		defer s.unboundMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		_, _ = env.CfgRun(ctx, op.ID)
	}()
	writeJSON(w, http.StatusAccepted, op)
}

func (s *Server) cfgOperations(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"operations": s.adoptEnv().CfgOperations(50)})
}

func (s *Server) cfgOperation(w http.ResponseWriter, r *http.Request) {
	op, err := s.adoptEnv().CfgOperation(r.PathValue("id"))
	if err != nil {
		cfgErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}

// RecoverUnboundOperations settles configuration operations that an earlier run of the agent left without an outcome. It looks at the host
// and never repeats a mutation. The agent calls it once at startup.
func (s *Server) RecoverUnboundOperations(ctx context.Context) {
	if !s.unboundMu.TryLock() {
		return
	}
	defer s.unboundMu.Unlock()
	s.adoptEnv().RecoverOps(ctx)
	s.lifeEnv().RecoverOps(ctx)
}

// LockForTest and UnlockForTest let tests hold the host the way a running action does.
func (s *Server) LockForTest() bool { return s.unboundMu.TryLock() }
func (s *Server) UnlockForTest()    { s.unboundMu.Unlock() }

// dotResolution answers, read-only, where a name leads from AdGuard Home's point of view (hosts file and the bootstrap servers it is
// configured with). It changes nothing and writes no hosts entry.
func (s *Server) dotResolution(w http.ResponseWriter, r *http.Request) {
	role, ok := s.Manager.Role("unbound_dot")
	dot, isDot := role.(*unbounddot.Role)
	if !ok || !isDot {
		writeErr(w, 404, errors.New("the DoT role is not available"))
		return
	}
	var req unbounddot.ResolveRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, 400, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	writeJSON(w, 200, dot.Resolve(ctx, req))
}

// dotCheck measures the DoT service now (read-only): certificate, strict handshake, plain DNS and the effective configuration.
func (s *Server) dotCheck(w http.ResponseWriter, r *http.Request) {
	role, ok := s.Manager.Role("unbound_dot")
	dot, isDot := role.(*unbounddot.Role)
	if !ok || !isDot {
		writeErr(w, 404, errors.New("the DoT role is not available"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	writeJSON(w, 200, dot.Check(ctx))
}
