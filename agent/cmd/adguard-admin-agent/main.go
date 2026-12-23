// Command adguard-admin-agent is the on-host agent for AdGuard Admin.
package main

import (
	"adguard-admin/agent/internal/roles/activation"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"adguard-admin/agent/internal/adminaccess"
	"adguard-admin/agent/internal/config"
	"adguard-admin/agent/internal/dnsprobe"
	"adguard-admin/agent/internal/dohgw"
	"adguard-admin/agent/internal/enroll"
	"adguard-admin/agent/internal/execx"
	"adguard-admin/agent/internal/mgmtcert"
	"adguard-admin/agent/internal/pki"
	"adguard-admin/agent/internal/roles"
	"adguard-admin/agent/internal/roles/adguard"
	aaccess "adguard-admin/agent/internal/roles/adminaccess"
	"adguard-admin/agent/internal/roles/certificates"
	"adguard-admin/agent/internal/roles/dnsdist"
	"adguard-admin/agent/internal/roles/dohgateway"
	"adguard-admin/agent/internal/roles/ipvsbackend"
	"adguard-admin/agent/internal/roles/keepalived"
	unboundrole "adguard-admin/agent/internal/roles/unbound"
	"adguard-admin/agent/internal/roles/unbounddot"
	"adguard-admin/agent/internal/selfupdate"
	"adguard-admin/agent/internal/server"
	"adguard-admin/agent/internal/services"
	"adguard-admin/agent/internal/unboundadopt"
)

func usage() {
	fmt.Fprintf(os.Stderr, `adguard-admin-agent %s

Usage:
  adguard-admin-agent version
  adguard-admin-agent info
  adguard-admin-agent enroll --url <control plane> --token <token> [--listen 0.0.0.0:8443] [--address <ip>] [--name <name>]
  adguard-admin-agent serve
  adguard-admin-agent verify-services [--conf <keepalived.conf>]
  adguard-admin-agent doh-gateway run|check [--config <file>]
  adguard-admin-agent probe-dns [--proto udp|tcp|dot|doh|doq] [--tls-name <name>] [--avoid <addr>[,<addr>]] <host:port>

Global flags (also AGENT_CONFIG_DIR / AGENT_STATE_DIR):
  --config-dir   default %s
  --state-dir    default %s
`, server.Version, config.DefaultConfigDir, config.DefaultStateDir)
}

func dirsFlags(fs *flag.FlagSet) *config.Dirs {
	d := &config.Dirs{}
	fs.StringVar(&d.Config, "config-dir", envOr("AGENT_CONFIG_DIR", config.DefaultConfigDir), "configuration directory")
	fs.StringVar(&d.State, "state-dir", envOr("AGENT_STATE_DIR", config.DefaultStateDir), "state directory")
	return d
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	logger := log.New(os.Stderr, "", log.LstdFlags)
	switch os.Args[1] {
	case "version", "--version", "-V":
		fmt.Println(server.Version)
	case "info":
		// Build identity for the release manifest and the self-updater's pre-install probe.
		raw, _ := json.Marshal(server.BuildInfo())
		fmt.Println(string(raw))
	case "verify-services":
		// The body of the keepalived chk_services check: exit 0 only when every service the
		// active configuration requires is programmed and supported by this build.
		if err := keepalived.VerifyServicesCLI(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "verify-services failed:", err)
			os.Exit(1)
		}
	case "doh-gateway":
		// The restricted DoH gateway process (run by its own systemd unit, never by the agent itself).
		if err := dohgw.RunCLI(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "doh-gateway:", err)
			os.Exit(1)
		}
	case "probe-dns":
		fs := flag.NewFlagSet("probe-dns", flag.ExitOnError)
		name := fs.String("name", "a.root-servers.net.", "query name")
		timeout := fs.Duration("timeout", 2*time.Second, "timeout")
		proto := fs.String("proto", "udp", "transport: udp (default), tcp, dot, doh or doq; never falls back to another")
		tlsName := fs.String("tls-name", "", "dot, doh and doq: DNS name for SNI and certificate verification (the backend is dialled by IP)")
		avoidFlag := fs.String("avoid", "", "comma-separated local addresses never to send from (virtual IPs)")
		_ = fs.Parse(os.Args[2:])
		var avoid []net.IP
		for _, a := range strings.Split(*avoidFlag, ",") {
			if ip := net.ParseIP(strings.TrimSpace(a)); ip != nil {
				avoid = append(avoid, ip)
			}
		}
		if fs.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "probe-dns needs one host:port argument")
			os.Exit(2)
		}
		var err error
		if strings.EqualFold(*proto, dnsprobe.DoH) {
			err = dnsprobe.ProbeDoH(fs.Arg(0), *tlsName, *name, *timeout, avoid)
		} else if strings.EqualFold(*proto, dnsprobe.DoQ) {
			err = dnsprobe.ProbeDoQ(fs.Arg(0), *tlsName, *name, *timeout, avoid)
		} else if p, perr := dnsprobe.ParseProto(*proto); perr == nil && p == dnsprobe.DoT {
			err = dnsprobe.ProbeDoT(fs.Arg(0), *tlsName, *name, *timeout, avoid)
		} else {
			err = dnsprobe.ProbeProto(*proto, fs.Arg(0), *name, *timeout, avoid)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "probe failed:", err)
			os.Exit(1)
		}
	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ExitOnError)
		d := dirsFlags(fs)
		o := enroll.Options{Version: server.Version}
		fs.StringVar(&o.URL, "url", "", "control plane base URL")
		fs.StringVar(&o.Token, "token", "", "provisioning token")
		fs.StringVar(&o.Listen, "listen", config.DefaultListen, "address the agent will listen on")
		fs.StringVar(&o.Address, "address", "", "address the control plane will connect to (default: auto)")
		fs.StringVar(&o.Name, "name", "", "agent name (default: hostname)")
		_ = fs.Parse(os.Args[2:])
		resp, err := enroll.Run(context.Background(), *d, o)
		if err != nil {
			fmt.Fprintln(os.Stderr, "enroll failed:", err)
			os.Exit(1)
		}
		fmt.Printf("enrolled as %q (agent id %d); certificate valid until %s\n", resp.Name, resp.AgentID, resp.NotAfter)
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		d := dirsFlags(fs)
		_ = fs.Parse(os.Args[2:])
		if err := serve(*d, logger); err != nil {
			logger.Fatalf("serve: %v", err)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func serve(d config.Dirs, logger *log.Logger) error {
	if !config.Exists(d.CertFile()) || !config.Exists(d.KeyFile()) || !config.Exists(d.CAFile()) {
		return config.ErrNotEnrolled
	}
	cfg, err := config.Load(d)
	if err != nil {
		return err
	}
	// Older agent.json files may predate the dnsdist secrets; Save fills them.
	if cfg.DnsdistAPIKey == "" || cfg.DnsdistConsoleKey == "" {
		if err := config.Save(d, cfg); err != nil {
			return err
		}
	}
	holder := &pki.Holder{}
	if err := holder.LoadFiles(d.CertFile(), d.KeyFile()); err != nil {
		return fmt.Errorf("load certificate: %w", err)
	}
	for _, dir := range []string{d.Desired(), d.Status(), d.Dnsdist(), d.Keepalived()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	if os.Getenv("AGENT_DEBUG") != "" {
		// Full stderr of failed commands; errors themselves carry one line.
		execx.Debug = logger
	}
	// R6.5: restart recovery. An upgraded binary that keeps restarting without the control plane
	// confirming it is replaced by the preserved previous one.
	if exe, err := os.Executable(); err == nil {
		rec, restored, rerr := selfupdate.Recover(d.State, exe, server.Version)
		switch {
		case rerr != nil:
			logger.Printf("upgrade recovery: %v", rerr)
		case restored:
			logger.Printf("upgrade recovery: %s", rec.Reason)
			logger.Printf("restored the previous agent binary (%s); exiting so the service manager starts it", rec.From)
			os.Exit(0)
		}
	}
	host := services.Host{R: execx.Real{}}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	dohGW := dohgateway.New(host)
	dohGW.StoreDir = d.Certs()           // the unit loads the agent's validated generation, never the receiver's files
	activ := activation.New(d, logger)   // every encrypted protocol is off until the operator authorizes it
	certs := certificates.New(d, logger) // locked: refuses an enabled spec until its activation is approved
	certs.Ctx = ctx
	defer certs.Stop()
	mgmtCerts := mgmtcert.NewStore(d)
	adminSrv := adminaccess.New(logger)
	adminSrv.Certs = mgmtCerts
	var mgr *roles.Manager
	ubRole := unboundrole.New(unboundrole.Env{Run: host.R, IsLoadBalancer: func() bool { return isLoadBalancer(mgr) }}, filepath.Join(d.State, "unbound"))
	dotRole := unbounddot.New(unbounddot.Env{Run: host.R}, d, filepath.Join(d.State, "unbound-dot"))
	mgr = roles.NewManager(d, logger,
		adguard.New(host),
		dnsdist.New(host, d, cfg.DnsdistAPIKey, cfg.DnsdistConsoleKey),
		keepalived.NewWithDirs(host, d),
		ipvsbackend.New(host),
		dohGW, // locked: refuses an enabled spec until its activation is approved
		certs,
		activ,
		aaccess.New(adminSrv, d.Certs(), agentPort(cfg.Listen)),
		ubRole,
		dotRole, // off by default; refuses an enabled spec without the operator's "dot" grant
	)
	// The DoH gateway does not attempt activation while AdGuard Home's DoH policy is known to have
	// failed: it could only fail too, and recreating it every 30 seconds helps nobody. It resumes by
	// itself when that failure clears.
	mgr.SetPrereq("doh_gateway", func(spec any) (string, error) {
		if gs, ok := spec.(*dohgateway.Spec); ok && gs.Enabled {
			if h := mgr.Held("adguard"); h != nil && h.WaitingFor == "" && h.Scope == adguard.ScopeDoHPolicy {
				return "adguard", fmt.Errorf("AdGuard Home is not prepared for the DoH gateway (%s): %s", h.Class, h.Reason)
			}
		}
		return "", nil
	})
	dohGW.Inputs = func() string {
		c := mgr.Common("adguard")
		return fmt.Sprintf("adguard:%s/%s/%v", c.AppliedHash, c.State, c.Retry != nil)
	}
	dotTrust := newDotTrust(d, mgr, host, dotRole)
	dotRole.Restoring = true // the stored DoT spec is kept at start even if the grant is not loaded yet; every pass still enforces the grant
	if err := mgr.Load(); err != nil {
		return err
	}
	dotRole.Restoring = false
	delivery := newCertDelivery(ctx, d, cfg, mgr, host, logger)
	certs.Refuse, certs.Promoted = delivery.RefuseReceiver, delivery.Reload
	mgr.Start(ctx)
	go dotTrust.Recover(ctx) // an interrupted trust change is put back, never finished
	delivery.Recover()       // a delivery that was being verified when the agent stopped is settled from the store, never repeated
	defer delivery.Wait()
	srv := &server.Server{
		Dirs: d, Cfg: cfg, Host: host, Manager: mgr, Holder: holder, Logger: logger, MgmtCerts: mgmtCerts, CertDelivery: delivery, DotTrust: dotTrust,
		UnboundAdopt: &unboundadopt.Env{R: host.R, StateDir: filepath.Join(d.State, "unbound"), Arch: runtime.GOARCH,
			IsLoadBalancer: func() bool { return isLoadBalancer(mgr) }},
		Updater: &selfupdate.Updater{Version: server.Version, Logger: logger, StateDir: d.State,
			Required: func() []string { return keepalived.ActiveRequires(keepalived.ConfPath) }},
	}
	ubRole.Guard = srv.TryHoldUnbound
	dotRole.Guard = srv.TryHoldUnbound // the DoT change never runs beside an Unbound configuration change // the background installation check never runs beside a configuration change
	srv.RecoverUnboundOperations(ctx)  // a configuration change the agent was in the middle of is settled from the host, never repeated
	return srv.ListenAndServe(ctx)
}

// agentPort is the port of the agent's own API; administration listeners may never use it.
func agentPort(listen string) int {
	_, p, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

// isLoadBalancer is true while a dnsdist or keepalived role is enabled on this host: a dedicated director gets no Unbound (R6.3 C2).
func isLoadBalancer(m *roles.Manager) bool {
	if k, ok := m.Spec("keepalived").(*keepalived.Spec); ok && k != nil && k.Enabled {
		return true
	}
	if d, ok := m.Spec("dnsdist").(*dnsdist.Spec); ok && d != nil && d.Enabled {
		return true
	}
	return false
}
