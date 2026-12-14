package dohgw

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// RunCLI is `adguard-admin-agent doh-gateway run|check --config <file>`.
//
//	check  validate the configuration and the certificate once and exit 0 only if both are good
//	       (the agent runs it on a candidate before replacing the live configuration)
//	run    serve until SIGTERM/SIGINT; without a usable certificate it stays up, not ready, and accepts a push
func RunCLI(args []string) error {
	if len(args) == 0 || (args[0] != "run" && args[0] != "check") {
		return errors.New("usage: doh-gateway run|check --config <file>")
	}
	fs := flag.NewFlagSet("doh-gateway", flag.ContinueOnError)
	conf := fs.String("config", "/etc/adguard-admin-doh-gateway/config.json", "configuration file")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	raw, err := os.ReadFile(*conf)
	if err != nil {
		return fmt.Errorf("read the configuration: %w", err)
	}
	p, err := ParseConfig(raw)
	if err != nil {
		return err
	}
	certs := NewHotCerts(p.TLSName, nil, nil)
	cerr := certs.LoadFiles(p.CertFile, p.KeyFile)
	if args[0] == "check" {
		return cerr
	}
	// run: a missing or bad start-up certificate does NOT stop the process. It stays up, not ready
	// (every handshake fails, readiness says "certificate"), and becomes ready the moment the agent
	// pushes a valid certificate over the control socket. Exiting would only make systemd loop.
	if cerr != nil {
		log.Printf("doh-gateway: starting without a usable certificate (%s); waiting for the agent", certs.Check(time.Now()).Reason)
	}
	s, err := New(p, Options{Certs: certs})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return s.Run(ctx)
}
