package dohgw

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// RunCLI is `adguard-admin-agent doh-gateway run|check --config <file>`.
//
//	check  validate the configuration and the certificate once and exit 0 only if both are good
//	       (the agent runs it on a candidate before replacing the live configuration)
//	run    serve until SIGTERM/SIGINT; on a certificate failure write the status file and exit non-zero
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
	certs, cerr := LoadFileCerts(p.CertFile, p.KeyFile, p.TLSName, time.Now(), nil)
	if args[0] == "check" {
		return cerr
	}
	if cerr != nil {
		if p.StatusFile != "" {
			st := Status{State: "not_ready", Reasons: []string{"certificate"}, Cert: certs.Check(time.Now()), UpdatedAt: time.Now().UTC()}
			if b, err := json.Marshal(st); err == nil {
				WriteStatusFile(p.StatusFile, b)
			}
		}
		return cerr
	}
	s, err := New(p, Options{Certs: certs})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return s.Run(ctx)
}
