// Command adguard-admin-cert-importer pushes a renewed certificate to AdGuard Admin. See package imp.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"adguard-admin/cert-importer/internal/imp"
)

// Version and Commit are set by the build.
var Version, Commit = "dev", "unknown"

const usage = `usage: ` + imp.Name + ` <command>

  setup --manager-url https://... --source-id N --certificate FILE --private-key FILE
        [--manager-ca FILE] [--interval MINUTES]
                 write the configuration and its own service and timer; starts nothing
                 (run it again with only the settings that change)
  set-token      read the import token from standard input and store it, readable by root only
  check          read and check the files, then ask the manager; sends no certificate and no key
  enable         check, then start the timer
  run            one import (what the timer does)
  status         the result of the last run
  remove [--purge]
                 stop and remove the service and timer; --purge also the settings, token and state
  version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := command(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, imp.Name+":", err)
		os.Exit(1)
	}
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func command(name string, args []string) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	configFile := imp.ConfigFile
	s := imp.Setup{Systemctl: systemctl}
	switch name {
	case "version", "--version":
		fmt.Println(imp.Name, Version, "commit", Commit)
		return nil
	case "setup":
		var c imp.Config
		if _, err := os.Stat(imp.ConfigFile); err == nil {
			if c, err = imp.Load(imp.ConfigFile); err != nil {
				return err
			}
		}
		fs.StringVar(&c.ManagerURL, "manager-url", c.ManagerURL, "https address of AdGuard Admin")
		fs.IntVar(&c.SourceID, "source-id", c.SourceID, "number of the import source")
		fs.StringVar(&c.Certificate, "certificate", c.Certificate, "full chain file")
		fs.StringVar(&c.PrivateKey, "private-key", c.PrivateKey, "private key file")
		fs.StringVar(&c.ManagerCA, "manager-ca", c.ManagerCA, "CA file for the manager's certificate")
		fs.IntVar(&c.IntervalMin, "interval", c.IntervalMin, "minutes between runs (default 15)")
		if err := parse(fs, args); err != nil {
			return err
		}
		if err := s.Apply(c); err != nil {
			return err
		}
		fmt.Println("settings, service and timer are in place. Next: set-token, check, enable. Nothing was started.")
		return nil
	case "set-token":
		if err := parse(fs, args); err != nil {
			return errors.New("give the token on standard input, never as an argument")
		}
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return err
		}
		if err := os.MkdirAll(imp.ConfigDir, 0o700); err != nil {
			return err
		}
		if err := imp.WriteToken(imp.TokenFile, string(b)); err != nil {
			return err
		}
		fmt.Println("the token is stored in", imp.TokenFile)
		return nil
	case "remove":
		purge := fs.Bool("purge", false, "also remove settings, token and state")
		if err := parse(fs, args); err != nil {
			return err
		}
		return s.Remove(*purge)
	case "status":
		b, err := imp.ReadStatus(imp.StatePathIn(imp.StateDir))
		if err != nil {
			return errors.New("there is no result yet")
		}
		fmt.Print(string(b))
		return nil
	case "run", "check", "enable":
		if name != "enable" {
			fs.StringVar(&configFile, "config", configFile, "another configuration file")
		}
		if err := parse(fs, args); err != nil {
			return err
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		return errors.New("unknown command")
	}

	c, err := imp.Load(configFile)
	if err != nil {
		return err
	}
	dir := os.Getenv("STATE_DIRECTORY") // from systemd
	if dir == "" {
		dir = imp.StateDir
	}
	r := &imp.Runner{Config: c, StatePath: imp.StatePathIn(dir), Version: Version, Log: log.New(os.Stderr, "", 0), Now: time.Now, Sleep: time.Sleep}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if name == "run" {
		if st := r.Run(ctx); !st.OK {
			return errors.New("the import did not work: " + st.Outcome)
		}
		return nil
	}
	out, err := r.Check(ctx)
	if b, e := json.MarshalIndent(out, "", "  "); e == nil {
		fmt.Println(string(b))
	}
	if err != nil {
		return err
	}
	if name == "enable" {
		if err := s.Enable(); err != nil {
			return err
		}
		fmt.Printf("the timer runs every %d minutes\n", c.IntervalMin)
	}
	return nil
}

func parse(fs *flag.FlagSet, args []string) error {
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("unexpected argument") // not repeated: it could be a secret
	}
	return nil
}
