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
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"adguard-admin/cert-importer/internal/imp"
)

// Version and Commit are set by the build.
var Version, Commit = "dev", "unknown"

const usage = `usage: ` + imp.Name + ` <command>

  setup --manager-url https://... --source-id N --certificate FILE --private-key FILE
        [--manager-address IP|auto] [--manager-ca FILE] [--interval MINUTES]
                 make the service's own account, write the configuration, service and timer; starts nothing
                 (run it again with only the settings that change; "auto" looks the manager's address up again)
  set-token      read the import token from standard input and store it, readable by root only
  check          read and check the files, then ask the manager; sends no certificate and no key
  enable         check, then start the timer
  run            one import now, in the same confined service the timer starts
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

func systemctl(args ...string) error { return tool(append([]string{"systemctl"}, args...)...) }

func tool(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", strings.Join(args[:min(3, len(args))], " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func systemdVersion() int {
	out, err := exec.Command("systemctl", "--version").Output()
	if f := strings.Fields(string(out)); err == nil && len(f) > 1 {
		if d := strings.FieldsFunc(f[1], func(r rune) bool { return r < '0' || r > '9' }); len(d) > 0 { // "255", "249.11", "v257"
			n, _ := strconv.Atoi(d[0])
			return n
		}
	}
	return 0
}

func lookup(host string) ([]netip.Addr, error) {
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func command(name string, args []string) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	configFile := ""
	service := false
	s := imp.Setup{Systemctl: systemctl, Account: tool, Version: systemdVersion()}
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
		was, address := c.ManagerURL, ""
		fs.StringVar(&address, "manager-address", "", "the one address the service may reach")
		fs.StringVar(&c.ManagerURL, "manager-url", c.ManagerURL, "https address of AdGuard Admin")
		fs.IntVar(&c.SourceID, "source-id", c.SourceID, "number of the import source")
		fs.StringVar(&c.Certificate, "certificate", c.Certificate, "full chain file")
		fs.StringVar(&c.PrivateKey, "private-key", c.PrivateKey, "private key file")
		fs.StringVar(&c.ManagerCA, "manager-ca", c.ManagerCA, "CA file for the manager's certificate")
		fs.IntVar(&c.IntervalMin, "interval", c.IntervalMin, "minutes between runs (default 15)")
		if err := parse(fs, args); err != nil {
			return err
		}
		if err := c.Check(); err != nil {
			return err
		}
		switch {
		case address != "" && address != "auto":
			c.ManagerAddr = address
		case address == "auto" || c.ManagerURL != was:
			c.ManagerAddr = ""
		}
		if err := c.FindManager(lookup); err != nil {
			return err
		}
		if err := s.Apply(c); err != nil {
			return err
		}
		fmt.Println("the service can reach", c.ManagerAddr, "and nothing else")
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
		if out, err := exec.Command("systemctl", "show", "--value", "-p", "ExecMainStatus", imp.Name+".service").Output(); err == nil && strings.TrimSpace(string(out)) == "243" {
			fmt.Fprintln(os.Stderr, "the last run did not start: a file the service is given is missing or cannot be read; below is the run before it") // 243: CREDENTIALS
		}
		b, err := imp.ReadResult(imp.StatePathIn(imp.StateDir), &imp.Status{})
		if err != nil {
			return errors.New("there is no result yet")
		}
		fmt.Print(string(b))
		return nil
	case "run", "check", "enable":
		if name != "enable" {
			fs.StringVar(&configFile, "config", "", "tests: run here and now with this configuration, not as the service")
			fs.BoolVar(&service, "service", false, "only for the installed unit")
		}
		if err := parse(fs, args); err != nil {
			return err
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		return errors.New("unknown command")
	}

	if !service && (name == "enable" || configFile == "") {
		if os.Getenv("STATE_DIRECTORY") != "" { // started by a unit that does not say --service
			return errors.New("the service was installed by an older version; run " + imp.Name + " setup once")
		}
		return byService(name, s)
	}
	dir := os.Getenv("STATE_DIRECTORY") // from systemd
	if dir == "" {
		dir = imp.StateDir
	}
	r := &imp.Runner{StatePath: imp.StatePathIn(dir), Version: Version, Log: log.New(os.Stderr, "", 0), Now: time.Now, Sleep: time.Sleep}
	var err error
	if service {
		err = imp.ForService(r)
	} else {
		r.Config, err = imp.Load(configFile)
	}
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if name == "run" {
		if st := r.Run(ctx); !st.OK {
			return errors.New("the import did not work: " + st.Outcome)
		}
		return nil
	}
	out, err := r.Check(ctx)
	if err != nil {
		out.Problem = err.Error()
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	if service {
		if e := os.WriteFile(filepath.Join(dir, checkFile), append(b, '\n'), 0o644); e != nil {
			return e
		}
		return err
	}
	fmt.Println(string(b))
	return err
}

const checkFile = "check.json"

// byService has the installed service do it: what an operator starts by hand has the same account and the same limits as what the timer starts.
func byService(name string, s imp.Setup) error {
	c, err := imp.Load(imp.ConfigFile)
	if err != nil {
		return err
	}
	if _, err := imp.ReadToken(c.TokenFile); err != nil {
		return err
	}
	if name == "run" {
		err := systemctl("start", imp.Name+".service")
		if b, e := imp.ReadResult(imp.StatePathIn(imp.StateDir), &imp.Status{}); e == nil {
			fmt.Print(string(b))
		}
		return err
	}
	result := filepath.Join(imp.StateDir, checkFile)
	if err := os.Remove(result); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	started := systemctl("start", imp.Name+"-check.service")
	var out imp.Checked
	b, err := imp.ReadResult(result, &out)
	if err != nil {
		return errors.Join(errors.New("the service could not start; is every file it is given there? journalctl -u "+imp.Name+"-check"), started)
	}
	_ = os.Remove(result)
	fmt.Print(string(b))
	if out.Problem != "" || started != nil {
		return errors.New("the check did not pass: " + out.Problem)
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
