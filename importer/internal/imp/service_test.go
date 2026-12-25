package imp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// accounts is useradd and userdel on the passwd file of a test root.
func accounts(root string, calls *[]string) func(...string) error {
	p := filepath.Join(root, "etc/passwd")
	return func(a ...string) error {
		*calls = append(*calls, strings.Join(a, " "))
		b, _ := os.ReadFile(p)
		if a[0] == "useradd" {
			return os.WriteFile(p, append(b, []byte(User+":x:998:998:"+UserNote+":/nonexistent:/usr/sbin/nologin\n")...), 0o644)
		}
		var keep []string
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(l, a[1]+":") {
				keep = append(keep, l)
			}
		}
		return os.WriteFile(p, []byte(strings.Join(keep, "\n")), 0o644)
	}
}

func setupRoot(t *testing.T, passwd string) (Setup, *[]string, func(string) string) {
	root, calls := t.TempDir(), &[]string{}
	for _, d := range []string{"usr/lib/systemd", "etc"} {
		_ = os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	_ = os.WriteFile(filepath.Join(root, proxyd), nil, 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/passwd"), []byte("root:x:0:0:root:/root:/bin/sh\n"+passwd), 0o644)
	s := Setup{Root: root, Version: 255, Account: accounts(root, calls), Systemctl: func(a ...string) error {
		*calls = append(*calls, strings.Join(a, " "))
		if a[0] == "is-active" {
			return errors.New("inactive")
		}
		return nil
	}}
	return s, calls, func(p string) string { b, _ := os.ReadFile(filepath.Join(root, p)); return string(b) }
}

func good() Config {
	return Config{ManagerURL: "https://aa.test:8443", ManagerAddr: "192.0.2.7", SourceID: 1, Certificate: "/x/fullchain.pem", PrivateKey: "/x/privkey.pem"}
}

func TestTheUnitsGiveTheServiceItsFilesOneAddressAndNothingElse(t *testing.T) {
	s, _, read := setupRoot(t, "")
	c := good()
	c.ManagerCA = "/x/ca.pem"
	if err := s.Apply(c); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{".service", "-check.service"} {
		svc := read(unit(u))
		var given []string
		for _, l := range strings.Split(svc, "\n") {
			if strings.HasPrefix(l, "LoadCredential=") || strings.HasPrefix(l, "Bind") {
				given = append(given, l)
			}
		}
		want := "LoadCredential=config:" + ConfigFile + "|LoadCredential=token:" + TokenFile + "|LoadCredential=certificate:/x/fullchain.pem|LoadCredential=private-key:/x/privkey.pem|" +
			"LoadCredential=manager-ca:/x/ca.pem|BindReadOnlyPaths=" + BinaryPath + "|BindReadOnlyPaths=" + LinkSock
		if strings.Join(given, "|") != want {
			t.Fatalf("%s is given: %v", u, given)
		}
		for _, w := range []string{"\nRootDirectory=" + RootDir + "\n", "\nPrivateNetwork=yes\n", "\nRestrictAddressFamilies=AF_UNIX\n", "\nCapabilityBoundingSet=\n", "\nAmbientCapabilities=\n", "\nSupplementaryGroups=\n", "\nNoNewPrivileges=yes\n"} {
			if !strings.Contains(svc, w) {
				t.Fatalf("%s: no %q", u, w)
			}
		}
		if strings.Contains(svc, "CAP_") || strings.Contains(svc, "DynamicUser") {
			t.Fatal(svc)
		}
	}
	link := read(unit("-link.service"))
	if !strings.Contains(link, " 192.0.2.7:8443\n") || strings.Contains(link, "LoadCredential") || !strings.Contains(link, "IPAddressDeny=any\nIPAddressAllow=192.0.2.7\n") {
		t.Fatal(link)
	}
	if sock := read(unit("-link.socket")); !strings.Contains(sock, "SocketUser="+User+"\nSocketMode=0600\n") {
		t.Fatal(sock)
	}
	c.ManagerURL, c.ManagerAddr = "https://aa.test", "2001:db8::7"
	if s.Apply(c) != nil || !strings.Contains(read(unit("-link.service")), " [2001:db8::7]:443\n") {
		t.Fatal(read(unit("-link.service")))
	}
}

func TestTheAccountIsMadeOnceAndOnlyOurOwnIsRemoved(t *testing.T) {
	s, calls, read := setupRoot(t, "")
	for range 2 {
		if err := s.Apply(good()); err != nil {
			t.Fatal(err)
		}
	}
	all := strings.Join(*calls, "|")
	if strings.Count(all, "useradd") != 1 || !strings.Contains(all, "--system") || !strings.Contains(all, "nologin") || strings.Contains(all, "--groups") {
		t.Fatal(all)
	}
	if err := s.Remove(false); err != nil || !strings.Contains(read("etc/passwd"), User) {
		t.Fatal("without --purge the account stays")
	}
	if err := s.Remove(true); err != nil || strings.Contains(read("etc/passwd"), User) || read("etc/passwd")[:5] != "root:" {
		t.Fatal(err, read("etc/passwd"))
	}
	// somebody else's account of that name
	for _, other := range []string{User + ":x:1001:1001:A Person:/home/x:/bin/bash\n", User + ":x:0:0:" + UserNote + ":/:/bin/sh\n"} {
		s, calls, read = setupRoot(t, other)
		if s.Apply(good()) == nil || read(unit(".service")) != "" || read(ConfigFile) != "" || len(*calls) != 0 {
			t.Fatal("an account of somebody else was used")
		}
		if err := s.Remove(true); err != nil || strings.Contains(strings.Join(*calls, "|"), "userdel") {
			t.Fatal("an account of somebody else was removed", err)
		}
	}
}

func TestSetupRefusesAHostThatCannotConfine(t *testing.T) {
	s, _, read := setupRoot(t, "")
	s.Version = 245
	if s.Apply(good()) == nil {
		t.Fatal("an old systemd was accepted")
	}
	s.Version = 255
	_ = os.Remove(s.at(proxyd))
	if s.Apply(good()) == nil {
		t.Fatal("no proxy, and no refusal")
	}
	s, _, read = setupRoot(t, "")
	for _, bad := range []string{"/x/a b.pem", "/x/%h.pem", "/x/a\"b", "/x/a:b", "/x/a\\b"} {
		c := good()
		c.PrivateKey = bad
		if s.Apply(c) == nil {
			t.Fatalf("%q went into a unit", bad)
		}
	}
	c := good()
	c.ManagerAddr = ""
	if s.Apply(c) == nil || read(unit(".service")) != "" {
		t.Fatal("no address, and no refusal")
	}
	for _, bad := range []string{"0.0.0.0", "10.0.0.0/8", "any", "224.0.0.1", "fe80::1%eth0", "::", "::ffff:192.0.2.1", "192.0.2.1 192.0.2.2"} {
		c.ManagerAddr = bad
		if c.Check() == nil {
			t.Fatalf("%q is not one address", bad)
		}
	}
}

func TestTheManagersAddressIsNeverAGuess(t *testing.T) {
	ask := func(list ...string) func(string) ([]netip.Addr, error) {
		return func(string) (out []netip.Addr, err error) {
			for _, a := range list {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		}
	}
	for _, x := range []struct {
		url, have string
		found     []string
		want      string
	}{
		{"https://aa.test", "", []string{"192.0.2.7", "::ffff:192.0.2.7"}, "192.0.2.7"},
		{"https://aa.test", "192.0.2.9", []string{"192.0.2.7"}, "192.0.2.9"}, // kept: a changed DNS answer opens nothing
		{"https://192.0.2.8:8443", "192.0.2.9", nil, "192.0.2.8"},
		{"https://[2001:db8::1]", "", nil, "2001:db8::1"},
		{"https://aa.test", "", []string{"192.0.2.7", "192.0.2.8"}, ""},
		{"https://aa.test", "", nil, ""},
	} {
		c := Config{ManagerURL: x.url, ManagerAddr: x.have}
		if err := c.FindManager(ask(x.found...)); (err == nil) != (x.want != "") || c.ManagerAddr != x.want {
			t.Fatalf("%+v: %q %v", x, c.ManagerAddr, err)
		}
	}
}

const confinedStatus = "Uid:\t998\t998\t998\t998\nGid:\t997\t997\t997\t997\nGroups:\t997\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n"

func TestAServiceWithOneRightTooManyIsNoticed(t *testing.T) {
	none, no := func(string) bool { return false }, func(int) bool { return false }
	if err := judge(998, 998, confinedStatus, none, no); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string][2]string{
		"cap":      {"CapEff:\t0000000000000000", "CapEff:\t0000000000000004"},
		"bounding": {"CapBnd:\t0000000000000000", "CapBnd:\t000001ffffffffff"},
		"missing":  {"CapAmb:\t0000000000000000\n", ""},
		"newprivs": {"NoNewPrivs:\t1", "NoNewPrivs:\t0"},
		"seccomp":  {"Seccomp:\t2", "Seccomp:\t0"},
		"group":    {"Groups:\t997", "Groups:\t997 42"},
	} {
		if judge(998, 998, strings.Replace(confinedStatus, change[0], change[1], 1), none, no) == nil {
			t.Fatalf("%s was not noticed", what)
		}
	}
	if judge(0, 0, confinedStatus, none, no) == nil || judge(998, 0, confinedStatus, none, no) == nil {
		t.Fatal("root was not noticed")
	}
	if judge(998, 998, confinedStatus, func(p string) bool { return p == "/etc/passwd" }, no) == nil {
		t.Fatal("the host's files were not noticed")
	}
	if judge(998, 998, confinedStatus, none, func(f int) bool { return f == syscall.AF_INET6 }) == nil {
		t.Fatal("a network was not noticed")
	}
}

func TestAnUnconfinedServiceReadsAndSendsNothing(t *testing.T) {
	g := newRig(t)
	g.days(-1, 44)
	g.r.Confined = func() error { return errors.New("it can see the host's files") }
	if st := g.run(NotConfined); st.OK || st.Leaf != "" || g.m.posts+g.m.gets+g.m.reports != 0 {
		t.Fatalf("%+v", st)
	}
	if _, err := g.r.Check(context.Background()); err == nil || !strings.Contains(err.Error(), NotConfined) || g.m.gets != 0 {
		t.Fatal(err)
	}
}

func TestTheServiceTakesItsFilesFromItsCredentials(t *testing.T) {
	g := newRig(t)
	g.days(-1, 44)
	d := t.TempDir()
	for from, to := range map[string]string{"fullchain.pem": credCert, "privkey.pem": credKey, "token": credToken, "manager-ca.pem": credCA} {
		b, err := os.ReadFile(g.p(from))
		if err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(d, to), b, 0o440) // systemd's own mode for a service with an account
	}
	_ = os.WriteFile(filepath.Join(d, credConfig), []byte(`{"manager_url":"`+g.r.Config.ManagerURL+`","manager_address":"127.0.0.1","source_id":7,"certificate":"/not/here","private_key":"/nor/here","manager_ca":"/x/ca"}`), 0o440)
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	if ForService(&Runner{}) == nil {
		t.Fatal("--service without credentials")
	}
	t.Setenv("CREDENTIALS_DIRECTORY", d)
	r := &Runner{StatePath: g.r.StatePath, Now: g.r.Now, Sleep: g.r.Sleep, Log: log.New(io.Discard, "", 0)}
	if err := ForService(r); err != nil {
		t.Fatal(err)
	}
	if st := r.Run(context.Background()); st.Outcome != NotConfined || g.m.posts != 0 { // this test is not confined, and it says so
		t.Fatalf("%+v", st)
	}
	r.Confined, r.Dial = nil, nil
	if st := r.Run(context.Background()); st.Outcome != Imported {
		t.Fatalf("%+v", st)
	}
}

func TestAResultIsReadWithoutFollowingAnything(t *testing.T) {
	d := t.TempDir()
	secret := filepath.Join(d, "secret")
	_ = os.WriteFile(secret, []byte(`{"outcome":"stolen"}`), 0o600)
	link := StatePathIn(d)
	_ = os.Symlink(secret, link)
	if _, err := ReadResult(link, &Status{}); err == nil {
		t.Fatal("a link was followed")
	}
	_ = os.Remove(link)
	_ = syscall.Mkfifo(link, 0o644)
	if _, err := ReadResult(link, &Status{}); err == nil {
		t.Fatal("a pipe was read")
	}
	_ = os.Remove(link)
	_ = os.WriteFile(link, []byte(`{"outcome":"ok\u001b[2J","surprise":"x"}`), 0o644)
	b, err := ReadResult(link, &Status{})
	if err != nil || bytes.Contains(b, []byte{0x1b}) || bytes.Contains(b, []byte("surprise")) {
		t.Fatalf("%q %v", b, err)
	}
}
