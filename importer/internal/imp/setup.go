package imp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Marker is the first line of every unit this program writes. A file without it is somebody else's and is never replaced or removed.
const Marker = "# Written by " + Name + ". Change it with: " + Name + " setup"

// The importer runs as an account of its own, in a root directory of its own that holds nothing but this program and the public CA list. It has no
// capability and no network. systemd hands it exactly the files it needs, as credentials (copies only this service can read, in memory). Its one way
// out is a socket to the link service, which forwards to one address and one port and holds no secret: the TLS connection is the importer's own.
const (
	User     = "aa-cert-importer"
	UserNote = "AdGuard Admin certificate importer" // in the account's comment field: the account is this program's
	RootDir  = "/usr/local/lib/" + Name + "/root"
	LinkDir  = "/run/" + Name
	LinkSock = LinkDir + "/link.sock"
	proxyd   = "/usr/lib/systemd/systemd-socket-proxyd"

	minSystemd = 249 // the oldest one this was tested with
)

// Names of the credentials.
const (
	credConfig, credCert, credKey, credToken, credCA = "config", "certificate", "private-key", "token", "manager-ca"
)

// ServiceUnit is the unit of one command, "run" or "check".
func ServiceUnit(c Config, command string) string {
	ca, roots := "", "BindReadOnlyPaths=-/etc/ssl/certs/ca-certificates.crt\nBindReadOnlyPaths=-/etc/pki/tls/certs/ca-bundle.crt\n"
	if c.ManagerCA != "" {
		ca, roots = "LoadCredential="+credCA+":"+c.ManagerCA+"\n", ""
	}
	return Marker + `
[Unit]
Description=Push the renewed DNS certificate to AdGuard Admin (` + command + `)
Documentation=file:` + ConfigFile + `
Requires=` + Name + `-link.socket
After=` + Name + `-link.socket network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=` + BinaryPath + ` ` + command + ` --service
TimeoutStartSec=6min
User=` + User + `
Group=` + User + `
SupplementaryGroups=
LoadCredential=` + credConfig + `:` + ConfigFile + `
LoadCredential=` + credToken + `:` + c.TokenFile + `
LoadCredential=` + credCert + `:` + c.Certificate + `
LoadCredential=` + credKey + `:` + c.PrivateKey + `
` + ca + `StateDirectory=` + Name + `
StateDirectoryMode=0755
RootDirectory=` + RootDir + `
MountAPIVFS=yes
BindReadOnlyPaths=` + BinaryPath + `
BindReadOnlyPaths=` + LinkSock + `
` + roots + `PrivateNetwork=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
ProcSubset=pid
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RemoveIPC=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM
LimitCORE=0
UMask=0077
`
}

// LinkSocketUnit is the importer's only way out. Only its account may use it.
const LinkSocketUnit = Marker + `
[Unit]
Description=Way from the certificate importer to AdGuard Admin

[Socket]
ListenStream=` + LinkSock + `
SocketUser=` + User + `
SocketMode=0600
DirectoryMode=0755
RemoveOnStop=yes
MaxConnections=8
`

// LinkServiceUnit forwards to the manager's address and nowhere else. It sees encrypted traffic only. Where the kernel can filter by address, that is
// switched on as well; nothing depends on it.
func LinkServiceUnit(c Config) string {
	target := c.target()
	return Marker + `
[Unit]
Description=Way from the certificate importer to AdGuard Admin (` + target.String() + ` only)
Requires=` + Name + `-link.socket
After=` + Name + `-link.socket

[Service]
ExecStart=` + proxyd + ` --connections-max=8 --exit-idle-time=60s ` + target.String() + `
DynamicUser=yes
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectProc=invisible
InaccessiblePaths=-/etc/letsencrypt -/opt -/srv -/data -/mnt -` + ConfigDir + `
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
IPAddressDeny=any
IPAddressAllow=` + target.Addr().String() + `
LimitCORE=0
`
}

// target is the manager's address and port.
func (c Config) target() netip.AddrPort {
	a, _ := netip.ParseAddr(c.ManagerAddr)
	port := uint64(443)
	if u, err := url.Parse(c.ManagerURL); err == nil && u.Port() != "" {
		port, _ = strconv.ParseUint(u.Port(), 10, 16)
	}
	return netip.AddrPortFrom(a, uint16(port))
}

// FindManager settles the one address the service may reach. A name with several addresses is the operator's choice, not a guess.
func (c *Config) FindManager(lookup func(host string) ([]netip.Addr, error)) error {
	u, err := url.Parse(c.ManagerURL)
	if err != nil || u.Hostname() == "" {
		return errors.New("manager_url is not a URL")
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		c.ManagerAddr = a.Unmap().String()
		return nil
	}
	if c.ManagerAddr != "" {
		return nil
	}
	found, err := lookup(u.Hostname())
	seen := map[netip.Addr]bool{}
	var list []string
	for _, a := range found {
		if a = a.Unmap(); !seen[a] {
			seen[a], list = true, append(list, a.String())
		}
	}
	switch {
	case err != nil || len(list) == 0:
		return errors.New("the address of " + u.Hostname() + " cannot be found; name it with --manager-address")
	case len(list) > 1:
		return errors.New(u.Hostname() + " has several addresses (" + strings.Join(list, ", ") + "); choose one with --manager-address")
	}
	c.ManagerAddr = list[0]
	return nil
}

// TimerUnit starts it. A run that failed is simply followed by the next one.
func TimerUnit(minutes int) string {
	return fmt.Sprintf(Marker+`
[Unit]
Description=Look for a renewed DNS certificate every %d minutes

[Timer]
OnBootSec=2min
OnActiveSec=10s
OnUnitActiveSec=%dmin
RandomizedDelaySec=30
AccuracySec=5s

[Install]
WantedBy=timers.target
`, minutes, minutes)
}

// Setup installs the units. Root is "" on a real host.
type Setup struct {
	Root      string
	Systemctl func(args ...string) error
	Account   func(args ...string) error // useradd or userdel with its arguments
	Version   int                        // of systemd
}

func (s Setup) at(p string) string { return filepath.Join("/", s.Root, p) }

func unit(suffix string) string { return UnitDir + "/" + Name + suffix }

// everything this program writes into the unit directory
var units = []string{".timer", ".service", "-check.service", "-link.service", "-link.socket"}

func (s Setup) ours(p string) error {
	b, err := os.ReadFile(s.at(p))
	if errors.Is(err, os.ErrNotExist) || (err == nil && strings.HasPrefix(string(b), Marker)) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%s exists and was not written by this program; nothing was changed", p)
}

func (s Setup) allOurs() error {
	for _, u := range units {
		if err := s.ours(unit(u)); err != nil {
			return err
		}
	}
	return nil
}

// account looks the importer's account up: whether it exists, and whether this program made it.
func (s Setup) account() (exists, mine bool, err error) {
	b, err := os.ReadFile(s.at("/etc/passwd"))
	if err != nil {
		return false, false, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Split(l, ":"); len(f) == 7 && f[0] == User {
			return true, f[4] == UserNote && f[2] != "0", nil
		}
	}
	return false, false, nil
}

var safePath = regexp.MustCompile(`^[A-Za-z0-9/._@+=,-]+$`)

// Apply writes the configuration and the units, and makes the account. It starts nothing: Enable does.
func (s Setup) Apply(c Config) error {
	if err := c.Check(); err != nil {
		return err
	}
	if c.ManagerAddr == "" {
		return errors.New("the manager's address is not known")
	}
	for _, p := range []string{c.Certificate, c.PrivateKey, c.TokenFile, c.ManagerCA} {
		if p != "" && !safePath.MatchString(p) {
			return errors.New("a path has a character a service unit cannot hold safely; use a plain path")
		}
	}
	if s.Version < minSystemd {
		return fmt.Errorf("systemd %d is too old: the service could not be confined (%d or newer is needed)", s.Version, minSystemd)
	}
	if fi, err := os.Stat(s.at(proxyd)); err != nil || !fi.Mode().IsRegular() {
		return errors.New(proxyd + " is missing; it is part of systemd")
	}
	if err := s.allOurs(); err != nil {
		return err
	}
	exists, mine, err := s.account()
	if err != nil {
		return err
	}
	if exists && !mine {
		return errors.New("the account " + User + " exists and was not made by this program; nothing was changed")
	}
	if !exists {
		if err := s.Account("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "--comment", UserNote, User); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(s.at(ConfigDir), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.at(ConfigDir), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(s.at(RootDir), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := writeAtomic(s.at(ConfigFile), append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(s.at(UnitDir), 0o755); err != nil {
		return err
	}
	for u, text := range map[string]string{".timer": TimerUnit(c.IntervalMin), ".service": ServiceUnit(c, "run"), "-check.service": ServiceUnit(c, "check"),
		"-link.service": LinkServiceUnit(c), "-link.socket": LinkSocketUnit} {
		if err := writeAtomic(s.at(unit(u)), []byte(text), 0o644); err != nil {
			return err
		}
	}
	if err := s.Systemctl("daemon-reload"); err != nil {
		return err
	}
	// an old way out must not stay open; the next run opens the new one
	if err := s.Systemctl("stop", Name+"-link.socket", Name+"-link.service"); err != nil {
		return err
	}
	if s.Systemctl("is-active", "--quiet", Name+".timer") == nil {
		return s.Systemctl("restart", Name+".timer") // a new interval counts from now
	}
	return nil
}

// Enable starts the timer, now and at every boot.
func (s Setup) Enable() error { return s.Systemctl("enable", "--now", Name+".timer") }

// Remove takes the units away; purge also the configuration, the token, the state and the account. Nothing else on the host is touched.
func (s Setup) Remove(purge bool) error {
	if err := s.allOurs(); err != nil {
		return err
	}
	here := func(u string) bool { _, err := os.Stat(s.at(unit(u))); return err == nil }
	if here(".timer") {
		if err := s.Systemctl("disable", "--now", Name+".timer"); err != nil {
			return err
		}
	}
	for _, u := range units[1:] { // a run that is going on right now, then the way out
		if u != "-link.service" && here(u) {
			stop := []string{"stop", Name + u}
			if u == "-link.socket" {
				stop = append(stop, Name+"-link.service")
			}
			if err := s.Systemctl(stop...); err != nil {
				return err
			}
		}
	}
	for _, u := range units {
		if err := os.Remove(s.at(unit(u))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := s.Systemctl("daemon-reload"); err != nil {
		return err
	}
	if !purge {
		return nil
	}
	for _, p := range []string{ConfigDir, StateDir, "/var/lib/private/" + Name, filepath.Dir(RootDir), LinkDir} {
		if err := os.RemoveAll(s.at(p)); err != nil {
			return err
		}
	}
	if _, mine, err := s.account(); err != nil || !mine {
		return err
	}
	return s.Account("userdel", User)
}
