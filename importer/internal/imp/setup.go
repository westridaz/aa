package imp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Marker is the first line of every unit this program writes. A file without it is somebody else's and is never replaced or removed.
const Marker = "# Written by " + Name + ". Change it with: " + Name + " setup"

// ServiceUnit runs one import as a throw-away account. Its one privilege is reading files whatever their permissions (the key and the token belong
// to root); it can write its own state directory only, and has no other capability, no new privileges and no device.
const ServiceUnit = Marker + `
[Unit]
Description=Push the renewed DNS certificate to AdGuard Admin
Documentation=file:` + ConfigFile + `
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=` + BinaryPath + ` run
TimeoutStartSec=6min
DynamicUser=yes
StateDirectory=` + Name + `
AmbientCapabilities=CAP_DAC_READ_SEARCH
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
LimitCORE=0
UMask=0077
`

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
}

func (s Setup) at(p string) string { return filepath.Join("/", s.Root, p) }

func (s Setup) units() (service, timer string) {
	return UnitDir + "/" + Name + ".service", UnitDir + "/" + Name + ".timer"
}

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

// Apply writes the configuration and the units. It starts nothing: Enable does.
func (s Setup) Apply(c Config) error {
	if err := c.Check(); err != nil {
		return err
	}
	service, timer := s.units()
	for _, p := range []string{service, timer} {
		if err := s.ours(p); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(s.at(ConfigDir), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.at(ConfigDir), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := writeAtomic(s.at(ConfigFile), append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(s.at(UnitDir), 0o755); err != nil {
		return err
	}
	if err := writeAtomic(s.at(service), []byte(ServiceUnit), 0o644); err != nil {
		return err
	}
	if err := writeAtomic(s.at(timer), []byte(TimerUnit(c.IntervalMin)), 0o644); err != nil {
		return err
	}
	if err := s.Systemctl("daemon-reload"); err != nil {
		return err
	}
	if s.Systemctl("is-active", "--quiet", Name+".timer") == nil {
		return s.Systemctl("restart", Name+".timer") // a new interval counts from now
	}
	return nil
}

// Enable starts the timer, now and at every boot.
func (s Setup) Enable() error { return s.Systemctl("enable", "--now", Name+".timer") }

// Remove takes the units away; purge also the configuration, the token and the state. Nothing else on the host is touched.
func (s Setup) Remove(purge bool) error {
	service, timer := s.units()
	for _, p := range []string{service, timer} {
		if err := s.ours(p); err != nil {
			return err
		}
	}
	if _, err := os.Stat(s.at(timer)); err == nil {
		if err := s.Systemctl("disable", "--now", Name+".timer"); err != nil {
			return err
		}
	}
	if _, err := os.Stat(s.at(service)); err == nil {
		if err := s.Systemctl("stop", Name+".service"); err != nil { // a run that is going on right now
			return err
		}
	}
	for _, p := range []string{timer, service} {
		if err := os.Remove(s.at(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if purge {
		for _, p := range []string{ConfigDir, StateDir, "/var/lib/private/" + Name} {
			if err := os.RemoveAll(s.at(p)); err != nil {
				return err
			}
		}
	}
	return s.Systemctl("daemon-reload")
}
