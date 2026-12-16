package unbound

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Check statuses.
const (
	Passed     = "passed"
	Failed     = "failed"
	NotChecked = "not_checked"
)

// Check is one separately proven fact. Group says which of the six statements it belongs to.
type Check struct {
	ID       string `json:"id"`
	Group    string `json:"group"` // package, config, process, sockets, resolution, dnssec, host
	Status   string `json:"status"`
	Detail   string `json:"detail,omitempty"`
	Advisory bool   `json:"advisory,omitempty"` // reported, but does not decide readiness
}

// Report is the outcome of one verification.
type Report struct {
	Checks    []Check `json:"checks"`
	Ready     bool    `json:"ready"`
	Unsafe    string  `json:"unsafe,omitempty"` // a listener that must never exist (port 53, a non-loopback address)
	CheckedAt string  `json:"checked_at"`
	DNS       bool    `json:"dns_checked"`
	Version   string  `json:"version,omitempty"`
}

func (r *Report) add(id, group string, err error, okDetail string) {
	c := Check{ID: id, Group: group, Status: Passed, Detail: okDetail}
	if err != nil {
		c.Status, c.Detail = Failed, err.Error()
	}
	r.Checks = append(r.Checks, c)
}

func (r *Report) skip(id, group, why string) {
	r.Checks = append(r.Checks, Check{ID: id, Group: group, Status: NotChecked, Detail: why})
}

// Get returns a check by id.
func (r *Report) Get(id string) (Check, bool) {
	for _, c := range r.Checks {
		if c.ID == id {
			return c, true
		}
	}
	return Check{}, false
}

var anchorRe = regexp.MustCompile(`(?m)^\.\s+(?:\d+\s+)?IN\s+(DS|DNSKEY)\s+(\d+)\s`)

// rootKeyOK says a trust-anchor file holds a root DS or DNSKEY record (the 2017 or 2024 root KSK for DS).
func rootKeyOK(b []byte) error {
	s := string(b)
	for _, m := range anchorRe.FindAllStringSubmatch(s, -1) {
		if m[1] == "DS" && (m[2] == "20326" || m[2] == "38696") {
			return nil
		}
		if m[1] == "DNSKEY" {
			return nil
		}
	}
	// the autotrust file the daemon maintains has the form ". 86400 IN DNSKEY 257 3 8 ..." (a KSK record), covered above; the
	// package file may also carry the DS as "20326 8 2 <hex>"
	if strings.Contains(s, "20326 8 2") || strings.Contains(s, "38696 8 2") {
		return nil
	}
	return fmt.Errorf("no root DS or DNSKEY record found")
}

func (e Env) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (e Env) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e Env) query() QueryFunc {
	if e.Query != nil {
		return e.Query
	}
	return RealQuery
}

func isLoopback(a string) bool {
	return a == "::1" || strings.HasPrefix(a, "127.")
}

// Verify proves the installation fact by fact. dns=false skips the network-dependent checks (used by the steady-state loop between full
// verifications). It never changes the host.
func (e Env) Verify(ctx context.Context, spec *Spec, rec *Record, dns bool) Report {
	r := Report{CheckedAt: e.now().UTC().Format(time.RFC3339), DNS: dns}
	port := spec.Settings.Port
	v6 := rec.IPv6

	// package installed
	var perr error
	for _, p := range Packages {
		out, _, err := e.Run.Run(ctx, "dpkg-query", "-W", "-f", "${db:Status-Abbrev} ${Version}", p)
		st := strings.Fields(string(out))
		if err != nil || len(st) < 2 || st[0] != "ii" {
			perr = fmt.Errorf("package %s is not fully installed", p)
			break
		}
		if p == "unbound" {
			r.Version = st[1]
		}
	}
	r.add("package_installed", "package", perr, strings.Join(Packages, ", "))

	// configuration valid
	_, errb, cerr := e.Run.Run(ctx, "unbound-checkconf")
	if cerr != nil {
		cerr = fmt.Errorf("unbound-checkconf failed: %s", firstLine(strings.TrimSpace(string(errb))+" "+cerr.Error()))
	}
	r.add("config_valid", "config", cerr, "unbound-checkconf accepts the whole configuration")

	// process
	out, _, serr := e.Run.Run(ctx, "systemctl", "show", "unbound", "-p", "ActiveState", "-p", "SubState", "-p", "MainPID", "-p", "UnitFileState")
	props := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			props[k] = v
		}
	}
	pid, _ := strconv.Atoi(props["MainPID"])
	var perr2 error
	if serr != nil || props["ActiveState"] != "active" || pid <= 0 {
		perr2 = fmt.Errorf("unbound.service is %s/%s (MainPID %d)", props["ActiveState"], props["SubState"], pid)
	}
	r.add("process_running", "process", perr2, fmt.Sprintf("active, MainPID %d", pid))
	var enErr error
	if props["UnitFileState"] != "enabled" {
		enErr = fmt.Errorf("the unit is %q, not enabled; it would not start after a reboot", props["UnitFileState"])
	}
	r.add("enabled_at_boot", "process", enErr, "enabled")

	// sockets
	ls, lerr := e.listeners(ctx)
	if lerr != nil {
		r.add("sockets_expected", "sockets", lerr, "")
		r.skip("no_port53", "sockets", "sockets could not be listed")
		r.skip("no_external_listener", "sockets", "sockets could not be listed")
	} else {
		have := map[string]bool{}
		var p53, ext []string
		for _, l := range ls {
			if l.Process != "unbound" {
				continue
			}
			have[fmt.Sprintf("%s %s %d", l.Proto, l.Addr, l.Port)] = true
			if l.Port == 53 {
				p53 = append(p53, l.String())
			}
			if !isLoopback(l.Addr) {
				ext = append(ext, l.String())
			}
		}
		var miss []string
		want := []string{"127.0.0.1"}
		if v6 {
			want = append(want, "::1")
		}
		for _, a := range want {
			for _, pr := range []string{"tcp", "udp"} {
				if !have[fmt.Sprintf("%s %s %d", pr, a, port)] {
					miss = append(miss, fmt.Sprintf("%s %s:%d", pr, a, port))
				}
			}
		}
		var serr2 error
		if len(miss) > 0 {
			serr2 = fmt.Errorf("not listening: %s", strings.Join(miss, ", "))
		}
		r.add("sockets_expected", "sockets", serr2, fmt.Sprintf("TCP and UDP %d on %s", port, strings.Join(want, " and ")))
		var e53 error
		if len(p53) > 0 {
			e53 = fmt.Errorf("unbound listens on port 53: %s", strings.Join(p53, ", "))
			r.Unsafe = e53.Error()
		}
		r.add("no_port53", "sockets", e53, "no Unbound listener on port 53")
		var eext error
		if len(ext) > 0 {
			eext = fmt.Errorf("unbound listens on a non-loopback address: %s", strings.Join(ext, ", "))
			r.Unsafe = eext.Error()
		}
		r.add("no_external_listener", "sockets", eext, "every Unbound listener is loopback")
		// other services' listeners
		var now []string
		for _, l := range ls {
			if l.Process != "unbound" {
				now = append(now, l.Proto+" "+l.Addr+":"+strconv.Itoa(l.Port))
			}
		}
		c := Check{ID: "other_listeners_unchanged", Group: "host", Status: Passed, Advisory: true, Detail: "listeners of other services are as before"}
		if !sameSet(now, rec.OtherListeners) {
			c.Status, c.Detail = Failed, "the set of listeners of other services changed since installation (informational: they may have changed for their own reasons)"
		}
		r.Checks = append(r.Checks, c)
	}

	// trust anchor, hints and ownership
	var aerr error
	if b, err := e.read(RootKeyLive); err != nil {
		aerr = fmt.Errorf("%s is missing: %v", RootKeyLive, err)
	} else if err := rootKeyOK(b); err != nil {
		aerr = fmt.Errorf("%s: %v", RootKeyLive, err)
	} else if !e.exists(RootHints) {
		aerr = fmt.Errorf("%s is missing", RootHints)
	} else if e.Root == "" {
		var st syscall.Stat_t
		if err := syscall.Stat(RootKeyLive, &st); err == nil {
			if u, err := user.LookupId(strconv.Itoa(int(st.Uid))); err != nil || u.Username != "unbound" {
				aerr = fmt.Errorf("%s must belong to the unbound user so the daemon can maintain it (RFC 5011)", RootKeyLive)
			}
		}
	}
	r.add("trust_anchor", "dnssec", aerr, "root.key present, parses and is maintained by the daemon; root hints present")
	var oerr error
	if b, err := e.read(Fragment); err != nil {
		oerr = fmt.Errorf("the managed fragment is missing")
	} else {
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != rec.FragmentSHA {
			oerr = fmt.Errorf("the managed fragment was changed after installation (drift); this release does not rewrite it")
		}
		if fi, err := os.Stat(e.path(Fragment)); err == nil && e.Root == "" {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok && (st.Uid != 0 || fi.Mode().Perm()&0o022 != 0) {
				oerr = fmt.Errorf("the managed fragment must be root-owned and not group or world writable")
			}
		}
	}
	r.add("configuration_ownership", "config", oerr, "agent-owned fragment unchanged, root-owned")

	// resolver preservation
	now := e.SnapshotResolver(ctx)
	var rerr error
	if now != rec.ResolvBefore {
		rerr = fmt.Errorf("the system resolver configuration changed (was %+v, now %+v)", rec.ResolvBefore, now)
	}
	r.add("resolver_preserved", "host", rerr, "/etc/resolv.conf and systemd-resolved are as they were before installation")

	// resolution and DNSSEC
	if !dns {
		for _, id := range []string{"resolution", "dnssec_valid", "dnssec_bogus"} {
			g := "resolution"
			if id != "resolution" {
				g = "dnssec"
			}
			r.skip(id, g, "not part of this check")
		}
	} else {
		e.verifyDNS(ctx, &r, spec, v6)
	}

	r.Ready = true
	for _, c := range r.Checks {
		if c.Status == Failed && !c.Advisory {
			r.Ready = false
		}
	}
	return r
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, x := range a {
		m[x]++
	}
	for _, x := range b {
		m[x]--
	}
	for _, v := range m {
		if v != 0 {
			return false
		}
	}
	return true
}

func (e Env) verifyDNS(ctx context.Context, r *Report, spec *Spec, v6 bool) {
	q := e.query()
	port := strconv.Itoa(spec.Settings.Port)
	addrs := []string{"127.0.0.1:" + port}
	if v6 {
		addrs = append(addrs, "[::1]:"+port)
	}
	var rerr error
	var okN int
	for _, a := range addrs {
		for _, n := range []string{"udp", "tcp"} {
			rep, err := q(ctx, n, a, spec.Verify.Signed, false)
			switch {
			case err != nil:
				rerr = fmt.Errorf("%s %s: %v", n, a, err)
			case rep.RCode != 0 || rep.Answers == 0:
				rerr = fmt.Errorf("%s %s: rcode %d with %d answers for %s", n, a, rep.RCode, rep.Answers, spec.Verify.Signed)
			default:
				okN++
			}
		}
	}
	r.add("resolution", "resolution", rerr, fmt.Sprintf("%s resolved over %d address and transport combinations", spec.Verify.Signed, okN))
	// authenticated answer
	rep, err := q(ctx, "udp", addrs[0], spec.Verify.Signed, false)
	var derr error
	switch {
	case err != nil:
		derr = err
	case !rep.AD:
		derr = fmt.Errorf("the answer for %s is not marked authenticated (AD)", spec.Verify.Signed)
	}
	r.add("dnssec_valid", "dnssec", derr, "answer authenticated (AD) for "+spec.Verify.Signed)
	// a deliberately broken name must fail validation, and must resolve when validation is disabled (so it is not just an outage)
	// A deliberately broken name makes Unbound try every authoritative server before it gives up, which can outlast one client
	// timeout; the answer is then cached, so a repeat is quick. Only a timeout is retried, never a wrong answer.
	retry := func(cd bool) (Reply, error) {
		var rp Reply
		var err error
		for i := 0; i < 3; i++ {
			if rp, err = q(ctx, "udp", addrs[0], spec.Verify.Bogus, cd); err == nil || ctx.Err() != nil {
				break
			}
		}
		return rp, err
	}
	bad, err1 := retry(false)
	cd, err2 := retry(true)
	var berr error
	switch {
	case err1 != nil:
		berr = err1
	case err2 != nil:
		berr = err2
	case bad.RCode != 2:
		berr = fmt.Errorf("%s was not rejected (rcode %d, expected SERVFAIL)", spec.Verify.Bogus, bad.RCode)
	case cd.RCode != 0 || cd.Answers == 0:
		berr = fmt.Errorf("%s did not resolve with checking disabled (rcode %d); the SERVFAIL may be an outage, not validation", spec.Verify.Bogus, cd.RCode)
	}
	r.add("dnssec_bogus", "dnssec", berr, "a deliberately invalid name is rejected (SERVFAIL) and resolves only with checking disabled")
}
