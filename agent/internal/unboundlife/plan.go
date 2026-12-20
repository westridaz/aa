package unboundlife

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"adguard-admin/agent/internal/roles/unbound"
)

// ---- package simulation ----------------------------------------------------------------------------------------------------------------

// simChange is one line of an apt simulation.
type simChange struct{ Op, Name, From, To string }

var simLine = regexp.MustCompile(`^(Inst|Remv|Purg) (\S+)(?: \[([^\]]+)\])?(?: \(([^ )]+)[ )].*)?$`)

// ParseSim reads `apt-get -s` output. A line that starts like a change and cannot be read is an error: a plan that cannot be understood is
// refused, never guessed at.
func ParseSim(out string) ([]simChange, error) {
	var res []simChange
	for _, raw := range strings.Split(out, "\n") {
		l := strings.TrimSpace(raw)
		if !(strings.HasPrefix(l, "Inst ") || strings.HasPrefix(l, "Remv ") || strings.HasPrefix(l, "Purg ")) {
			continue
		}
		m := simLine.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("the simulation printed a line that cannot be read: %q", l)
		}
		res = append(res, simChange{Op: m[1], Name: m[2], From: m[3], To: m[4]})
	}
	return res, nil
}

func (e Env) simulate(ctx context.Context, args ...string) ([]simChange, error) {
	out, err := e.apt(ctx, append([]string{"-s", "-q"}, args...)...)
	if err != nil {
		return nil, err
	}
	return ParseSim(out)
}

// Expect is what a transaction is allowed to do to one package.
type Expect struct{ From, To string }

// validatePlan holds a simulated transaction to exactly what is expected. Anything else (a package not named, a new installation, a removal
// or purge, a different version, a package listed twice, a package missing) is a reason, and a plan with a reason is never executed.
// An empty want.To means "removed".
func validatePlan(changes []simChange, want map[string]Expect) []string {
	var why []string
	seen := map[string]int{}
	for _, c := range changes {
		w, named := want[c.Name]
		seen[c.Name]++
		switch {
		case c.Op == "Purg":
			why = append(why, "the plan would purge "+c.Name)
		case !named && c.Op == "Remv":
			why = append(why, "the plan would also remove "+c.Name)
		case !named:
			if c.From == "" {
				why = append(why, "the plan would also install "+c.Name+" ("+c.To+")")
			} else {
				why = append(why, "the plan would also change the version of "+c.Name+" ("+c.From+" to "+c.To+")")
			}
		case w.To == "" && c.Op != "Remv":
			why = append(why, "the plan would "+strings.ToLower(c.Op)+" "+c.Name+" instead of removing it")
		case w.To != "" && c.Op == "Remv":
			why = append(why, "the plan would remove "+c.Name)
		case w.To != "" && c.From == "":
			why = append(why, "the plan would newly install "+c.Name+" instead of changing the installed one")
		case w.To != "" && (c.From != w.From || c.To != w.To):
			why = append(why, fmt.Sprintf("the plan would take %s from %s to %s, not from %s to %s", c.Name, c.From, c.To, w.From, w.To))
		}
	}
	for n, k := range seen {
		if k > 1 {
			why = append(why, n+" appears more than once in the plan")
		}
	}
	for n := range want {
		if seen[n] == 0 {
			why = append(why, "the plan does not contain "+n)
		}
	}
	sort.Strings(why)
	return why
}

// ---- package inventory ----------------------------------------------------------------------------------------------------------------

// Inventory maps every installed package to its version.
type Inventory map[string]string

func (e Env) inventory(ctx context.Context) (Inventory, error) {
	out, err := e.run(ctx, "dpkg-query", "-W", "-f", "${binary:Package}\t${Version}\t${db:Status-Abbrev}\n")
	if err != nil {
		return nil, fmt.Errorf("the package inventory could not be read: %w", err)
	}
	inv := Inventory{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, "\t")
		if len(f) == 3 && strings.HasPrefix(strings.TrimSpace(f[2]), "ii") {
			inv[f[0]] = f[1]
		}
	}
	if len(inv) == 0 {
		return nil, fmt.Errorf("the package inventory is empty; it cannot be used to verify anything")
	}
	return inv, nil
}

// InvChange is one difference between two inventories.
type InvChange struct {
	Name string `json:"name"`
	From string `json:"from"` // empty: it was not installed
	To   string `json:"to"`   // empty: it is not installed now
}

func diffInventory(before, after Inventory) []InvChange {
	var res []InvChange
	for n, v := range before {
		if a, ok := after[n]; !ok {
			res = append(res, InvChange{Name: n, From: v})
		} else if a != v {
			res = append(res, InvChange{Name: n, From: v, To: a})
		}
	}
	for n, v := range after {
		if _, ok := before[n]; !ok {
			res = append(res, InvChange{Name: n, To: v})
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res
}

// unexpected returns the differences that are not exactly what was expected (an empty To means removed). It is empty only when the transaction
// changed what it was meant to change and nothing else.
func unexpected(changes []InvChange, want map[string]Expect) []InvChange {
	var bad []InvChange
	got := map[string]bool{}
	for _, c := range changes {
		w, ok := want[c.Name]
		if !ok || c.From != w.From || c.To != w.To {
			bad = append(bad, c)
			continue
		}
		got[c.Name] = true
	}
	for n, w := range want {
		if !got[n] {
			bad = append(bad, InvChange{Name: n, From: w.From, To: "(not changed as expected: should be " + w.To + ")"})
		}
	}
	sort.Slice(bad, func(i, j int) bool { return bad[i].Name < bad[j].Name })
	return bad
}

func renderChanges(cs []InvChange) string {
	var p []string
	for _, c := range cs {
		from, to := c.From, c.To
		if from == "" {
			from = "(absent)"
		}
		if to == "" {
			to = "(absent)"
		}
		p = append(p, c.Name+" "+from+" -> "+to)
	}
	return strings.Join(p, "; ")
}

// ---- effective configuration of Unbound -------------------------------------------------------------------------------------------------

// Effective is what unbound-checkconf reports for the options that decide where Unbound listens.
type Effective struct {
	Interfaces []string `json:"interfaces"`
	Port       int      `json:"port"`
	TLSPort    int      `json:"tls_port"`
}

func (e Env) checkconfOpt(ctx context.Context, opt, path string) ([]string, error) {
	args := []string{"-o", opt}
	if path != "" {
		args = append(args, path)
	}
	out, err := e.run(ctx, "unbound-checkconf", args...)
	if err != nil {
		return nil, err
	}
	var vals []string
	for _, l := range strings.Split(out, "\n") {
		if t := strings.TrimSpace(l); t != "" {
			vals = append(vals, t)
		}
	}
	return vals, nil
}

func (e Env) effective(ctx context.Context, path string) (Effective, error) {
	var ef Effective
	var err error
	if ef.Interfaces, err = e.checkconfOpt(ctx, "interface", path); err != nil {
		return ef, fmt.Errorf("the effective interfaces could not be read: %w", err)
	}
	for _, o := range []struct {
		name string
		to   *int
		def  int
	}{{"port", &ef.Port, 53}, {"tls-port", &ef.TLSPort, 853}} {
		v, err := e.checkconfOpt(ctx, o.name, path)
		if err != nil || len(v) != 1 {
			return ef, fmt.Errorf("the effective %s could not be read", o.name)
		}
		n, err := strconv.Atoi(v[0])
		if err != nil || n < 1 || n > 65535 {
			return ef, fmt.Errorf("the effective %s is not a port: %q", o.name, v[0])
		}
		*o.to = n
	}
	sort.Strings(ef.Interfaces)
	return ef, nil
}

func isLoopbackAddr(a string) bool {
	if i := strings.IndexByte(a, '@'); i >= 0 {
		a = a[:i]
	}
	ip := net.ParseIP(strings.Trim(a, "[]"))
	return ip != nil && ip.IsLoopback()
}

// externalListeners names every effective interface that is not a loopback address. An empty list means Unbound's own default, which is
// loopback only.
func externalListeners(ef Effective) []string {
	var bad []string
	for _, i := range ef.Interfaces {
		if !isLoopbackAddr(i) {
			bad = append(bad, i)
		}
	}
	return bad
}

// Socket is one listening socket.
type Socket struct {
	Proto, Addr, Process string
	Port                 int
}

func (e Env) sockets(ctx context.Context) ([]Socket, error) {
	out, err := e.run(ctx, "ss", "-H", "-lntup")
	if err != nil {
		return nil, fmt.Errorf("the listening sockets could not be read: %w", err)
	}
	var res []Socket
	for _, l := range unbound.ParseSS([]byte(out)) {
		res = append(res, Socket{Proto: l.Proto, Addr: l.Addr, Port: l.Port, Process: l.Process})
	}
	return res, nil
}

func wildOrLoopback(a string) bool {
	switch a {
	case "*", "0.0.0.0", "::", "127.0.0.1", "::1":
		return true
	}
	return false
}

// conflicts lists sockets of other programs that Unbound's loopback listener on port would collide with.
func conflicts(socks []Socket, port int) []string {
	var c []string
	for _, s := range socks {
		if s.Port == port && s.Process != "unbound" && wildOrLoopback(s.Addr) {
			c = append(c, fmt.Sprintf("%s %s:%d (%s)", s.Proto, s.Addr, s.Port, s.Process))
		}
	}
	sort.Strings(c)
	return c
}

// stageWithout copies the Unbound configuration text files into a private directory, leaves out skip, points the include lines at the copy
// and returns the staged main file. The caller removes the directory.
func (e Env) stageWithout(skip string) (staged, dir string, err error) {
	if err = os.MkdirAll(e.StateDir, 0o700); err != nil {
		return "", "", err
	}
	if dir, err = os.MkdirTemp(e.StateDir, "life-stage-"); err != nil {
		return "", "", err
	}
	root := "/etc/unbound"
	for _, f := range e.configFiles() {
		if f == skip {
			continue
		}
		b, rerr := os.ReadFile(e.fs(f))
		if rerr != nil {
			_ = os.RemoveAll(dir)
			return "", "", rerr
		}
		lines := strings.Split(string(b), "\n")
		for i, l := range lines {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "include:") || strings.HasPrefix(t, "include-toplevel:") {
				lines[i] = strings.ReplaceAll(l, root, filepath.Join(dir, root))
			}
		}
		dst := filepath.Join(dir, f)
		if err = os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			_ = os.RemoveAll(dir)
			return "", "", err
		}
		if err = os.WriteFile(dst, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
			_ = os.RemoveAll(dir)
			return "", "", err
		}
	}
	return filepath.Join(dir, unbound.MainConf), dir, nil
}

// ConfigCheck is the validation of what Unbound would be without the managed fragment.
type ConfigCheck struct {
	Before  Effective `json:"before"`
	After   Effective `json:"after"`
	Reasons []string  `json:"reasons"`
}

// checkWithoutFragment validates the effective configuration of the tree without the fragment, before anything is removed. It refuses an
// external listener, a configuration that does not validate, and a port that another program already holds.
func (e Env) checkWithoutFragment(ctx context.Context) ConfigCheck {
	var cc ConfigCheck
	why := func(s string) { cc.Reasons = append(cc.Reasons, s) }
	var err error
	if cc.Before, err = e.effective(ctx, ""); err != nil {
		why("the current effective configuration could not be read: " + err.Error())
		return cc
	}
	staged, dir, err := e.stageWithout(unbound.Fragment)
	if err != nil {
		why("the configuration without the fragment could not be staged: " + err.Error())
		return cc
	}
	defer os.RemoveAll(dir)
	if _, err := e.run(ctx, "unbound-checkconf", staged); err != nil {
		why("the configuration without the fragment does not validate: " + err.Error())
		return cc
	}
	if cc.After, err = e.effective(ctx, staged); err != nil {
		why("the effective configuration without the fragment could not be read: " + err.Error())
		return cc
	}
	if bad := externalListeners(cc.After); len(bad) > 0 {
		why("without the fragment Unbound would listen on a non-loopback address: " + strings.Join(bad, ", "))
	}
	socks, err := e.sockets(ctx)
	if err != nil {
		why(err.Error())
		return cc
	}
	if cc.After.Port != cc.Before.Port {
		if c := conflicts(socks, cc.After.Port); len(c) > 0 {
			why(fmt.Sprintf("without the fragment Unbound would listen on port %d, which is already held by: %s", cc.After.Port, strings.Join(c, ", ")))
		}
	}
	return cc
}
