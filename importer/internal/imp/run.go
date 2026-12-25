package imp

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Outcomes of a run that is fine.
const (
	Unchanged = "unchanged" // the manager holds exactly this certificate
	Imported  = "imported"  // it was new, a renewal, or the same leaf with another chain
	Settled   = "settled"   // the manager knows it and does not use it (an administrator went back to another one)
)

// Refused is prefixed to the manager's own reason word when it does not take a certificate.
const Refused = "refused:"

const (
	holdRefused = time.Hour      // a refused certificate is not sent again before this, unless the files change
	holdSettled = 24 * time.Hour // the same for one the manager knows but does not use
	deadline    = 5 * time.Minute
	backoffMax  = 30 * time.Second
)

// Status is the importer's whole memory. It holds no key, token or certificate.
type Status struct {
	Outcome     string    `json:"outcome"`
	OK          bool      `json:"ok"`
	LastRun     time.Time `json:"last_run"`
	LastSuccess time.Time `json:"last_success,omitzero"`
	Failures    int       `json:"consecutive_failures"`
	Attempts    int       `json:"attempts"` // requests that had to be repeated count here
	Leaf        string    `json:"leaf_fingerprint,omitempty"`
	Chain       string    `json:"chain_fingerprint,omitempty"`
	Names       []string  `json:"names,omitempty"`
	NotBefore   time.Time `json:"not_before,omitzero"`
	NotAfter    time.Time `json:"not_after,omitzero"`
	Generation  int       `json:"generation,omitempty"` // in AdGuard Admin, after the last push
	Held        *Held     `json:"held,omitempty"`
}

// Held is the last certificate the manager answered with "no" or "I know, but no".
type Held struct {
	Leaf    string    `json:"leaf_fingerprint"`
	Chain   string    `json:"chain_fingerprint"`
	Outcome string    `json:"outcome"`
	At      time.Time `json:"at"`
}

// Runner does one run.
type Runner struct {
	Config    Config
	StatePath string
	Version   string
	Log       *log.Logger
	Now       func() time.Time
	Sleep     func(time.Duration)
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error) // nil is the normal one; the service has only its link
	Confined  func() error                                                      // set in the service: what must hold before anything is read
	service   bool                                                              // the files are credentials: copies that cannot change during the run
}

func (r *Runner) load() Status {
	var s Status
	if b, err := os.ReadFile(r.StatePath); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

// ReadResult reads a result for display by root. The directory belongs to the importer's account, so nothing in it is followed or trusted: no link, no
// special file, and only the fields this program knows come out.
func ReadResult(path string, into any) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxFile {
		return nil, os.ErrInvalid
	}
	if err := json.NewDecoder(io.LimitReader(f, maxFile)).Decode(into); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(into, "", "  ")
	return append(b, '\n'), err
}

func (r *Runner) token() (string, error) {
	if r.service {
		b, err := readLimited(r.Config.TokenFile, 4096)
		if err != nil {
			return "", errors.New("the token cannot be read: " + plain(err))
		}
		return cleanToken(string(b))
	}
	return ReadToken(r.Config.TokenFile)
}

func (r *Runner) tries() int {
	if r.service {
		return 1
	}
	return 4
}

func (r *Runner) save(s Status) {
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := writeAtomic(r.StatePath, append(b, '\n'), 0o644); err != nil {
		r.Log.Printf("the state could not be written: %s", plain(err))
	}
}

// Client is the HTTPS client: the manager's certificate is always verified, there is no switch for that, no proxy is taken from the environment and
// no redirect is followed (either could carry the token somewhere else).
func (r *Runner) client() (*http.Client, *Failure) {
	var roots *x509.CertPool // nil: the system's
	if r.Config.ManagerCA != "" {
		b, err := readLimited(r.Config.ManagerCA, 1<<20)
		roots = x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(b) {
			return nil, fail(BadConfig)
		}
	}
	return &http.Client{
		Timeout:       time.Duration(r.Config.TimeoutS) * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, DialContext: r.Dial, ForceAttemptHTTP2: true},
	}, nil
}

var word = regexp.MustCompile(`^[a-z][a-z0-9_]{1,40}$`)

type api struct {
	r     *Runner
	c     *http.Client
	token string
	calls int // repeated requests
	end   time.Time
}

// once does one request. An answer that is not JSON of the expected kind never reaches the log.
func (a *api) once(ctx context.Context, method, path string, body []byte, out any) (*Failure, time.Duration) {
	req, err := http.NewRequestWithContext(ctx, method, a.r.Config.ManagerURL+path, bytes.NewReader(body))
	if err != nil {
		return fail(BadConfig), 0
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("User-Agent", Name+"/"+a.r.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.c.Do(req)
	if err != nil {
		var ce *tls.CertificateVerificationError
		if errors.As(err, &ce) {
			return fail(TLSFailed), 0
		}
		return temp(Unreachable), 0
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return temp(Unreachable), 0
	}
	if resp.StatusCode == 200 {
		if out != nil && json.Unmarshal(raw, out) != nil {
			return fail(BadAnswer), 0
		}
		return nil, 0
	}
	var e struct {
		Detail any `json:"detail"`
	}
	_ = json.Unmarshal(raw, &e)
	why, _ := e.Detail.(string)
	if !word.MatchString(why) {
		why = "http_" + strconv.Itoa(resp.StatusCode)
	}
	switch s := resp.StatusCode; {
	case s == 401:
		return fail(Unauthorized), 0
	case s == 403 && why == NetRefused:
		return fail(NetRefused), 0
	case s == 429:
		wait, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return temp("rate_limited"), time.Duration(max(wait, 0)) * time.Second
	case s >= 500 || s == 408:
		return temp(Unreachable), 0
	case s == 409 || s == 413 || s == 422:
		return fail(Refused + why), 0
	default:
		return fail(why), 0
	}
}

// do repeats a request that failed for a passing reason: a limited number of times, with growing and slightly random pauses, and never past the
// deadline of the whole run.
func (a *api) do(ctx context.Context, method, path string, body []byte, out any) *Failure {
	pause := 2 * time.Second
	for i := 1; ; i++ {
		f, wait := a.once(ctx, method, path, body, out)
		if f == nil || !f.Temp || i >= a.r.Config.Attempts {
			return f
		}
		if wait == 0 {
			wait = pause + time.Duration(rand.Int64N(int64(pause/2)))
			pause = min(pause*2, backoffMax)
		}
		if wait > 2*backoffMax || a.r.Now().Add(wait).After(a.end) {
			return f // the next run is soon enough
		}
		a.calls++
		a.r.Log.Printf("attempt %d of %d did not work (%s); again in %s", i, a.r.Config.Attempts, f.Word, wait.Round(time.Second))
		a.r.Sleep(wait)
	}
}

// Run does one run and returns its status. It is safe to run it as often as wanted: a certificate the manager already has is not sent.
func (r *Runner) Run(ctx context.Context) Status {
	prev := r.load()
	now := r.Now().UTC()
	st := Status{LastRun: now, LastSuccess: prev.LastSuccess, Failures: prev.Failures, Generation: prev.Generation, Held: prev.Held}
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	if r.Confined != nil {
		if err := r.Confined(); err != nil {
			st.Outcome, st.Failures = NotConfined, st.Failures+1
			r.save(st)
			r.Log.Printf("FAILED: %s: %s; nothing was read or sent", NotConfined, err)
			return st
		}
	}

	var a *api
	outcome, f := "", (*Failure)(nil)
	token, terr := r.token()
	client, cf := r.client()
	if terr == nil && cf == nil {
		a = &api{r: r, c: client, token: token, end: now.Add(deadline)}
	}
	pair, pf := ReadPair(r.Config.Certificate, r.Config.PrivateKey, now, r.tries(), r.Sleep)
	if pair != nil {
		st.Leaf, st.Chain, st.Names, st.NotBefore, st.NotAfter = pair.LeafFP, pair.ChainFP, pair.Names, pair.NotBefore.UTC(), pair.NotAfter.UTC()
	}
	switch {
	case terr != nil:
		r.Log.Print(terr)
		f = fail(BadToken)
	case cf != nil:
		f = cf
	case pf != nil:
		f = pf
	default:
		outcome, f = r.push(ctx, a, pair, &st, now)
	}
	if f != nil {
		outcome = f.Word
		st.Failures++
	} else {
		st.OK, st.Failures, st.LastSuccess = true, 0, now
	}
	st.Outcome = outcome
	if a != nil {
		if f == nil || (f.Word != Unauthorized && f.Word != NetRefused && f.Word != TLSFailed && f.Word != Unreachable) {
			r.report(ctx, a, st)
		}
		st.Attempts = 1 + a.calls
	}
	r.save(st)
	if f != nil {
		r.Log.Printf("FAILED: %s (%d in a row)", outcome, st.Failures)
	} else {
		r.Log.Printf("ok: %s, certificate %s, valid until %s", outcome, short(st.Leaf), st.NotAfter.Format("2006-01-02 15:04"))
	}
	return st
}

func short(fp string) string { return fp[:min(16, len(fp))] }

func (r *Runner) push(ctx context.Context, a *api, p *Pair, st *Status, now time.Time) (string, *Failure) {
	base := "/api/certificates/import/" + strconv.Itoa(r.Config.SourceID)
	var have struct {
		Certificates []struct {
			Names []string `json:"names"`
			Leaf  string   `json:"leaf_fingerprint"`
			Chain string   `json:"chain_fingerprint"`
		} `json:"certificates"`
	}
	if f := a.do(ctx, "GET", base+"/current", nil, &have); f != nil {
		return "", f
	}
	for _, c := range have.Certificates {
		slices.Sort(c.Names)
		if slices.Equal(c.Names, p.Names) && p.Same(c.Leaf, c.Chain) {
			st.Held = nil
			return Unchanged, nil
		}
	}
	if h := st.Held; h != nil && p.Same(h.Leaf, h.Chain) {
		age := now.Sub(h.At)
		if h.Outcome == Settled && age >= 0 && age < holdSettled {
			return Settled, nil
		}
		if strings.HasPrefix(h.Outcome, Refused) && age >= 0 && age < holdRefused {
			return "", fail(h.Outcome) // still refused; the key is not sent again for nothing
		}
	}
	body, err := json.Marshal(map[string]string{"fullchain_pem": string(p.Cert), "privkey_pem": string(p.Key)})
	if err != nil {
		return "", fail(BadCertificate)
	}
	defer clear(body)
	var res struct {
		Outcome    string `json:"outcome"`
		Generation int    `json:"generation"`
		Leaf       string `json:"leaf_fingerprint"`
		Chain      string `json:"chain_fingerprint"`
	}
	hold := func(o string) { st.Held = &Held{Leaf: p.LeafFP, Chain: p.ChainFP, Outcome: o, At: now} }
	if f := a.do(ctx, "POST", base, body, &res); f != nil {
		if strings.HasPrefix(f.Word, Refused) {
			hold(f.Word)
		}
		return "", f
	}
	if !p.Same(res.Leaf, res.Chain) {
		return "", fail(BadAnswer) // the manager stored something else than was sent
	}
	st.Generation, st.Held = res.Generation, nil
	switch res.Outcome {
	case "created", "renewal", "chain_changed":
		return Imported, nil
	case "duplicate": // sent twice (the first answer was lost), or known and set aside by an administrator
		if a.calls == 0 {
			hold(Settled)
			return Settled, nil
		}
		return Imported, nil
	}
	return "", fail(BadAnswer)
}

// report tells the manager how the run went, so that a failure or a silence is noticed there. Its own failure changes nothing.
func (r *Runner) report(ctx context.Context, a *api, st Status) {
	body, _ := json.Marshal(map[string]any{"state": strings.TrimPrefix(st.Outcome, Refused), "ok": st.OK, "failures": st.Failures,
		"interval_seconds": r.Config.IntervalMin * 60, "version": r.Version})
	if f, _ := a.once(ctx, "POST", "/api/certificates/import/"+strconv.Itoa(r.Config.SourceID)+"/report", body, nil); f != nil {
		r.Log.Printf("the report was not taken (%s)", f.Word)
	}
}

// StatePathIn is the state file in a directory.
func StatePathIn(dir string) string { return filepath.Join(dir, "status.json") }

// Checked is what a check found out. It sends neither certificate nor key.
type Checked struct {
	Names    []string  `json:"names,omitempty"`
	Leaf     string    `json:"leaf_fingerprint,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
	Lifetime int       `json:"lifetime_days,omitempty"`
	Manager  string    `json:"manager"`            // answers | the reason it does not
	Held     bool      `json:"already_in_manager"` // the manager holds exactly this certificate
	Problem  string    `json:"problem,omitempty"`
}

// Check reads the files and asks the manager what it holds.
func (r *Runner) Check(ctx context.Context) (Checked, error) {
	out := Checked{Manager: "not asked"}
	if r.Confined != nil {
		if err := r.Confined(); err != nil {
			return out, errors.New(NotConfined + ": " + err.Error())
		}
	}
	token, err := r.token()
	if err != nil {
		return out, err
	}
	p, f := ReadPair(r.Config.Certificate, r.Config.PrivateKey, r.Now(), r.tries(), r.Sleep)
	if f != nil {
		return out, f
	}
	out.Names, out.Leaf, out.NotAfter, out.Lifetime = p.Names, p.LeafFP, p.NotAfter.UTC(), int(p.NotAfter.Sub(p.NotBefore).Hours()/24)
	c, f := r.client()
	if f != nil {
		return out, f
	}
	var have struct {
		Certificates []struct {
			Leaf  string `json:"leaf_fingerprint"`
			Chain string `json:"chain_fingerprint"`
		} `json:"certificates"`
	}
	a := &api{r: r, c: c, token: token}
	if f, _ := a.once(ctx, "GET", "/api/certificates/import/"+strconv.Itoa(r.Config.SourceID)+"/current", nil, &have); f != nil {
		out.Manager = f.Word
		return out, f
	}
	out.Manager = "answers"
	for _, h := range have.Certificates {
		out.Held = out.Held || p.Same(h.Leaf, h.Chain)
	}
	return out, nil
}
