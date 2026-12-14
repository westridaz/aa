// Package selfupdate replaces the running agent binary with one the control
// plane points at, then lets systemd restart the service.
//
// Integrity comes from the SHA-256 the control plane sends over mutual TLS; the
// download itself uses the same plain trust as enrollment, because the URL is
// the control plane's own. Nothing is written unless the hash matches.
package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// MaxSize caps the download; the agent binary is a few MiB.
const MaxSize = 64 << 20

// Request is the body of POST /v1/self-update.
type Request struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	// Optional build identity from the release manifest (R6.4). When present the
	// candidate must report exactly these values or it is refused before anything is replaced.
	Arch   string `json:"arch,omitempty"`
	Commit string `json:"commit,omitempty"`
}

// Info is what a candidate binary prints for `info`.
type Info struct {
	Version    string   `json:"version"`
	Commit     string   `json:"commit"`
	GoArch     string   `json:"goarch"`
	GoOS       string   `json:"goos"`
	GoVersion  string   `json:"go_version"`
	Artifact   []string `json:"artifact_capabilities"`
	FormatInfo int      `json:"info_format"`
}

// Response is the success body.
type Response struct {
	OK         bool   `json:"ok"`
	Version    string `json:"version"`
	Restarting bool   `json:"restarting"`
	Message    string `json:"message,omitempty"`
}

// Error carries the HTTP status the failure maps to.
type Error struct {
	Status int
	Err    error
}

func (e *Error) Error() string { return e.Err.Error() }

// Updater performs the swap. Every external touch point is a field so tests
// can run it against a temp "executable" and a stub exit.
type Updater struct {
	Version      string                 // the running version
	HTTP         *http.Client           // download client; default gives up on silent connections after 20 s
	Executable   func() (string, error) // default os.Executable
	UnderSystemd func() bool            // default: INVOCATION_ID is set
	Exit         func(code int)         // default os.Exit
	ExitDelay    time.Duration          // default 1 s, so the reply is flushed first
	RetryDelay   time.Duration          // pause before a download retry; default 3 s
	// Probe runs a candidate binary's `version` and returns what it prints.
	// A download whose embedded version is not the one requested is refused,
	// so a control plane whose manifest disagrees with its binaries cannot
	// make every host reinstall the same build on every retry.
	Probe  func(ctx context.Context, path string) (string, error)
	Logger *log.Logger

	// StateDir holds the upgrade record (0600). Empty disables preservation and recovery (tests of the old behaviour).
	StateDir string
	// Required lists the capabilities the active configuration needs. A candidate whose artifact
	// does not contain all of them is an unsupported downgrade and is refused before the swap.
	Required func() []string
	// ProbeInfo runs the candidate's `info`. Default executes it.
	ProbeInfo func(ctx context.Context, path string) (Info, error)
	// Arch is this host's architecture; default runtime.GOARCH.
	Arch string
}

func (u *Updater) defaults() {
	if u.HTTP == nil {
		// A connection that goes quiet before the response headers is retried
		// (see download) instead of holding the update for two minutes.
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = 20 * time.Second
		u.HTTP = &http.Client{Transport: tr}
	}
	if u.Executable == nil {
		u.Executable = os.Executable
	}
	if u.UnderSystemd == nil {
		u.UnderSystemd = func() bool { return os.Getenv("INVOCATION_ID") != "" }
	}
	if u.Exit == nil {
		u.Exit = os.Exit
	}
	if u.ExitDelay == 0 {
		u.ExitDelay = time.Second
	}
	if u.Arch == "" {
		u.Arch = runtime.GOARCH
	}
	if u.ProbeInfo == nil {
		u.ProbeInfo = func(ctx context.Context, path string) (Info, error) {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, path, "info").Output()
			if err != nil {
				return Info{}, err
			}
			var i Info
			if err := json.Unmarshal(out, &i); err != nil {
				return Info{}, fmt.Errorf("the candidate's info is not valid: %w", err)
			}
			return i, nil
		}
	}
	if u.Probe == nil {
		u.Probe = func(ctx context.Context, path string) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, path, "version").Output()
			return strings.TrimSpace(string(out)), err
		}
	}
}

// Apply downloads, verifies and installs the new binary. It does not exit;
// call ScheduleRestart after the response has been written.
func (u *Updater) Apply(ctx context.Context, req Request) (Response, *Error) {
	u.defaults()
	req.Version = strings.TrimSpace(req.Version)
	req.SHA256 = strings.ToLower(strings.TrimSpace(req.SHA256))
	if req.Version == "" {
		return Response{}, &Error{400, errors.New("version is required")}
	}
	if len(req.SHA256) != 64 {
		return Response{}, &Error{400, errors.New("sha256 must be 64 hex characters")}
	}
	if _, err := hex.DecodeString(req.SHA256); err != nil {
		return Response{}, &Error{400, errors.New("sha256 must be hex")}
	}
	parsed, err := url.Parse(req.URL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return Response{}, &Error{400, errors.New("url must be an http(s) URL")}
	}
	if req.Version == u.Version {
		return Response{}, &Error{409, fmt.Errorf("already running version %s", u.Version)}
	}

	exe, err := u.Executable()
	if err != nil {
		return Response{}, &Error{500, fmt.Errorf("locate executable: %w", err)}
	}

	body, derr := u.download(ctx, req.URL)
	if derr != nil {
		return Response{}, derr
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); got != req.SHA256 {
		return Response{}, &Error{409, fmt.Errorf("checksum mismatch: downloaded %s, expected %s", got, req.SHA256)}
	}

	tmp := exe + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return Response{}, &Error{500, fmt.Errorf("write %s: %w", tmp, err)}
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		os.Remove(tmp)
		return Response{}, &Error{500, fmt.Errorf("write %s: %w", tmp, err)}
	}
	if err := f.Chmod(0o755); err != nil { // the umask may have narrowed the create mode
		f.Close()
		os.Remove(tmp)
		return Response{}, &Error{500, err}
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return Response{}, &Error{500, err}
	}
	reported, err := u.Probe(ctx, tmp)
	if err != nil {
		os.Remove(tmp)
		return Response{}, &Error{409, fmt.Errorf("downloaded binary does not run: %w", err)}
	}
	if reported != req.Version {
		os.Remove(tmp)
		return Response{}, &Error{409, fmt.Errorf("downloaded binary reports version %q, expected %q", reported, req.Version)}
	}
	// R6.4/R6.5: the candidate's own account of itself, checked before anything is replaced.
	if u.StateDir != "" || u.ProbeInfo != nil {
		info, err := u.ProbeInfo(ctx, tmp)
		if err != nil {
			os.Remove(tmp)
			return Response{}, &Error{409, fmt.Errorf("downloaded binary cannot describe itself: %w", err)}
		}
		if info.Version != req.Version {
			os.Remove(tmp)
			return Response{}, &Error{409, fmt.Errorf("downloaded binary reports version %q in its build info, expected %q", info.Version, req.Version)}
		}
		if info.GoOS != "" && info.GoOS != "linux" || info.GoArch != u.Arch {
			os.Remove(tmp)
			return Response{}, &Error{409, fmt.Errorf("downloaded binary is for %s/%s, this host is linux/%s", info.GoOS, info.GoArch, u.Arch)}
		}
		if req.Arch != "" && req.Arch != info.GoArch {
			os.Remove(tmp)
			return Response{}, &Error{409, fmt.Errorf("the release manifest says %s but the binary is %s", req.Arch, info.GoArch)}
		}
		if req.Commit != "" && req.Commit != info.Commit {
			os.Remove(tmp)
			return Response{}, &Error{409, fmt.Errorf("the release manifest names build commit %s but the binary reports %s", req.Commit, info.Commit)}
		}
		if u.Required != nil {
			have := map[string]bool{}
			for _, c := range info.Artifact {
				have[c] = true
			}
			var missing []string
			for _, c := range u.Required() {
				if !have[c] {
					missing = append(missing, c)
				}
			}
			if len(missing) > 0 {
				os.Remove(tmp)
				return Response{}, &Error{409, fmt.Errorf("unsupported downgrade: version %s lacks %s, which the active configuration needs; the running binary was not replaced", req.Version, strings.Join(missing, ", "))}
			}
		}
	}
	if u.StateDir != "" {
		prev, prevSHA, err := savePrevious(exe)
		if err != nil {
			os.Remove(tmp)
			return Response{}, &Error{500, fmt.Errorf("cannot preserve the running binary, so it was not replaced: %w", err)}
		}
		if err := writeRecord(u.StateDir, &Record{From: u.Version, To: req.Version, Phase: PhasePrepared, At: time.Now().UTC(), PrevSHA: prevSHA, NewSHA: req.SHA256, PrevPath: prev}); err != nil {
			os.Remove(tmp)
			return Response{}, &Error{500, fmt.Errorf("cannot record the upgrade, so the binary was not replaced: %w", err)}
		}
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Remove(tmp)
		if u.StateDir != "" {
			os.Remove(recordPath(u.StateDir)) // nothing was replaced
		}
		return Response{}, &Error{500, fmt.Errorf("replace %s: %w", exe, err)}
	}
	if u.StateDir != "" {
		if r, err := ReadRecord(u.StateDir); err == nil && r != nil {
			r.Phase = PhaseInstalled
			_ = writeRecord(u.StateDir, r) // a failure here is recovered by Recover (running version == To)
		}
	}
	out := Response{OK: true, Version: req.Version, Restarting: u.UnderSystemd()}
	if !out.Restarting {
		out.Message = "binary replaced; restart the agent by hand (not running under systemd)"
	}
	if u.Logger != nil {
		u.Logger.Printf("self-update: installed version %s at %s (restarting=%v)", req.Version, exe, out.Restarting)
	}
	return out, nil
}

// ProbeInfoOrDefault runs the info probe with the updater's defaults applied.
func (u *Updater) ProbeInfoOrDefault(ctx context.Context, path string) (Info, error) {
	u.defaults()
	return u.ProbeInfo(ctx, path)
}

// downloadAttempts is how many times a download is tried before the update
// fails; a stalled or reset connection to the control plane is usually a blip.
const downloadAttempts = 3

// download fetches the binary, retrying transport errors and 5xx answers. A
// 4xx answer is final.
func (u *Updater) download(ctx context.Context, rawURL string) ([]byte, *Error) {
	var last *Error
	for attempt := 1; attempt <= downloadAttempts; attempt++ {
		if attempt > 1 {
			select {
			case <-ctx.Done():
				return nil, &Error{502, fmt.Errorf("download: %w", ctx.Err())}
			case <-time.After(time.Duration(attempt-1) * u.retryDelay()):
			}
		}
		body, retry, err := u.fetchOnce(ctx, rawURL)
		if err == nil {
			return body, nil
		}
		last = err
		if !retry {
			break
		}
		if u.Logger != nil {
			u.Logger.Printf("self-update: download attempt %d/%d failed: %v", attempt, downloadAttempts, err)
		}
	}
	return nil, last
}

func (u *Updater) retryDelay() time.Duration {
	if u.RetryDelay > 0 {
		return u.RetryDelay
	}
	return 3 * time.Second
}

// fetchOnce does one download. retry says whether another attempt may help.
func (u *Updater) fetchOnce(ctx context.Context, rawURL string) ([]byte, bool, *Error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, &Error{400, err}
	}
	resp, err := u.HTTP.Do(httpReq)
	if err != nil {
		return nil, true, &Error{502, fmt.Errorf("download: %w", err)}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode >= 500, &Error{502, fmt.Errorf("download: HTTP %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxSize+1))
	if err != nil {
		return nil, true, &Error{502, fmt.Errorf("download: %w", err)}
	}
	if len(body) > MaxSize {
		return nil, false, &Error{502, fmt.Errorf("download exceeds %d bytes", MaxSize)}
	}
	return body, false, nil
}

// ScheduleRestart exits the process after ExitDelay so systemd's Restart=always
// brings up the new binary. Call it only after the reply has been sent.
func (u *Updater) ScheduleRestart() {
	u.defaults()
	go func() {
		time.Sleep(u.ExitDelay)
		u.Exit(0)
	}()
}
