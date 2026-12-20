package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"adguard-admin/agent/internal/roles/unbound"
	"adguard-admin/agent/internal/unboundlife"
)

// lifeEnv is the lifecycle environment of this agent. Its verification is the installation's own full verification, run now.
func (s *Server) lifeEnv() unboundlife.Env {
	if s.UnboundLife != nil {
		return *s.UnboundLife
	}
	env := unboundlife.Env{R: s.Host.R, StateDir: filepath.Join(s.Dirs.State, "unbound")}
	env.SpecEnabled = func() bool {
		spec, _ := s.Manager.Spec("unbound").(*unbound.Spec)
		return spec != nil && spec.Enabled
	}
	env.Verify = func(ctx context.Context) unboundlife.Verification {
		role, _ := s.Manager.Role("unbound")
		ur, _ := role.(*unbound.Role)
		spec, _ := s.Manager.Spec("unbound").(*unbound.Spec)
		if ur == nil || spec == nil {
			return unboundlife.Verification{Detail: "the managed Unbound specification is not available on this agent"}
		}
		rec, err := unbound.LoadRecord(env.StateDir)
		if err != nil || rec == nil {
			return unboundlife.Verification{Detail: "there is no installation record"}
		}
		rep := ur.Env.Verify(ctx, spec, rec, true)
		d := ""
		for _, c := range rep.Checks {
			if c.Status == unbound.Failed && !c.Advisory {
				d += c.ID + ": " + c.Detail + "; "
			}
		}
		return unboundlife.Verification{Ready: rep.Ready, Detail: d}
	}
	return env
}

func lifeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, unboundlife.ErrStale):
		writeErr(w, http.StatusConflict, err)
	case errors.Is(err, unboundlife.ErrRefused):
		writeErr(w, http.StatusUnprocessableEntity, err)
	case errors.Is(err, unboundlife.ErrNotFound):
		writeErr(w, http.StatusNotFound, err)
	default:
		writeErr(w, http.StatusInternalServerError, err)
	}
}

func lifeDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.URL.RawQuery != "" {
		writeErr(w, http.StatusBadRequest, errors.New("this endpoint takes no parameters"))
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, fmt.Errorf("bad request: %w", err))
		return false
	}
	return true
}

// lifeFacts reports the installation and package state. It reads only: no apt-get is run and nothing is changed.
func (s *Server) lifeFacts(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeErr(w, http.StatusBadRequest, errors.New("this endpoint takes no parameters"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	writeJSON(w, 200, map[string]any{"facts": s.lifeEnv().Facts(ctx), "checked_at": time.Now().UTC().Format(time.RFC3339)})
}

// lifeCheck is the update check. The package index is refreshed only when the request says so.
func (s *Server) lifeCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Refresh bool `json:"refresh"`
	}
	if !lifeDecode(w, r, &req) {
		return
	}
	if !s.unboundMu.TryLock() {
		writeErr(w, http.StatusTooManyRequests, errors.New("another Unbound action is already running"))
		return
	}
	defer s.unboundMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	f, note, err := s.lifeEnv().CheckUpdates(ctx, req.Refresh)
	if err != nil {
		lifeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"facts": f, "note": note, "refreshed": req.Refresh, "checked_at": time.Now().UTC().Format(time.RFC3339)})
}

// lifePreview plans an action and changes nothing.
func (s *Server) lifePreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind string `json:"kind"`
	}
	if !lifeDecode(w, r, &req) {
		return
	}
	if !s.unboundMu.TryLock() {
		writeErr(w, http.StatusTooManyRequests, errors.New("another Unbound action is already running"))
		return
	}
	defer s.unboundMu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	pv, err := s.lifeEnv().Preview(ctx, req.Kind)
	if err != nil {
		lifeErr(w, err)
		return
	}
	writeJSON(w, 200, pv)
}

// lifeApply accepts an approved action: the record is written, the action runs in the background and the answer is 202 with the record to poll.
func (s *Server) lifeApply(w http.ResponseWriter, r *http.Request) {
	var req unboundlife.Request
	if !lifeDecode(w, r, &req) {
		return
	}
	if !s.unboundMu.TryLock() {
		writeErr(w, http.StatusTooManyRequests, errors.New("another Unbound action is already running"))
		return
	}
	env := s.lifeEnv()
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	op, existing, err := env.Begin(ctx, req)
	cancel()
	if err != nil {
		s.unboundMu.Unlock()
		lifeErr(w, err)
		return
	}
	if existing || op.Terminal() {
		s.unboundMu.Unlock()
		writeJSON(w, 200, op)
		return
	}
	go func() {
		defer s.unboundMu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
		defer cancel()
		_, _ = env.Run(ctx, op.ID)
	}()
	writeJSON(w, http.StatusAccepted, op)
}

func (s *Server) lifeOperations(w http.ResponseWriter, r *http.Request) {
	ops, unreadable := s.lifeEnv().Operations(50)
	writeJSON(w, 200, map[string]any{"operations": ops, "unreadable_records": unreadable})
}

func (s *Server) lifeOperation(w http.ResponseWriter, r *http.Request) {
	op, err := s.lifeEnv().Operation(r.PathValue("id"))
	if err != nil {
		lifeErr(w, err)
		return
	}
	writeJSON(w, 200, op)
}
