package dohgw

// The control socket: how the agent hands the gateway a renewed certificate (R5).
//
// A unix socket in the unit's RuntimeDirectory, usable only by uid 0 (checked with SO_PEERCRED on
// every connection, not by file mode alone). Two requests exist: GET /v1/certificate (the public
// certificate state, no secrets) and POST /v1/certificate (a replacement, validated by
// HotCerts.Replace; a refusal returns a reason word and leaves the serving certificate in place).
// Request bodies are bounded, never logged and never echoed, and the key exists only in this
// process's memory after the call.

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

// PushRequest is the body of POST /v1/certificate.
type PushRequest struct {
	CertificatePEM string `json:"certificate_pem"`
	PrivateKeyPEM  string `json:"private_key_pem"`
}

// PushResponse is the answer. It never carries key material.
type PushResponse struct {
	OK          bool      `json:"ok"`
	Reason      string    `json:"reason,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	NotAfter    time.Time `json:"not_after,omitempty"`
}

const maxPushBody = 96 << 10

type controlHandler struct {
	certs   CertSource
	reload  Reloader
	onApply func()
}

func (c *controlHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/certificate" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(c.certs.Check(time.Now()))
	case http.MethodPost:
		if c.reload == nil {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPushBody))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_ = json.NewEncoder(w).Encode(PushResponse{Reason: "too_large"})
			return
		}
		var req PushRequest
		dec := json.NewDecoder(bytesReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(PushResponse{Reason: "bad_request"})
			return
		}
		info, reason, err := c.reload.Replace([]byte(req.CertificatePEM), []byte(req.PrivateKeyPEM))
		if err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(PushResponse{Reason: reason})
			return
		}
		if c.onApply != nil {
			c.onApply()
		}
		_ = json.NewEncoder(w).Encode(PushResponse{OK: true, Fingerprint: info.Fingerprint, NotAfter: info.NotAfter})
	default:
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// listenControl opens the socket (0600) and wraps it so only allowed peers are served.
func listenControl(path string, allow func(uid int) bool) (net.Listener, error) {
	_ = os.Remove(path) // a stale socket from a crashed run
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return &peerListener{Listener: l, allow: allow}, nil
}

type peerListener struct {
	net.Listener
	allow func(uid int) bool
}

func (p *peerListener) Accept() (net.Conn, error) {
	for {
		c, err := p.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(c)
		if err != nil || !p.allow(uid) {
			c.Close() // a peer that is not root never gets to send a byte
			continue
		}
		return c, nil
	}
}

// serveControl runs the control server until ctx ends.
func (s *Server) serveControl(ctx context.Context) error {
	if s.p.ControlSocket == "" {
		return nil
	}
	rl, _ := s.o.Certs.(Reloader)
	allow := s.o.ControlAllowUID
	if allow == nil {
		allow = func(uid int) bool { return uid == 0 }
	}
	l, err := listenControl(s.p.ControlSocket, allow)
	if err != nil {
		return err
	}
	h := &controlHandler{certs: s.o.Certs, reload: rl, onApply: func() { go s.Evaluate(context.Background()) }}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, MaxHeaderBytes: 4096, ErrorLog: nil}
	s.ctl = srv
	go func() { _ = srv.Serve(l) }()
	go func() {
		<-ctx.Done()
		cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(cctx)
		_ = os.Remove(s.p.ControlSocket)
	}()
	return nil
}
