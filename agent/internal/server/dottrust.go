package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"adguard-admin/agent/internal/activation"
	"adguard-admin/agent/internal/roles/unbounddot"
)

// The host's own DoT certificate and AdGuard Home's trust in the private DoT CA (R6.4.4). No key is ever in a request or an answer.

func (s *Server) dotRole() *unbounddot.Role {
	role, _ := s.Manager.Role("unbound_dot")
	dot, _ := role.(*unbounddot.Role)
	return dot
}

func strictBody(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

var errDotGrant = errors.New("DNS-over-TLS is not authorized on this host (the operator's dot grant)")

func (s *Server) dotCSR(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	dot := s.dotRole()
	switch err := strictBody(r, &body); {
	case dot == nil:
		writeErr(w, 404, errors.New("the DoT role is not available"))
	case err != nil:
		writeErr(w, 400, err)
	case !activation.Authorized("dot"):
		writeErr(w, 409, errDotGrant)
	default:
		csr, err := dot.Ident.CSR(body.Name)
		if err != nil {
			writeErr(w, 422, err)
			return
		}
		writeJSON(w, 200, map[string]string{"csr_pem": string(csr)})
	}
}

func (s *Server) dotIdentity(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CertPEM string `json:"cert_pem"`
		CAPEM   string `json:"ca_pem"`
	}
	dot := s.dotRole()
	switch err := strictBody(r, &body); {
	case dot == nil:
		writeErr(w, 404, errors.New("the DoT role is not available"))
	case err != nil:
		writeErr(w, 400, err)
	case !activation.Authorized("dot"):
		writeErr(w, 409, errDotGrant)
	default:
		trusted := ""
		if s.DotTrust != nil {
			trusted = s.DotTrust.TrustedCA()
		}
		if _, err := dot.Ident.Install([]byte(body.CertPEM), []byte(body.CAPEM), trusted); err != nil {
			writeErr(w, 422, err)
			return
		}
		s.Manager.Wake("unbound_dot")
		writeJSON(w, 200, dot.Ident.Status())
	}
}

func (s *Server) dotTrust(w http.ResponseWriter, r *http.Request) {
	if s.DotTrust == nil {
		writeErr(w, 404, errors.New("not_supported"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	writeJSON(w, 200, s.DotTrust.Status(ctx))
}

type trustBody struct {
	Action string `json:"action"`
	Hash   string `json:"hash"`
}

func (s *Server) dotTrustPreview(w http.ResponseWriter, r *http.Request) {
	var body trustBody
	if s.DotTrust == nil {
		writeErr(w, 404, errors.New("not_supported"))
		return
	}
	if err := strictBody(r, &body); err != nil {
		writeErr(w, 400, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	p, err := s.DotTrust.Preview(ctx, body.Action)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	writeJSON(w, 200, p)
}

// dotTrustApply restarts AdGuard Home once. It finishes (or puts everything back) even when the caller goes away.
func (s *Server) dotTrustApply(w http.ResponseWriter, r *http.Request) {
	var body trustBody
	if s.DotTrust == nil {
		writeErr(w, 404, errors.New("not_supported"))
		return
	}
	if err := strictBody(r, &body); err != nil || body.Hash == "" {
		writeErr(w, 400, errors.New("action and hash are required"))
		return
	}
	release, free := s.Manager.TryLockConverge("adguard")
	if !free {
		writeErr(w, 409, errors.New("AdGuard Home is being configured right now; try again in a moment"))
		return
	}
	defer release()
	last, err := s.DotTrust.Apply(context.WithoutCancel(r.Context()), body.Action, body.Hash)
	if err != nil {
		writeErr(w, 409, err)
		return
	}
	writeJSON(w, 200, last)
}
