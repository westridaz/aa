package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"adguard-admin/agent/internal/certdeliver"
)

// Certificate delivery (R6.4.3). The request carries a private key, so nothing here ever puts any part of it into an answer or a log line:
// a body that cannot be read is answered with a fixed word, never with the decoder's message.

func (s *Server) certDeliveryStatus(w http.ResponseWriter, r *http.Request) {
	if s.CertDelivery == nil {
		writeErr(w, http.StatusNotFound, errors.New("not_supported"))
		return
	}
	if r.URL.RawQuery != "" {
		writeErr(w, http.StatusBadRequest, errors.New("this endpoint takes no parameters"))
		return
	}
	writeJSON(w, http.StatusOK, s.CertDelivery.Status())
}

func (s *Server) certDeliver(w http.ResponseWriter, r *http.Request) {
	if s.CertDelivery == nil {
		writeErr(w, http.StatusNotFound, errors.New("not_supported"))
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, certdeliver.MaxBody))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, errors.New("too_large"))
		return
	}
	var q certdeliver.Request
	if r.URL.RawQuery != "" || strictJSON(raw, &q) != nil {
		writeErr(w, http.StatusBadRequest, errors.New(certdeliver.ReasonBadRequest))
		return
	}
	st, refusal := s.CertDelivery.Submit(q)
	if refusal != nil {
		s.Logger.Printf("certificate delivery refused: %s", refusal.Reason)
		writeErr(w, refusal.Code, refusal)
		return
	}
	writeJSON(w, http.StatusAccepted, st)
}

// strictJSON decodes exactly one object with known fields only.
func strictJSON(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
