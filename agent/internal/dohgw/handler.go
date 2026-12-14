package dohgw

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
)

const (
	dnsMessageType = "application/dns-message"
	queryPath      = "/dns-query"
	// base64url of 65535 bytes without padding.
	maxGETParam = 87380
)

// Counters are the only per-request telemetry: classes, never names or addresses.
type Counters struct {
	OK, BadRequest, NotFound, MethodNotAllowed, UnsupportedMedia, NotAcceptable,
	TooLarge, Misdirected, Busy, NotReady, UpstreamFailed atomic.Uint64
}

var (
	getQueryRE = regexp.MustCompile(`^dns=[A-Za-z0-9_-]+$`)
	maxAgeRE   = regexp.MustCompile(`^max-age=[0-9]{1,9}$`)
)

// Handler is the whole HTTP surface: one path, two methods.
type Handler struct {
	tlsName  string
	fwd      *forwarder
	ready    func() bool
	inflight chan struct{}
	C        *Counters
}

func newHandler(tlsName string, fwd *forwarder, ready func() bool, maxInflight int) *Handler {
	return &Handler{tlsName: tlsName, fwd: fwd, ready: ready, inflight: make(chan struct{}, maxInflight), C: &Counters{}}
}

func reply(w http.ResponseWriter, code int, allow bool) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	if allow {
		h.Set("Allow", "GET, POST")
	}
	w.WriteHeader(code)
	_, _ = io.WriteString(w, http.StatusText(code)+"\n")
}

// cleanTarget classifies the raw request target (the bytes the client sent,
// before any normalisation). It returns the query string and a status code
// when the target is refused: 400 for anything ambiguous or encoded, 404 for a
// clean path that is not /dns-query.
func cleanTarget(raw string) (query string, code int) {
	if raw == "" || raw[0] != '/' {
		return "", http.StatusBadRequest // absolute-form, authority-form, asterisk-form
	}
	path, query, hasQuery := strings.Cut(raw, "?")
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x21 || c > 0x7e {
			return "", http.StatusBadRequest // control, space, non-ASCII
		}
	}
	if strings.ContainsAny(path, "%;\\#") || strings.Contains(path, "//") || strings.Contains(path, "/.") && path != queryPath {
		return "", http.StatusBadRequest
	}
	if strings.Contains(raw, "#") {
		return "", http.StatusBadRequest
	}
	if path != queryPath {
		return "", http.StatusNotFound
	}
	if hasQuery && query == "" {
		return "", http.StatusBadRequest
	}
	return query, 0
}

func acceptsDNS(accept []string) bool {
	if len(accept) == 0 {
		return true
	}
	any := false
	for _, line := range accept {
		for _, part := range strings.Split(line, ",") {
			if strings.TrimSpace(part) == "" {
				continue
			}
			any = true
			mt, _, err := mime.ParseMediaType(strings.TrimSpace(part))
			if err != nil {
				continue
			}
			if mt == dnsMessageType || mt == "application/*" || mt == "*/*" {
				return true
			}
		}
	}
	return !any // an empty Accept header says nothing
}

func clientAddr(remote string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	query, code := cleanTarget(r.RequestURI)
	switch code {
	case http.StatusBadRequest:
		h.C.BadRequest.Add(1)
		reply(w, code, false)
		return
	case http.StatusNotFound:
		h.C.NotFound.Add(1)
		reply(w, code, false)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		h.C.MethodNotAllowed.Add(1)
		reply(w, http.StatusMethodNotAllowed, true)
		return
	}
	// Only the name the certificate covers is served: no host-header confusion.
	if !strings.EqualFold(hostOnly(r.Host), h.tlsName) {
		h.C.Misdirected.Add(1)
		reply(w, http.StatusMisdirectedRequest, false)
		return
	}
	if !acceptsDNS(r.Header.Values("Accept")) {
		h.C.NotAcceptable.Add(1)
		reply(w, http.StatusNotAcceptable, false)
		return
	}
	var msg []byte
	switch r.Method {
	case http.MethodGet:
		if !getQueryRE.MatchString(query) || len(query) > maxGETParam+4 {
			h.C.BadRequest.Add(1)
			reply(w, http.StatusBadRequest, false)
			return
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(query[4:])
		if err != nil || len(raw) == 0 || len(raw) > MaxMessage {
			h.C.BadRequest.Add(1)
			reply(w, http.StatusBadRequest, false)
			return
		}
		msg = raw
	case http.MethodPost:
		if query != "" {
			h.C.BadRequest.Add(1)
			reply(w, http.StatusBadRequest, false)
			return
		}
		mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != dnsMessageType || len(params) != 0 || r.Header.Get("Content-Encoding") != "" {
			h.C.UnsupportedMedia.Add(1)
			reply(w, http.StatusUnsupportedMediaType, false)
			return
		}
		if r.ContentLength > MaxMessage {
			h.C.TooLarge.Add(1)
			reply(w, http.StatusRequestEntityTooLarge, false)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxMessage))
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				h.C.TooLarge.Add(1)
				reply(w, http.StatusRequestEntityTooLarge, false)
				return
			}
			h.C.BadRequest.Add(1)
			reply(w, http.StatusBadRequest, false)
			return
		}
		msg = body
	}
	id, err := ValidateQuery(msg)
	if err != nil {
		h.C.BadRequest.Add(1)
		reply(w, http.StatusBadRequest, false)
		return
	}
	client, ok := clientAddr(r.RemoteAddr)
	if !ok {
		h.C.BadRequest.Add(1)
		reply(w, http.StatusBadRequest, false)
		return
	}
	if !h.ready() {
		h.C.NotReady.Add(1)
		w.Header().Set("Retry-After", "5")
		reply(w, http.StatusServiceUnavailable, false)
		return
	}
	select {
	case h.inflight <- struct{}{}:
		defer func() { <-h.inflight }()
	default:
		h.C.Busy.Add(1)
		w.Header().Set("Retry-After", "1")
		reply(w, http.StatusServiceUnavailable, false)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.fwd.timeout)
	defer cancel()
	resp, cc, err := h.fwd.exchange(ctx, msg, id, client)
	if err != nil {
		h.C.UpstreamFailed.Add(1)
		reply(w, http.StatusBadGateway, false)
		return
	}
	h.C.OK.Add(1)
	hd := w.Header()
	hd.Set("Content-Type", dnsMessageType)
	hd.Set("X-Content-Type-Options", "nosniff")
	if cc != "" {
		hd.Set("Cache-Control", cc)
	} else {
		hd.Set("Cache-Control", "no-cache")
	}
	hd.Set("Content-Length", strconv.Itoa(len(resp)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(resp)
	}
}
