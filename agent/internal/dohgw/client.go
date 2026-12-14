package dohgw

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// controlClient talks to the gateway's control socket; the destination is the socket path only.
func controlClient(socket string, timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		},
		DisableKeepAlives: true,
	}}
}

// Push hands a certificate to the running gateway. On a refusal the PushResponse carries the
// gateway's own reason word and err names it; the gateway keeps serving what it had.
func Push(ctx context.Context, socket string, certPEM, keyPEM []byte) (PushResponse, error) {
	body, _ := json.Marshal(PushRequest{CertificatePEM: string(certPEM), PrivateKeyPEM: string(keyPEM)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://gateway/v1/certificate", bytes.NewReader(body))
	if err != nil {
		return PushResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := controlClient(socket, 5*time.Second).Do(req)
	if err != nil {
		return PushResponse{}, fmt.Errorf("the gateway control socket is not reachable")
	}
	defer resp.Body.Close()
	var out PushResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return PushResponse{}, fmt.Errorf("the gateway answered HTTP %d with an unreadable body", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || !out.OK {
		return out, fmt.Errorf("the gateway refused the certificate: %s", out.Reason)
	}
	return out, nil
}

// QueryCert reads the gateway's public certificate state (fingerprint, expiry, reload counters).
func QueryCert(ctx context.Context, socket string) (CertState, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://gateway/v1/certificate", nil)
	if err != nil {
		return CertState{}, err
	}
	resp, err := controlClient(socket, 3*time.Second).Do(req)
	if err != nil {
		return CertState{}, fmt.Errorf("the gateway control socket is not reachable")
	}
	defer resp.Body.Close()
	var cs CertState
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&cs); err != nil || resp.StatusCode != http.StatusOK {
		return CertState{}, fmt.Errorf("the gateway answered HTTP %d", resp.StatusCode)
	}
	return cs, nil
}
