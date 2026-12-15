package roles

// Bounded retry for deterministic failures (R6.2.2).
//
// A converge that fails the same way every time it is given the same input (an AdGuard Home
// schema this agent does not support, a policy it must refuse, a configuration AdGuard Home
// rewrites incompatibly) must not run again every 30 seconds: each attempt would stop and start a
// healthy DNS service, twice. The role says so by returning a DeterministicError. The manager then
// holds the failure and runs the role again only when
//
//   - the desired spec changes, or
//   - the role's Fingerprint changes (the software version or schema it reads, the certificate, the
//     blocking configuration), or
//   - the operator asks (Retry), or
//   - the slow automatic re-probe (BlockedRecheck) comes round, so a missed change can never leave
//     the role locked out for good.
//
// A transient failure (anything not marked deterministic) keeps the 30 second cadence.

import (
	"context"
	"errors"
	"time"
)

// FailureClass says why a converge cannot succeed as it stands.
type FailureClass string

const (
	// ClassSchema: the configuration is malformed, or its schema is not one this agent supports.
	ClassSchema FailureClass = "schema_unsupported"
	// ClassPolicy: the configuration violates a policy the agent will not weaken (for example a native
	// HTTPS administration port, or an administration address that is not loopback).
	ClassPolicy FailureClass = "policy_violation"
	// ClassRewritten: the software accepted the edit, then rewrote the file without it.
	ClassRewritten FailureClass = "config_rewritten"
	// ClassRejected: the software would not start with the edited configuration (restored).
	ClassRejected FailureClass = "persistent_rejection"
	// ClassCertificate: the certificate cannot be used.
	ClassCertificate FailureClass = "certificate"
	// ClassPrerequisite: a role this one depends on is blocked.
	ClassPrerequisite FailureClass = "prerequisite_blocked"
)

// DeterministicError marks a failure that repeating cannot fix. Error() is the wrapped error's text.
type DeterministicError struct {
	Class FailureClass
	// Scope names what the failure is about, so a dependant can tell whether it is blocked by it
	// ("doh_policy", "encrypted_listeners").
	Scope string
	Err   error
}

func (e *DeterministicError) Error() string { return e.Err.Error() }
func (e *DeterministicError) Unwrap() error { return e.Err }

// Deterministic wraps err as a failure that retrying unchanged cannot fix.
func Deterministic(class FailureClass, scope string, err error) error {
	if err == nil {
		return nil
	}
	var d *DeterministicError
	if errors.As(err, &d) {
		return err // keep the innermost classification
	}
	return &DeterministicError{Class: class, Scope: scope, Err: err}
}

// AsDeterministic reports whether err carries a classification.
func AsDeterministic(err error) (*DeterministicError, bool) {
	var d *DeterministicError
	if errors.As(err, &d) {
		return d, true
	}
	return nil, false
}

// RetryInfo is the visible retry state of a role. It is part of the role's status body only while a
// failure is being held.
type RetryInfo struct {
	Blocked       bool   `json:"blocked"`
	Class         string `json:"class"`
	Scope         string `json:"scope,omitempty"`
	Reason        string `json:"reason"`
	Since         string `json:"since"`
	LastAttempt   string `json:"last_attempt,omitempty"`
	Attempts      int    `json:"attempts"`
	ManualRetries int    `json:"manual_retries"`
	NextAutoRetry string `json:"next_auto_retry,omitempty"`
	// WaitingFor names the role whose failure this one waits behind (class prerequisite_blocked).
	WaitingFor string `json:"waiting_for,omitempty"`
	// Fingerprint is what the role read last time; a different value ends the hold.
	Fingerprint string `json:"fingerprint,omitempty"`
	DesiredHash string `json:"desired_hash,omitempty"`
}

// Fingerprinter is implemented by a role whose deterministic failures depend on something other
// than its spec. It must be cheap and must not change anything.
type Fingerprinter interface {
	Fingerprint(ctx context.Context, spec any) string
}

// BlockedRecheck is how long a held failure waits before one automatic re-probe.
var BlockedRecheck = 15 * time.Minute

// Prereq says whether a role may converge now; a non-nil error holds it, without any action.
type Prereq func(spec any) (waitingFor string, err error)
