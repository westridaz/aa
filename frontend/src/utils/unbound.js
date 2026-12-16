// R6.3 C1: how the Resolver (Unbound) tab names what discovery observed. Pure functions so that the wording rules are testable:
// an existing installation is "Discovered — unmanaged" (never "managed"), a check is "Passed" only when it was performed and
// succeeded, and the six verification statements are never merged into one.

// state -> [English label, tone]. The labels are looked up by the translator at display time.
export const STATE_LABEL = {
  discovered_unmanaged: ['Discovered — unmanaged', 'neutral'],
  not_installed: ['Not installed', 'neutral'],
  existing_unsupported: ['Existing — unsupported installation', 'warn'],
  unreachable: ['Unreachable', 'bad'],
  unknown: ['Not observed yet', 'warn'],
}

export function stateLabel(state) {
  return STATE_LABEL[state] || STATE_LABEL.unknown
}

// The two states that exist only for later checkpoints. The interface never shows them as an outcome in C1.
export const RESERVED_STATES = ['adopted_fragment', 'managed']

export const CHECKS = [
  ['config_valid', 'Configuration valid'],
  ['process_running', 'Process running'],
  ['sockets_listening', 'Expected sockets listening'],
  ['transport_verified', 'Transport and certificate verified'],
  ['dns_resolution', 'DNS resolution successful'],
  ['dnssec_validation', 'DNSSEC validation demonstrated'],
]

export const CHECK_LABEL = { pass: 'Passed', fail: 'Failed', not_checked: 'Not checked' }

export function checkTone(status) {
  return status === 'pass' ? 'ok' : status === 'fail' ? 'bad' : 'neutral'
}

// One row per statement, in a fixed order. A missing statement is "not_checked", never "pass".
export function checkRows(checks) {
  return CHECKS.map(([key, label]) => {
    const c = (checks && checks[key]) || {}
    const status = c.status === 'pass' || c.status === 'fail' ? c.status : 'not_checked'
    return { key, label, status, text: CHECK_LABEL[status], tone: checkTone(status), detail: c.detail || '' }
  })
}

export const SUPPORT_LABEL = {
  tested_partial: ['Tested in part', 'ok'],
  reference_host: ['Observed on a real host, not package-tested', 'warn'],
  planned: ['Planned', 'neutral'],
  unsupported: ['Not in the support matrix', 'bad'],
}

export function supportLabel(status) {
  return SUPPORT_LABEL[status] || SUPPORT_LABEL.unsupported
}

export function mib(bytes) {
  return bytes ? `${Math.round(bytes / 1048576)} MiB` : '—'
}

export function shortHash(h) {
  return h ? String(h).slice(0, 12) : '—'
}

// Which listeners are not loopback: anything here is outside the loopback-only scope and is flagged.
export function nonLoopback(listeners) {
  return (listeners || []).filter((l) => !l.loopback)
}

export const SEVERITY_TONE = { error: 'bad', warning: 'warn', info: 'neutral' }

// What the tab may offer. In C1 only discovery exists; everything else is false whatever the server says.
export function allowedActions(actions) {
  return { discover: !!(actions && actions.discover), adopt: false, install: false, apply: false, restart: false }
}
