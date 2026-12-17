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
  // R6.3 C3: an existing installation the operator adopted. Still the operator's Unbound, never "managed by AdGuard Admin".
  observed_only: ['Adopted — observed only', 'neutral'],
  adopted_fragment: ['Adopted — one fragment file', 'ok'],
}

// R6.3 C2: only an Unbound that AdGuard Admin installed itself and the agent proved ready is shown this way; a discovered one never is.
export const MANAGED_LABEL = ['Managed by AdGuard Admin', 'ok']

export function stateLabel(state) {
  return STATE_LABEL[state] || STATE_LABEL.unknown
}

// The state shown through MANAGED_LABEL (only after an installation AdGuard Admin made and proved), never through discovery.
export const RESERVED_STATES = ['managed']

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


// ---- R6.3 C2: installation on a fresh host ------------------------------------------------------------------------
// phase -> [English label, tone]. 'Ready' appears only when the agent itself reported ready; every other phase says what is missing.
export const INSTALL_PHASE = {
  off: ['Not requested', 'neutral'],
  awaiting_capability: ['Waiting for an agent update', 'warn'],
  refused: ['Not allowed on this host', 'bad'],
  awaiting_approval: ['Waiting for your approval', 'warn'],
  approval_stale: ['The plan changed: approve again', 'warn'],
  installing: ['Installing', 'neutral'],
  not_verified: ['Installed, not verified yet', 'warn'],
  retrying: ['Retrying', 'warn'],
  failed: ['Failed', 'bad'],
  blocked: ['Blocked by policy', 'bad'],
  unavailable: ['Agent unavailable', 'warn'],
  ready: ['Ready', 'ok'],
}
export function installPhase(phase) {
  return INSTALL_PHASE[phase] || INSTALL_PHASE.off
}

// The steps of an installation, in the order the agent performs them (the agent's own record names the last one finished).
export const INSTALL_STEPS = [
  ['planned', 'Host checked and plan recorded'],
  ['downloaded', 'Packages downloaded'],
  ['unpacked', 'Packages unpacked, nothing started'],
  ['deps_configured', 'Supporting packages configured'],
  ['started', 'Unbound started on loopback'],
  ['ready', 'Checked and verified'],
]
export function installSteps(record, phase) {
  const last = record && record.phase ? INSTALL_STEPS.findIndex(([k]) => k === record.phase) : -1
  const done = phase === 'ready' ? INSTALL_STEPS.length - 1 : last
  const failed = phase === 'failed' || phase === 'retrying'
  return INSTALL_STEPS.map(([key, label], i) => ({
    key, label,
    state: i <= done ? 'done' : i === done + 1 && !['off', 'awaiting_approval', 'awaiting_capability', 'refused', 'approval_stale'].includes(phase) ? (failed ? 'failed' : 'current') : 'waiting',
  }))
}

// Six separate facts, never merged: a package that installed says nothing about the sockets, and a running process says nothing
// about DNSSEC. A group with no check, or only checks that were not performed, is "not checked", never passed.
export const FACTS = [
  ['package', 'Package installed'],
  ['config', 'Configuration valid'],
  ['process', 'Process running'],
  ['sockets', 'Expected sockets listening, nothing else'],
  ['resolution', 'Resolution verified'],
  ['dnssec', 'DNSSEC verified'],
]
export function installFacts(report) {
  const checks = (report && report.checks) || []
  return FACTS.map(([group, label]) => {
    const mine = checks.filter((c) => c.group === group && !c.advisory)
    const status = mine.some((c) => c.status === 'failed') ? 'fail' : mine.length && mine.every((c) => c.status === 'passed') ? 'pass' : 'not_checked'
    const detail = (mine.find((c) => c.status === 'failed') || mine[0] || {}).detail || ''
    return { key: group, label, status, tone: checkTone(status), text: CHECK_LABEL[status], detail }
  })
}

// What the operator can do next, in plain words, for each phase that is not ready.
export const INSTALL_HELP = {
  awaiting_capability: 'The agent on this host is too old to install Unbound. Update the agent from the Hosts page, then request the installation again.',
  refused: 'This host cannot take an Unbound installation.',
  awaiting_approval: 'Nothing has been changed on the host. Review the plan, then approve it to start.',
  approval_stale: 'The host no longer matches the plan you approved, so nothing was sent. Review the new plan and approve it again.',
  installing: 'The agent is working. Packages are unpacked before anything starts, and Unbound only ever listens on loopback.',
  not_verified: 'Unbound is installed and listening on loopback, but resolution or DNSSEC could not be proven yet (for example, the host has no outbound DNS). It is retried automatically and is not reported as ready until it is proven.',
  retrying: 'The last attempt did not finish. It is retried automatically.',
  failed: 'The installation failed and the agent restored the host to how it was. Read the reason, fix the cause, then retry.',
  blocked: 'The agent refuses this specification by policy and changed nothing on the host. Read the reason.',
  unavailable: 'The agent cannot be reached. The last facts it reported stay visible with their time; nothing is assumed about the host until it answers.',
  ready: 'Unbound was installed by AdGuard Admin and every check passed.',
}


// ---- R6.3 C3: adoption of an existing Unbound -----------------------------------------------------------------------------
// What the agent last said about an adopted host. Drift and a changed host are reported, never repaired.
export const ADOPT_STATUS = {
  observed_only: ['Observed only', 'neutral'],
  adopted_fragment: ['In sync', 'ok'],
  drifted: ['Drifted', 'warn'],
  host_changed: ['Operator files changed', 'warn'],
  unavailable: ['Unavailable', 'bad'],
}
export function adoptStatus(status) {
  return ADOPT_STATUS[status] || ['Not checked', 'neutral']
}

// An option the operator may ask for. Every one takes effect on a reload; none needs a restart (the agent refuses the rest).
export const ADOPT_OPTIONS = [
  ['msg-cache-size', 'Message cache size', 'size', '64m'],
  ['rrset-cache-size', 'RRset cache size', 'size', '128m'],
  ['prefetch', 'Refresh popular answers before they expire', 'yesno', 'yes'],
  ['prefetch-key', 'Refresh DNSSEC keys before they expire', 'yesno', 'yes'],
  ['qname-minimisation', 'Send only the labels each server needs', 'yesno', 'yes'],
  ['harden-glue', 'Refuse glue that is out of the zone', 'yesno', 'yes'],
  ['harden-dnssec-stripped', 'Treat missing DNSSEC data as bogus', 'yesno', 'yes'],
  ['hide-identity', 'Do not answer id.server', 'yesno', 'yes'],
  ['hide-version', 'Do not answer version.server', 'yesno', 'yes'],
  ['cache-min-ttl', 'Lowest cache lifetime (seconds)', 'int', '0'],
  ['cache-max-ttl', 'Highest cache lifetime (seconds)', 'int', '86400'],
  ['verbosity', 'Log verbosity (0 to 5)', 'int', '1'],
]

// status of one requested option in a preview -> [label, tone]
export const OPTION_STATUS = {
  new: ['Will be written', 'ok'],
  same: ['Already so, not written', 'neutral'],
  override: ['Replaces the operator value', 'warn'],
  conflict: ['Conflicts with the operator', 'bad'],
  refused: ['Refused', 'bad'],
}
export function optionStatus(status) {
  return OPTION_STATUS[status] || ['Unknown', 'neutral']
}

// The request the form sends: only checked options with a value, and an override only for an option the operator allowed to be replaced.
export function adoptRequest(level, picked, override) {
  if (level !== 'fragment') return { level: 'observe', options: {}, override: {} }
  const options = {}
  const ov = {}
  for (const [name, v] of Object.entries(picked || {})) {
    if (v && String(v).trim()) {
      options[name] = String(v).trim()
      if (override && override[name]) ov[name] = true
    }
  }
  return { level: 'fragment', options, override: ov }
}

// May the operator approve this preview? Only a preview without refusals, that the host still matches, and that nothing has approved yet.
export function canApprove(view) {
  const r = view && view.preview && view.preview.response
  return !!r && r.refusals.length === 0 && !view.preview.stale && !view.preview_outdated && !view.approval && !view.adopted
}
