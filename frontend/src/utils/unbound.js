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
  configuration_drift: ['Installed — configuration drift', 'warn'],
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
  const rows = checks.some((c) => c.id === 'configuration_ownership') ? [...FACTS, ['ownership', 'Managed file integrity']] : FACTS
  return rows.map(([group, label]) => {
    const mine = checks.filter((c) => !c.advisory && (group === 'ownership' ? c.id === 'configuration_ownership' : c.group === group && c.id !== 'configuration_ownership'))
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
  configuration_drift: 'Unbound is installed. Its managed file differs from the verified copy; no automatic configuration repair or installation retry is performed. See Configuration for recovery.',
  ready: 'Unbound was installed by AdGuard Admin and every check passed.',
}


// ---- R6.3 C3: adoption of an existing Unbound -----------------------------------------------------------------------------
// What the agent last said about an adopted host. Drift and a changed host are reported, never repaired.
export const ADOPT_STATUS = {
  observed_only: ['Observed only', 'neutral'],
  adopted_fragment: ['In sync', 'ok'],
  rolled_back: ['Rolled back', 'neutral'],
  released: ['Released', 'neutral'],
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


// ---- R6.3 C3 corrective checkpoint: what the page says about an adopted, released or unobserved host ------------------------
export const FRAGMENT_PATH = '/etc/unbound/unbound.conf.d/zz-adguard-admin-adopted.conf'

// The action that releases an adoption: its name depends on whether a fragment file exists at all.
export function releaseLabel(level) {
  return level === 'fragment' ? 'Release (keep the fragment file)' : 'Release adoption'
}

// Where each option's CURRENT effective value comes from in a discovery observation (name -> [settings key, kind]).
// Options that discovery does not report are shown as such: they are read from the operator's files by the preview.
const OBSERVED = {
  'msg-cache-size': ['msg_cache_bytes', 'bytes'], 'rrset-cache-size': ['rrset_cache_bytes', 'bytes'],
  prefetch: ['prefetch', 'yesno'], 'prefetch-key': ['prefetch_key', 'yesno'], 'qname-minimisation': ['qname_minimisation', 'yesno'],
  'cache-min-ttl': ['cache_min_ttl', 'int'], 'cache-max-ttl': ['cache_max_ttl', 'int'],
}
// -> { known, text }; never invents a value: an unreported option is "not reported", an absent number is not shown as 0.
export function effectiveValue(name, settings) {
  const m = OBSERVED[name]
  if (!m || !settings) return { known: false, text: '' }
  const v = settings[m[0]]
  if (v === undefined || v === null || v === '') return { known: false, text: '' }
  if (m[1] === 'bytes') return v ? { known: true, text: `${Math.round(v / 1048576)} MiB` } : { known: false, text: '' }
  return { known: true, text: String(v) }
}

// The preview's own statement about an option: set in the operator's files, or not set there (Unbound's default applies).
export function optionSource(o) {
  if (!o) return 'unknown'
  if (o.where) return 'operator'
  return o.current ? 'operator' : 'default'
}
export const SOURCE_LABEL = { operator: 'Set in your files', default: 'Not set in your files (default)', unknown: 'Unknown' }

// What happened last. kind is one of released | rolled_back | undone | refused | stale | failed | unknown | pending | none.
// A successful release or rollback is NEVER a failure; only the agent's own report of a problem is.
export function lastOutcome(view, busy) {
  if (busy) return { kind: 'pending', tone: 'neutral', title: 'Waiting for the agent', text: 'The agent is carrying out the request. The result is shown here when it answers.' }
  const h = view && view.history && view.history.length ? view.history[view.history.length - 1] : null
  if (!h) return { kind: 'none', tone: 'neutral', title: '', text: '' }
  const level = (view.record && view.record.level) || view.level
  const removed = /remove_fragment=true/i.test(h.detail || '')
  const problems = (view.result && view.result.problems) || []
  if (h.action === 'release' && h.result === 'ok') {
    if (level !== 'fragment') return { kind: 'released', tone: 'ok', title: 'Adoption released', text: 'Nothing was written to this host when it was adopted, so nothing was removed or changed. AdGuard Admin manages nothing here.' }
    return removed
      ? { kind: 'released', tone: 'ok', title: 'Adoption released, fragment file removed', text: 'Only the fragment file was removed. Your own files are unchanged and the options it set return to your configuration.' }
      : { kind: 'released', tone: 'ok', title: 'Adoption released, fragment file kept', text: 'The fragment file was left byte for byte as it is and Unbound was not reloaded. It is now yours: it stays in effect, AdGuard Admin no longer checks or repairs it, and the AdGuard Admin marker in its first line is only history.' }
  }
  if (h.action === 'rollback' && h.result === 'ok') return { kind: 'rolled_back', tone: 'ok', title: 'Rolled back', text: 'The fragment file is removed and the host is as it was before the adoption. Nothing is adopted.' }
  if (h.action === 'apply' && h.result === 'rolled_back') return { kind: 'undone', tone: 'warn', title: 'The change was undone', text: 'A check failed after the reload, so the agent restored the host. Nothing is adopted.', problems }
  if (h.result === 'stale') return { kind: 'stale', tone: 'warn', title: 'The host changed since the preview', text: 'Nothing was changed. Make a new preview.' }
  if (h.result === 'unknown') return { kind: 'unknown', tone: 'warn', title: 'Outcome not confirmed', text: 'The agent did not answer and its outcome could not be confirmed. Nothing is assumed: check the status on this page before you try again.' }
  if (h.result === 'refused') return { kind: 'refused', tone: 'bad', title: 'The agent refused', text: 'Nothing was changed on the host.' }
  if (h.result === 'failed' || h.result === 'drifted') return { kind: 'failed', tone: 'bad', title: 'The request failed', text: 'The host may need your attention.', problems }
  return { kind: 'none', tone: 'neutral', title: '', text: '' }
}

// The Resolver header text for the state the page is in. `adopt` is { status, level, outcome } from the adoption panel, or null.
export function stateHelp(state, adopt) {
  const status = adopt && adopt.status
  if (state === 'adopted_fragment' || state === 'observed_only') {
    if (status === 'unavailable') return 'You adopted this Unbound, but the agent could not be asked just now. The last known state stays shown with its time; nothing is assumed.'
    if (status === 'drifted') return 'You adopted this Unbound and its fragment file no longer matches what was approved. The difference is reported and never repaired; roll back or release to deal with it.'
    if (status === 'host_changed') return 'You adopted this Unbound and one of your own files changed since. This is reported only; AdGuard Admin never edits your files.'
    return state === 'adopted_fragment'
      ? 'You adopted this Unbound. AdGuard Admin owns exactly one file with the options listed under Adopted Unbound, and it matches what was approved. Everything else on this host is yours.'
      : 'You adopted this Unbound at the observe-only level. Nothing was written to the host and nothing is managed; changes to your files are reported.'
  }
  if (adopt && adopt.outcome && adopt.outcome.kind === 'released' && state === 'discovered_unmanaged') {
    return 'The adoption was released. Unbound is shown as found, with nothing adopted. A fragment file that was kept belongs to you.'
  }
  return null
}

// The Ownership section: one plain statement per fact, never "nothing is managed" while a fragment is in force.
export function ownershipLines(state, adopt) {
  const o = adopt && adopt.outcome
  if (state === 'adopted_fragment') return ['AdGuard Admin owns exactly one file on this host: ' + FRAGMENT_PATH + '. Every other file, certificate, listener and service is yours and unchanged.']
  if (state === 'observed_only') return ['Adopted at the observe-only level. AdGuard Admin wrote nothing to this host and manages nothing; everything here is yours.']
  if (o && o.kind === 'released' && /kept/.test(o.title)) return ['Released. The fragment file ' + FRAGMENT_PATH + ' stays on the host, is still in effect and is now yours; AdGuard Admin no longer checks or repairs it.']
  return null
}

// Whether a fresh installation may be offered, and what to say when it may not (never "run discovery" for a host that has an Unbound).
export const EXISTING_STATES = ['discovered_unmanaged', 'existing_unsupported', 'observed_only', 'adopted_fragment']
export function installGuidance(state) {
  if (state === 'observed_only' || state === 'adopted_fragment') return 'unavailable_adopted'
  if (EXISTING_STATES.includes(state)) return 'unavailable_existing'
  if (state === 'not_installed' || state === 'unknown') return 'offer'
  return 'unavailable_unobserved'
}

// ---- R6.3 C4: the managed configuration --------------------------------------------------------------------------------------- //
export const CFG_GROUPS = [
  ['performance', 'Performance and cache'],
  ['behaviour', 'Resolver behaviour'],
  ['security', 'DNS security and privacy'],
  ['logging', 'Logging'],
]

export const CFG_SOURCE = {
  agent_managed: ['Set by AdGuard Admin', 'ok'],
  operator_defined: ['Set in your files', 'neutral'],
  distribution: ['Package default file', 'neutral'],
  default: ['Unbound default', 'neutral'],
  unknown: ['Source not established', 'warn'],
}
export function cfgSource(source) { return CFG_SOURCE[source] || CFG_SOURCE.unknown }

export const CFG_TARGET = {
  managed: 'Managed installation: the whole AdGuard Admin file may be edited.',
  adopted: 'Adopted Unbound: only the adopted fragment may be edited. Adding an option to it extends what AdGuard Admin owns.',
}

// An option's groups, in page order, with the options of each; nothing is invented for a group the agent did not list.
export function cfgByGroup(options) {
  return CFG_GROUPS.map(([id, label]) => ({ id, label, options: (options || []).filter((o) => o.group === id) })).filter((g) => g.options.length)
}

// What the pending edits become: {set, unset, override, expand}. `edits[name]` is a value to set, or null to remove the option from the
// agent-owned file. Overrides and ownership expansions are only what the operator ticked, and only for options that are being set.
export function cfgRequest(edits, override, expand) {
  const set = {}
  const unset = []
  for (const [k, v] of Object.entries(edits || {})) {
    if (v === null) unset.push(k)
    else if (String(v).trim() !== '') set[k] = String(v).trim()
  }
  const pick = (m) => Object.keys(m || {}).filter((k) => m[k] && k in set).sort()
  return { kind: 'apply', set, unset: unset.sort(), override: Object.fromEntries(pick(override).map((k) => [k, true])), expand: pick(expand) }
}

export function cfgHasEdits(edits) { return Object.keys(edits || {}).length > 0 }

// The four facts of an operation are separate on purpose: approving is not applying, applying is not verifying, and none of them is the outcome.
export const OP_FACTS = [
  ['approval', 'Approval', { approved: ['Approved', 'ok'] }],
  ['application', 'Application', { pending: ['Not applied yet', 'neutral'], written: ['File written', 'warn'], reloaded: ['Reloaded', 'warn'], restored: ['Previous file restored', 'warn'], failed: ['Failed', 'bad'] }],
  ['verification', 'Verification', { pending: ['Not verified yet', 'neutral'], passed: ['Runtime matches', 'ok'], failed: ['Did not verify', 'bad'], not_run: ['Not run', 'neutral'] }],
]
export const OP_OUTCOME = {
  '': ['In progress', 'warn'],
  committed: ['Applied and verified', 'ok'],
  rolled_back: ['Rolled back', 'warn'],
  refused: ['Refused, nothing changed', 'neutral'],
  stale: ['Stale, nothing changed', 'neutral'],
  not_started: ['Never started, nothing changed', 'neutral'],
  abandoned: ['Interrupted before any change', 'neutral'],
  failed: ['Failed: needs attention', 'bad'],
}
export function opFacts(op) {
  if (!op) return []
  return OP_FACTS.map(([key, label, map]) => {
    const [text, tone] = map[op[key]] || [op[key] || 'Unknown', 'neutral']
    return { key, label, text, tone }
  })
}
export function opOutcome(op) { return OP_OUTCOME[op?.outcome || ''] || ['Unknown', 'warn'] }
export function opOpen(op) { return !!op && !op.outcome }

// What an operator reads after a change: plain words for each outcome, never "success" before the runtime was compared.
export function opSummary(op) {
  if (!op) return ''
  switch (op.outcome) {
    case 'committed': return `Revision ${op.new_revision} was written, Unbound reloaded without a restart, and the running process reports the approved values.`
    case 'rolled_back': return 'The change did not verify, so the previous file was restored. The resolver is as it was before.'
    case 'refused': return 'The agent refused the change. Nothing was written.'
    case 'stale': return 'The host changed after the preview. Nothing was written; preview again.'
    case 'not_started': return 'The agent has no record of this change, so it never began. Nothing was written.'
    case 'abandoned': return 'The agent stopped before it changed anything. Nothing was written.'
    case 'failed': return 'The change could not be completed or undone safely. Check the problems below before doing anything else.'
    default: return 'The agent has the change and is working on it. This page reads its progress; nothing is assumed.'
  }
}

// Persistent header facts: each is a separate statement with its own tone; nothing is "healthy" because something else is.
export function headerFacts({ service, ownership, sync, agent, observedAt, now }) {
  const age = (() => {
    if (!observedAt) return ['Not observed yet', 'neutral']
    const s = Math.max(0, Math.round(((now || Date.now()) - new Date(observedAt).getTime()) / 1000))
    const text = s < 90 ? 'just now' : s < 5400 ? `${Math.round(s / 60)} min ago` : s < 129600 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`
    return [text, s > 86400 ? 'warn' : 'neutral']
  })()
  return [
    { key: 'health', label: 'Service', text: service === 'active' ? 'Running' : service ? `Not running (${service})` : 'Unknown', tone: service === 'active' ? 'ok' : service ? 'bad' : 'neutral' },
    { key: 'ownership', label: 'Ownership', text: ownership?.[0] || 'Operator-owned', tone: ownership?.[1] || 'neutral' },
    { key: 'sync', label: 'Configuration', text: sync?.[0] || 'Not compared', tone: sync?.[1] || 'neutral' },
    { key: 'agent', label: 'Agent', text: agent === 'listed' ? 'Available' : agent === 'not_listed' ? 'Needs an update' : 'Unknown', tone: agent === 'listed' ? 'ok' : agent === 'not_listed' ? 'warn' : 'neutral' },
    { key: 'observed', label: 'Observed', text: age[0], tone: age[1] },
  ]
}

export function syncFact(status, open) {
  if (open) return ['Change in progress', 'warn']
  switch (status?.state) {
    case 'in_sync': return ['In sync with the host', 'ok']
    case 'needs_attention': return ['Needs attention', 'warn']
    case 'unavailable': return ['Agent could not be asked', 'warn']
    default: return null
  }
}

export function ownershipFact(state, managed) {
  if (managed || state === 'managed') return ['Managed by AdGuard Admin', 'ok']
  if (state === 'adopted_fragment') return ['Adopted: one fragment', 'ok']
  if (state === 'observed_only') return ['Adopted: observe only', 'neutral']
  return ['Operator-owned', 'neutral']
}

// C4-R1: display equivalent binary cache sizes without altering the raw request or agent evidence.
export function cfgDisplayValue(name, raw) {
  if (raw === null || raw === undefined || raw === '') return '—'
  if (!['msg-cache-size', 'rrset-cache-size'].includes(name)) return String(raw)
  const match = /^(\d+)([kmg]?)$/i.exec(String(raw))
  if (!match) return String(raw)
  const bytes = Number(match[1]) * ({ '': 1, k: 1024, m: 1048576, g: 1073741824 }[match[2].toLowerCase()])
  if (!Number.isSafeInteger(bytes)) return String(raw)
  const unit = bytes >= 1073741824 ? [1073741824, 'GiB'] : bytes >= 1048576 ? [1048576, 'MiB'] : bytes >= 1024 ? [1024, 'KiB'] : [1, 'B']
  return `${bytes / unit[0]} ${unit[1]} (${raw})`
}

// Preserve exact text and distinguish added/removed lines, including repeated lines, in linear time.
export function cfgDiffRows(before, after) {
  const lines = (v) => String(v ?? '').split('\n')
  const a = lines(before), b = lines(after)
  function compare(source, other) {
    const counts = new Map()
    for (const line of other) counts.set(line, (counts.get(line) || 0) + 1)
    return source.map((text) => {
      const n = counts.get(text) || 0
      if (n) counts.set(text, n - 1)
      return { text, changed: !n }
    })
  }
  return { before: compare(a, b), after: compare(b, a) }
}

export function cfgRecoveryText(reason) {
  return String(reason || '').replace('Roll back or release on the Management tab', 'Changes and rollback are blocked until the last verified owned file is restored and checked again.').replace('until it is restored or the adoption is rolled back', 'until the last verified owned file is restored and checked again')
}

// R6.3 C5: AdGuard Home upstream integration. Pure helpers; the page only reads and asks, the manager decides.
export const UP_MODE = { off: ['Off', 'neutral'], add: ['Added next to your upstreams', 'ok'], replace: ['Replaces your upstreams', 'warn'] }
export const upModeFact = (mode) => UP_MODE[mode] || UP_MODE.off
// Readiness shown from the host's last report is orientation only: a change always asks the host again, at preview and at approval.
export const UP_REASON = {
  no_unbound: 'No Unbound is known on this server.',
  not_managed: 'This Unbound was not installed by AdGuard Admin.',
  install_not_ready: 'The installation is not finished.',
  verification_stale: 'The last report from the host is older than five minutes.',
  verification_failed: 'The last report from the host did not pass, or did not resolve DNS.',
}
export const upReasonText = (code) => UP_REASON[code] || String(code).replace(/_/g, ' ')
export function upReadinessRows(r) {
  if (!r) return []
  const rows = []
  for (const [k, v] of Object.entries(r.checks || {})) rows.push({ key: k, ok: v === true || v === 'ready', value: v })
  rows.push({ key: 'fresh', ok: !!r.fresh, value: r.fresh })
  return rows
}
export function upRequest(form) {
  const action = form.action
  if (action === 'restore') return { action }
  if (form.transport === 'dot') return { action, transport: 'dot', confirm_replace: action === 'replace' && !!form.confirm_replace }
  return { action, port: Number(form.port) || null, ipv6: !!form.ipv6, confirm_replace: action === 'replace' && !!form.confirm_replace }
}
// Operation states, in words an operator can act on. "ambiguous" means the answer was lost and the manager is settling it by reading.
export const UP_OP = {
  started: ['Started', 'neutral'], writing: ['Writing to AdGuard Home', 'neutral'], ambiguous: ['Outcome not confirmed yet', 'warn'],
  applied: ['Applied and read back', 'ok'], applied_unverified: ['Applied; the list differs slightly', 'warn'],
  failed: ['Not applied', 'bad'], diverged: ['AdGuard Home has a different list', 'warn'],
}
// R6.3 C5-R2: what a recovery record is about. They are kept until the integration is withdrawn, so the lists can be put right by hand.
export const UP_RECOVERY = {
  diverged: 'AdGuard Home ended with a list that is neither the old one nor the intended one',
  incomplete_restore: 'A withdrawal did not complete: entries are still there or did not come back',
  late_write_possible: 'A write whose answer was lost left the list unchanged, but it may still arrive',
}
export const upRecoveryText = (kind) => UP_RECOVERY[kind] || kind
export const upOpFact = (op) => (op ? UP_OP[op.state] || [op.state, 'neutral'] : null)
export const upOpOpen = (op) => !!op && ['started', 'writing', 'ambiguous'].includes(op.state)
// Which actions the form offers: add or replace while off, a withdrawal while integrated and only if the manager allows it.
export function upActions(view) {
  if (!view) return []
  if ((view.mode || 'off') !== 'off') return view.can_restore ? ['restore'] : []
  return view.can_add ? ['add', 'replace'] : []
}
// The approve button needs a stored preview, no open operation, an available action, and for a replacement its confirmation.
export function upCanApply(view, busy) {
  const p = view?.preview
  if (!p || busy || upOpOpen(view.operation)) return false
  if (p.action === 'restore' ? !view.can_restore : !view.can_add) return false
  return !(p.action === 'replace' && !p.confirm_replace)
}
export const upVerdictTone = (v) => (v === 'ok' ? 'ok' : 'bad')

// ---------------------------------------------------------------------------------------------------------------------------------------
// R6.3 C6: the local DNS-over-TLS listener. Off by default. Every row is a separate statement: authorization, listener, plain DNS, effective
// configuration and certificate each pass or fail on their own, and none of them is inferred from another.
// ---------------------------------------------------------------------------------------------------------------------------------------
export const DOT_FLOOR_HOURS = 1
export function dotStatus(view) {
  const st = view?.status
  if (!st || view.status_stale) return null
  return st
}
// [label, tone]
export function dotState(view, stOverride) {
  if (!view) return ['Not loaded', 'neutral']
  if (view.refusal) return ['Not available', 'neutral']
  if (!view.desired?.enabled) return ['Off', 'neutral']
  if (!view.authorization?.active) return ['Waiting for the authorization', 'warn']
  const st = stOverride || dotStatus(view)
  if (!st) return ['Waiting for the host', 'warn']
  if (!st.enabled || st.state === 'off' || st.state === 'withdrawn') return ['Not running', 'warn']
  if (!st.listening || (st.problems || []).length || st.state === 'error') return ['Not healthy', 'bad']
  if (st.state === 'critical') return ['Ready, certificate expires very soon', 'bad']
  if (st.state === 'warning') return ['Ready, certificate expires soon', 'warn']
  return ['Ready', 'ok']
}
export function dotHealthRows(view, stOverride) {
  const st = stOverride || dotStatus(view)
  const known = !!st
  const auth = view?.authorization
  return [
    { key: 'authorization', ok: !!auth?.active, known: true, detail: auth?.active ? (auth.scope + (auth.expires_at ? ' · ' + auth.expires_at : '')) : '' },
    { key: 'listener', ok: known && !!st.listening, known, detail: known && st.listening ? '127.0.0.1:' + (view.port || 8535) : '' },
    { key: 'plain_dns', ok: known && !!st.plain_dns_ok, known, detail: known && st.plain_port ? '127.0.0.1:' + st.plain_port : '' },
    { key: 'effective_config', ok: known && !!st.effective_config_ok, known, detail: '' },
    { key: 'certificate', ok: known && !!st.certificate && (st.certificate.days_left ?? -1) >= 0, known, detail: known && st.certificate ? String(st.certificate.days_left) : '' },
  ]
}
export function dotFingerprint(fp) {
  const f = String(fp || '').toLowerCase().replace(/[^0-9a-f]/g, '')
  return f.length >= 16 ? f.match(/.{1,2}/g).slice(0, 8).join(':') + '…' : f
}
export function dotRequest(form) {
  const hours = Number(form.min_remaining_hours)
  const out = { enabled: !!form.enabled, tls_name: String(form.tls_name || '').trim().toLowerCase() || null }
  if (out.enabled && Number.isInteger(hours) && hours >= DOT_FLOOR_HOURS) out.min_remaining_hours = hours
  return out
}
export const dotNameProblem = (name) => {
  const n = String(name || '').trim().toLowerCase()
  if (!n) return 'Enter the DNS name AdGuard Home will dial.'
  if (n.includes('*')) return 'The name cannot be a wildcard.'
  if (/^[0-9.]+$/.test(n) || n.includes(':')) return 'Use a DNS name, not an IP address.'
  if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(n)) return 'That is not a valid DNS name.'
  return ''
}
// R6.4.4: AdGuard Home's trust in the private DoT CA, from the host's own report. [text, tone]
export function dotTrustState(st) {
  const tr = st?.trust
  if (!tr) return ['Not reported by the host yet', 'neutral']
  if (tr.busy) return ['AdGuard Home is being restarted', 'warn']
  if (tr.active) return ['AdGuard Home trusts it', 'ok']
  if (tr.installed) return ['Set up, but AdGuard Home has not been restarted with it', 'warn']
  return tr.supported ? ['AdGuard Home does not trust it yet', 'warn'] : ['Not possible on this host', 'neutral']
}
export const DOT_TRUST_RESULT = {
  done: ['Done. AdGuard Home was restarted and plain DNS works.', 'info'],
  rolled_back: ['It did not work and was undone. The previous state was checked and works.', 'warn'],
  unproven: ['It did not work, and the way back could not be confirmed. Check DNS on this host now.', 'bad'],
  unknown: ['The answer from the host was lost. The next report from the host shows what happened.', 'warn'],
  running: ['AdGuard Home is being restarted', 'warn'],
  not_done: ['Nothing was changed on the host.', 'info'],
}
// A DoT integration may only be withdrawn by the operator, in this order: first the upstream (restore), then DoT.
export const dotCanDisable = (view) => !!view?.desired?.enabled && view.can_disable !== false

// ---- R6.3 C7: the lifecycle of a managed Unbound (update, release, remove configuration, uninstall) -----------------------------------
export const LIFE_KINDS = [
  ['update', 'Update Unbound packages'],
  ['release', 'Stop managing (keep running)'],
  ['remove_config', 'Remove managed configuration'],
  ['uninstall', 'Uninstall'],
]
export const LIFE_ENDING = ['release', 'remove_config', 'uninstall']
export const LIFE_CONFIRM = 'uninstall unbound'

// What the agent concluded, in words that never say more than it did. "done" is the only success; a rollback that was not complete is a failure.
export function lifeOutcome(op) {
  const o = op?.outcome || ''
  if (!op) return ['', 'neutral']
  if (!o) return ['Running', 'warn']
  const map = {
    done: ['Done', 'ok'],
    rolled_back: ['Failed and rolled back', 'warn'],
    config_restored_package_kept: ['Failed; configuration restored, new package kept', 'warn'],
    failed: ['Failed', 'bad'],
    refused: ['Refused', 'bad'],
    stale: ['Stale — nothing changed', 'neutral'],
    abandoned: ['Abandoned — nothing changed', 'neutral'],
    not_started: ['No record found; a late start is not excluded', 'warn'],
  }
  return map[o] || ['Unknown outcome', 'neutral']
}

// One honest sentence per package about going back to the previous version. Available is stated only when the agent said so.
export function lifeRollbackText(pkg) {
  const r = pkg?.rollback
  if (!r) return 'Not known'
  return r.available ? 'A package rollback is available (simulated, not guaranteed)' : 'No package rollback available'
}

export function lifePackageRows(pv) {
  return (pv?.packages || []).map((p) => ({ name: p.name, from: p.from, to: p.to, rollback: lifeRollbackText(p), rollbackOk: !!p.rollback?.available, detail: p.rollback?.detail || '' }))
}

// Every refusal in one list: the agent's and the manager's.
export function lifeRefusals(pv) {
  return [...(pv?.refusals || []), ...(pv?.manager_refusals || [])]
}

export function lifeCanApprove(pv, typed) {
  if (!pv || !pv.allowed || lifeRefusals(pv).length) return false
  if (pv.kind === 'uninstall') return typed === LIFE_CONFIRM
  return true
}

export function lifeOffers(view) {
  if (!view || !view.available) return []
  return LIFE_KINDS.filter(([k]) => k === 'update' || LIFE_ENDING.includes(k))
}
