// Presentation rules for the Active operations card and the provisioning detail (R6.2.2).
// Nothing here estimates, smooths or invents: progress is finished stages out of total, a state is shown
// only if the backend reported it, and an age is computed from a timestamp that was actually observed.

export const STAGE_ORDER = ['activation', 'certificates', 'backends', 'readiness', 'directors']
export const STAGE_LABEL = {
  activation: 'Operator authorization', certificates: 'Certificate validation', backends: 'Backend listeners applied',
  readiness: 'Backend readiness', directors: 'Director activation and eligibility',
  prepared: 'Previous binary saved', installed: 'New binary installed', confirmed: 'Runtime verified',
  requested: 'Installation requested', approved: 'Plan approved', downloaded: 'Packages downloaded', unpacked: 'Packages unpacked',
  configured: 'Configured and checked', started: 'Started on loopback', verified: 'Verified',
}

// state -> badge class (existing palette) and label. The label is also the text: colour is never the only cue.
export const OP_STATE = {
  waiting: { cls: 'unknown', label: 'Waiting' },
  applying: { cls: 'provisioning', label: 'Applying' },
  verifying: { cls: 'provisioning', label: 'Verifying' },
  provisioning: { cls: 'provisioning', label: 'Provisioning' },
  blocked: { cls: 'offline', label: 'Blocked' },
  retrying: { cls: 'drift', label: 'Retrying' },
  degraded: { cls: 'drift', label: 'Degraded' },
  failed: { cls: 'error', label: 'Failed' },
  rolling_back: { cls: 'drift', label: 'Rolling back' },
  withdrawing: { cls: 'drift', label: 'Withdrawing' },
  complete: { cls: 'synced', label: 'Complete' },
  unknown: { cls: 'unknown', label: 'Unknown (stale)' },
}
export function opState(state) {
  return OP_STATE[state] || { cls: 'unknown', label: 'Unknown (stale)' }   // an unrecognised state is never shown as healthy
}

export const TYPE_LABEL = {
  provisioning: 'Provisioning', withdrawal: 'Withdrawal', agent_upgrade: 'Agent upgrade', unbound_install: 'Unbound installation',
}

// "3 of 5 stages complete — 60%". A withdrawal has no stage count and says so.
export function progressText(p) {
  if (!p || !p.total) return null
  return { done: p.done, total: p.total, percent: p.percent }
}

// A stage's display state from the evaluated stage list (done / current / blocked / waiting).
export function stageView(stages, progress) {
  const cur = progress?.current
  return (stages || []).map((s) => ({
    name: s.name, state: s.state, detail: s.detail || [],
    role: s.state === 'done' ? 'completed' : s.name === cur ? (s.state === 'blocked' ? 'blocked' : 'current') : 'waiting',
  }))
}

// Seconds since an observed timestamp, or null when there is none: no timestamp means no age, never "0 s".
export function ageSeconds(iso, nowMs = Date.now()) {
  if (!iso) return null
  const t = Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + 'Z')
  return Number.isNaN(t) ? null : Math.max(0, Math.round((nowMs - t) / 1000))
}
export function ageText(sec) {
  if (sec == null) return null
  if (sec < 90) return { key: '{n} s ago', n: sec }
  if (sec < 5400) return { key: '{n} min ago', n: Math.round(sec / 60) }
  return { key: '{n} h ago', n: Math.round(sec / 3600) }
}

// The three clocks of one zone: the page's own refresh, the manager's last collection from the agents, and the
// agents' own runtime observation. Each is reported separately; one is never substituted for another, and a
// missing value stays missing.
export function clocks(obs, pageRefreshedAtMs, nowMs = Date.now()) {
  const hosts = obs?.hosts || []
  const newest = (key) => hosts.map((h) => ageSeconds(h[key], nowMs)).filter((x) => x != null).reduce((a, b) => (a == null ? b : Math.min(a, b)), null)
  const oldestObserved = hosts.filter((h) => h.role === 'director').map((h) => ageSeconds(h.observed_at, nowMs))
  return {
    page: pageRefreshedAtMs ? Math.max(0, Math.round((nowMs - pageRefreshedAtMs) / 1000)) : null,
    collected: newest('collected_at'),
    // the least fresh director governs: an operator must not read one fresh director as "all observed"
    observed: oldestObserved.length && oldestObserved.every((x) => x != null) ? Math.max(...oldestObserved) : null,
    observedMissing: hosts.filter((h) => h.role === 'director' && h.observed_at == null).map((h) => h.name),
    staleHosts: hosts.filter((h) => h.stale === true).map((h) => h.name),
  }
}

// Whether the page should poll fast: any desired protocol that is not verified, any withdrawal, any held failure.
export function anythingInProgress(zones, ops) {
  if ((ops?.operations || []).length) return true
  return (zones || []).some((z) => (z.protocols || []).some((p) => {
    const s = p.status || {}
    return (s.desired && !s.verified) || (s.withdrawal && ['in_progress', 'blocked'].includes(s.withdrawal.state) && (s.directors_serving || []).length > 0)
  }))
}

// Heading of one failure: "TEST-DNS — AdGuard Home configuration schema rejected".
export function failureHeading(f) {
  return `${f.server} — ${f.title}`
}

// Where an operation's Details link goes. The destination is resolved against the router's own table, so a link the
// application cannot open is reported (null) instead of being rendered as a link to a blank page. `router` is
// injected so the rule is testable without a browser.
export function operationTarget(o, router) {
  const link = o && typeof o.link === 'string' ? o.link : ''
  if (!link.startsWith('/') || link.startsWith('//')) return null   // never an external or protocol-relative address
  const resolved = router.resolve(link)
  if (!resolved.matched.length || resolved.name === 'not-found') return null
  return resolved
}
