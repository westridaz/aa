// Presentation rules for the encrypted DNS view. Pure functions, covered by encrypted.test.js.
// The server decides every state (desired / applied / verified / degraded / failed); this file only
// words and colours what it was told, and never invents a success.

export const PROTOCOLS = ['dot', 'doh', 'doq']
export const PROTOCOL_LABEL = { dot: 'DNS over TLS', doh: 'DNS over HTTPS', doq: 'DNS over QUIC' }
export const STAGES = ['activation', 'certificates', 'backends', 'readiness', 'directors']

// state -> badge class (see style.css) and the label key shown to the operator
const STATE = {
  off: ['offline', 'Off'],
  blocked: ['drift', 'Blocked'],
  provisioning: ['provisioning', 'Provisioning'],
  verified: ['synced', 'Verified'],
  degraded: ['drift', 'Degraded'],
  failed: ['error', 'Failed'],
  outage: ['error', 'Outage'],
  draining: ['provisioning', 'Stopping'],
}

export function stateBadge(state) {
  const [cls, label] = STATE[state] || ['unknown', 'Unknown']
  return { cls, label }
}

const CERT = { ok: ['synced', 'Valid'], warning: ['drift', 'Expiring'], critical: ['error', 'Critical'], expired: ['error', 'Expired'], unknown: ['unknown', 'Unknown'] }
export function certBadge(klass) {
  const [cls, label] = CERT[klass] || CERT.unknown
  return { cls, label }
}

export function daysLeft(row) {
  if (row == null || row.days_left == null) return null
  return Math.floor(row.days_left)
}

// The state to show. "Verified" needs the server's verified flag AND, when the server reports zone
// availability, a confirmed owner of every required VIP: a stage list that is all green never
// overrides evidence that no director holds the VIPs (R6.2).
export function effectiveState(status) {
  if (!status) return 'off'
  const av = status.availability
  if (status.state === 'verified' && av && av.state !== 'available') return av.state === 'outage' ? 'outage' : 'degraded'
  return status.state
}

// "Applied" is never shown as "verified": only the server's verified flag counts.
export function convergence(status) {
  if (!status || !status.desired) return 'off'
  const state = effectiveState(status)
  if (state === 'outage') return 'configured, but no director owns the VIPs'
  if (status.verified && state !== 'degraded') return 'verified'
  if (status.applied) return 'applied, not verified'
  return 'not applied'
}

// How one director's VRRP state is worded and coloured. Only a fresh MASTER or healthy BACKUP is green.
const ROLE = {
  master: ['synced', 'MASTER'], backup: ['synced', 'BACKUP'], fault: ['error', 'FAULT'], stopped: ['error', 'Stopped'],
  inconsistent: ['error', 'Split VIPs'], stale: ['unknown', 'Stale'], offline: ['offline', 'Offline'], unknown: ['unknown', 'Unknown'],
}
export function roleBadge(view) {
  const [cls, label] = ROLE[(view && view.vrrp_state) || 'unknown'] || ROLE.unknown
  return { cls, label }
}

// IPv4 / IPv6 VIP ownership of one director: held, not held, or unknown (stale or unreachable).
export function vipText(view, family) {
  if (!view || !view.fresh || !(view.vip_configured || {})[family]) return { cls: 'unknown', label: view && view.fresh ? 'none' : 'unknown' }
  return (view.vip_owner || {})[family] ? { cls: 'synced', label: 'holds' } : { cls: 'offline', label: 'not held' }
}

// Zone level: what clients can reach, from runtime evidence. Never claims an end-to-end query.
const AVAIL = {
  available: ['synced', 'VIPs owned'], degraded: ['drift', 'VIPs owned, a director is unhealthy'], partial: ['drift', 'Only one address family is served'],
  outage: ['error', 'No VIP owner'], unknown: ['unknown', 'VIP owner unknown'],
}
export function availabilityBadge(av) {
  const [cls, label] = AVAIL[(av && av.state) || 'unknown'] || AVAIL.unknown
  return { cls, label }
}
export function familyBadge(av, family) {
  const f = av && av.families && av.families[family]
  if (!f || !f.required) return { cls: 'offline', label: 'not required' }
  return f.state === 'owned' ? { cls: 'synced', label: 'owned' } : f.state === 'unowned' ? { cls: 'error', label: 'no owner' } : { cls: 'unknown', label: 'unknown' }
}

// The first blocker that explains why a protocol is not serving; null when nothing blocks it.
export function firstBlocker(status) {
  if (!status || !status.blockers || !status.blockers.length) return null
  return status.blockers[0]
}

export const ENVIRONMENTS = ['production', 'test']

// Enabling a protocol is only the DESIRED setting. It is always allowed to be saved (an administrator
// configures first and authorizes afterwards); the server keeps every activation gate, so nothing is
// provisioned until the operator authorizes the protocol, its scope covers the zone's environment and
// every earlier step is verified. R6.1 fix: the form used to refuse "Enabled" before authorization.
// isAuthorized only describes the current authorization; it must never disable the form.
export function canEnable(authorization, protocol) {
  const a = (authorization || []).find((x) => x.protocol === protocol)
  return !!(a && a.authorized)
}

export function authorizationText(a) {
  if (!a || !a.authorized) return null
  return { scope: a.scope, until: a.expires_at }
}

export function planeRisk(plainDns) {
  if (!plainDns) return null
  if (plainDns.plain_dns_at_risk) return 'critical'
  if (plainDns.plain_dns_unknown) return 'unknown'
  if ((plainDns.ineligible || []).length) return 'warning'
  return null
}

// Agent compatibility for the badge column.
export function compatibility(host) {
  switch (host && host.compatibility) {
    case 'current': return { cls: 'synced', label: 'Current' }
    case 'upgrade_available': return { cls: 'drift', label: 'Upgrade available' }
    case 'no_release_shipped': return { cls: 'unknown', label: 'No release shipped' }
    default: return { cls: 'unknown', label: 'Unknown' }
  }
}

export function upgradeText(up) {
  if (!up || !up.phase) return null
  const map = { prepared: 'upgrade prepared', installed: 'new version running, not confirmed', confirmed: 'upgrade confirmed', rolled_back: 'rolled back' }
  return map[up.phase] || up.phase
}

// Fields that must never be rendered. The view filters nothing itself (the API already scrubs), but
// this list backs the test that fails if the view ever binds one of them.
export const FORBIDDEN_FIELDS = ['private_key', 'privkey', 'password', 'secret', 'token', 'pem']

// Client-side check of the settings form, mirroring the server's rules so the operator sees the reason
// next to the Save button. The server still validates everything; this returns [] when the form is saveable.
export function validateForm(protocol, f) {
  const out = []
  const host = String(f.service_hostname || '').trim()
  if (!host) out.push('The service hostname is required.')
  else if (host.includes('*')) out.push('The service hostname cannot be a wildcard.')
  else if (host.endsWith('.')) out.push('The service hostname must not end with a dot.')
  else if (/^[0-9.]+$/.test(host) || host.includes(':')) out.push('The service hostname must be a DNS name, not an IP address.')
  const port = Number(f.port)
  if (f.port !== '' && f.port != null && (!Number.isInteger(port) || port < 1 || port > 65535)) out.push('The port must be between 1 and 65535.')
  const warn = Number(f.cert_warn_days), crit = Number(f.cert_critical_days)
  if (!Number.isInteger(warn) || warn < 1 || warn > 365 || !Number.isInteger(crit) || crit < 1 || crit > 365) out.push('The certificate thresholds must be between 1 and 365 days.')
  else if (crit >= warn) out.push('The critical threshold must be lower than the warning threshold.')
  if (!ENVIRONMENTS.includes(f.environment)) out.push('Choose the environment: test or production.')
  return out
}

// What the operator needs to know about the authorization covering this zone's protocol, or null when it covers it.
export function coverageNote(authorization, protocol, environment) {
  const a = (authorization || []).find((x) => x.protocol === protocol)
  if (!a || !a.authorized) return 'Not authorized yet. The setting is saved as desired; nothing is provisioned until an administrator authorizes it.'
  if (a.scope === 'test' && environment !== 'test') return 'Only a TEST authorization exists, and it does not cover a production zone. Mark the zone as test, or authorize with release scope.'
  return null
}

// R6.2: an authorization has its own state, separate from the desired setting. Revoked, expired and
// "never authorized" all mean off, but they are not the same thing and the operator is told which.
export function authBadge(a) {
  switch (a && a.state) {
    case 'active': return { cls: 'synced', label: 'Authorized', hint: null }
    case 'revoked': return { cls: 'offline', label: 'Revoked', hint: 'Revoked by an administrator. Turning the desired setting off does not do this.' }
    case 'expired': return { cls: 'drift', label: 'Expired', hint: 'The authorization ran out. Authorize again to continue.' }
    default: return a && a.authorized ? { cls: 'synced', label: 'Authorized', hint: null } : { cls: 'offline', label: 'Off', hint: null }
  }
}

// Withdrawal of a service: nothing to withdraw, in progress, blocked on an unreachable director, or complete.
export function withdrawalText(w) {
  switch (w && w.state) {
    case 'in_progress': return { cls: 'provisioning', label: 'Withdrawal in progress: directors first' }
    case 'blocked': return { cls: 'error', label: 'Withdrawal blocked' }
    case 'complete': return { cls: 'synced', label: 'Withdrawal complete' }
    default: return { cls: 'unknown', label: '' }
  }
}

// The least finished withdrawal among a list (blocked > in progress > complete); null when none applies.
export function worstWithdrawal(list) {
  const order = ['blocked', 'in_progress', 'complete']
  let best = null
  for (const w of list || []) {
    if (!w || !order.includes(w.state)) continue
    if (!best || order.indexOf(w.state) < order.indexOf(best.state)) best = w
  }
  return best
}
