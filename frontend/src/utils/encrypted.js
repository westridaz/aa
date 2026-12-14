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

// "Applied" is never shown as "verified": only the server's verified flag counts.
export function convergence(status) {
  if (!status || !status.desired) return 'off'
  if (status.verified) return 'verified'
  if (status.applied) return 'applied, not verified'
  return 'not applied'
}

// The first blocker that explains why a protocol is not serving; null when nothing blocks it.
export function firstBlocker(status) {
  if (!status || !status.blockers || !status.blockers.length) return null
  return status.blockers[0]
}

// A protocol can be switched on only when the operator has authorized it; the server enforces the
// same rule, this just avoids offering a button that cannot work.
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
