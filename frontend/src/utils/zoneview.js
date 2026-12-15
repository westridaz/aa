// R6.2.4: pure view logic for the redesigned Encrypted DNS page. Nothing here reads the network or the
// clock; it only arranges what the manager already reported, and it never makes anything look healthier
// than the evidence says: missing or stale evidence stays "unknown".
import { PROTOCOLS, effectiveState, planeRisk, daysLeft } from './encrypted.js'

const RANK = { ok: 0, info: 1, unknown: 2, warning: 3, critical: 4 }
export const worse = (a, b) => (RANK[b] > RANK[a] ? b : a)

const enabledProtocols = (z) => (z.protocols || []).filter((p) => p.enabled)

// Everything that needs attention in a zone, most severe first. A collapsed zone shows these in its header,
// so an outage, stale evidence, a certificate problem or a provisioning failure is never hidden by folding.
export function zoneAttention(z) {
  const out = []
  const risk = planeRisk(z.plain_dns)
  if (risk === 'critical') {
    out.push({ level: 'critical', key: 'plain_down', short: 'Plain DNS down', text: z.plain_dns.plain_dns_outage ? 'Plain DNS is down for this zone: no director is a confirmed eligible owner of the VIPs.' : 'Plain DNS is down for this zone: every director is ineligible.' })
  } else if (risk === 'unknown') {
    out.push({ level: 'unknown', key: 'plain_unknown', short: 'VIP owner unconfirmed', text: 'The VIP owner cannot be confirmed from fresh observations, so plain DNS may be unavailable. Directors that have not reported recently are shown as unknown, never as healthy.' })
  } else if (risk === 'warning') {
    out.push({ level: 'warning', key: 'plain_partial', short: 'Some directors ineligible', text: 'Some directors are ineligible ({names}). Plain DNS is served by the others.', vars: { names: z.plain_dns.ineligible.join(', ') } })
  }
  for (const c of z.conflicts || []) out.push({ level: 'critical', key: `conflict:${c}`, short: 'Configuration conflict', raw: c })
  const stale = (z.observation?.hosts || []).filter((h) => h.stale).map((h) => h.name)
  if (stale.length) out.push({ level: 'unknown', key: 'stale', short: 'Stale evidence', text: 'Stale, treated as unknown: {names}', vars: { names: stale.join(', ') } })
  for (const p of enabledProtocols(z)) {
    const st = p.status || {}
    for (const f of st.failures || []) {
      out.push({ level: f.held ? 'critical' : 'warning', key: `fail:${p.protocol}:${f.server}:${f.component}`, protocol: p.protocol, short: 'Provisioning failure', failure: f })
    }
    if (st.state === 'outage') out.push({ level: 'critical', key: `outage:${p.protocol}`, protocol: p.protocol, short: 'No VIP owner', text: 'configured, but no director owns the VIPs' })
    const bad = (st.certificates || []).map((r) => ({ ...r, class: effectiveCertClass(r) })).filter((r) => r.class !== 'ok')
    if (bad.length) {
      const worst = bad.some((r) => r.class === 'critical' || r.class === 'expired') ? 'critical' : bad.every((r) => r.class === 'unknown') ? 'unknown' : 'warning'
      out.push({ level: worst, key: `cert:${p.protocol}`, protocol: p.protocol, short: 'Certificate attention', text: 'Certificate attention: {n} backend(s)', vars: { n: new Set(bad.map((r) => r.backend)).size } })
    }
    const w = st.withdrawal
    if (w && w.state === 'blocked') out.push({ level: 'critical', key: `withdraw:${p.protocol}`, protocol: p.protocol, short: 'Withdrawal blocked', text: 'Withdrawal is blocked: a director that served this protocol cannot be reached.' })
  }
  // R6.2.4: management access that is switched on but not working. This is never a DNS outage, so it is a warning
  // (or unknown while the agent has not reported), and it is listed here so a folded zone still shows it.
  const m = z.management
  if (m && m.enabled && ['failed', 'blocked'].includes(m.state)) out.push({ level: 'warning', key: 'mgmt:vip', short: 'VIP management not working', raw: m.reason || undefined, text: m.reason ? undefined : 'VIP management is not working' })
  else if (m && m.enabled && m.state === 'unknown') out.push({ level: 'unknown', key: 'mgmt:vip', short: 'VIP management unconfirmed', text: 'VIP management is switched on but the agents have not confirmed it' })
  for (const b of z.backends || []) {
    const bm = b.management
    if (bm && bm.enabled && ['failed', 'blocked'].includes(bm.state)) out.push({ level: 'warning', key: `mgmt:${b.name}`, short: 'LAN management not working', raw: `${b.name}: ${bm.reason || 'LAN management is not working'}` })
  }
  return out.sort((a, b) => RANK[b.level] - RANK[a.level])
}

// Overall health of a zone for its header badge.
export function zoneHealth(z) {
  let level = 'ok'
  for (const a of zoneAttention(z)) level = worse(level, a.level)
  const enabled = enabledProtocols(z)
  if (level === 'ok' && !enabled.length) return { level: 'info', label: 'Plain DNS only' }
  if (level === 'ok' && enabled.some((p) => effectiveState(p.status) !== 'verified')) return { level: 'info', label: 'Provisioning' }
  return { level, label: { ok: 'Healthy', warning: 'Attention', critical: 'Problem', unknown: 'Unknown' }[level] || 'Healthy' }
}

// Operational state of one protocol for the header chips: desired off is "off", never an error.
export function protocolChip(p) {
  if (!p.enabled) return { protocol: p.protocol, state: 'off' }
  return { protocol: p.protocol, state: effectiveState(p.status) }
}

export function zoneActivity(z) {
  const states = enabledProtocols(z).map((p) => effectiveState(p.status))
  const wd = (z.protocols || []).some((p) => ['in_progress', 'blocked'].includes(p.status?.withdrawal?.state))
  const prov = enabledProtocols(z).some((p) => ['provisioning', 'configuring', 'pending'].includes(effectiveState(p.status)) || (p.status && !p.status.verified && p.status.desired && !(p.status.failures || []).length))
  return { withdrawing: wd, provisioning: prov && !wd, anyEnabled: states.length > 0 }
}

// Page-level summary: counts only, from the same objects the zones render.
export function pageSummary(zones) {
  let enabled = 0, blocked = 0, certWarn = 0
  const active = new Set()
  for (const z of zones) {
    for (const p of z.protocols || []) {
      if (!p.enabled) continue
      enabled += 1
      const st = p.status || {}
      if ((st.failures || []).some((f) => f.held)) blocked += 1
      if ((st.certificates || []).some((r) => r.class && r.class !== 'ok')) certWarn += 1
      if (st.desired && !st.verified && !(st.failures || []).length) active.add(`${z.zone.id}-${p.protocol}`)
    }
  }
  return { zones: zones.length, enabledProtocols: enabled, active: active.size, blocked, certWarn }
}

// A zone opens by itself when something in it needs attention, or when it is the only zone; the operator's own
// choice always wins and survives refreshes (see the view).
export function defaultOpen(z, zoneCount) {
  if (zoneCount === 1) return true
  return zoneAttention(z).length > 0 || zoneActivity(z).provisioning || zoneActivity(z).withdrawing
}

// Certificates grouped by backend and fingerprint: one row where DoT, DoH and DoQ share a certificate. Every
// protocol keeps its own class and problems inside the row; the row's status is the WORST of them, so a failed
// protocol validation is never hidden because another protocol shares the certificate.
// The expiry class alone would call a certificate that does not cover the protocol's hostname "Valid". Whatever is
// wrong with it counts: a problem on the certificate is critical (clients will refuse it), a failed renewal is at
// least a warning, and never better than what the expiry says.
const CERT_ORDER = { ok: 0, unknown: 1, warning: 2, critical: 3, expired: 4 }
export function effectiveCertClass(r) {
  const base = r.class || 'unknown'
  const floor = (r.problems || []).length ? 'critical' : r.renewal_failure ? 'warning' : 'ok'
  return (CERT_ORDER[floor] ?? 0) > (CERT_ORDER[base] ?? 1) ? floor : base
}

export function groupCertificates(z) {
  const groups = new Map()
  for (const p of z.protocols || []) {
    for (const r of p.status?.certificates || []) {
      const key = `${r.backend}|${r.fingerprint || ''}`
      if (!groups.has(key)) groups.set(key, { key, backend: r.backend, fingerprint: r.fingerprint || null, protocols: [] })
      groups.get(key).protocols.push({ protocol: p.protocol, class: effectiveCertClass(r), days: daysLeft(r), not_after: r.not_after || null, lkg_retained: !!r.lkg_retained, renewal_failure: r.renewal_failure || null, problems: r.problems || [] })
    }
  }
  const order = { ok: 0, unknown: 1, warning: 2, critical: 3, expired: 4 }
  const out = []
  for (const g of groups.values()) {
    g.worst = g.protocols.reduce((a, x) => ((order[x.class] ?? 1) > (order[a] ?? 1) ? x.class : a), 'ok')
    const days = g.protocols.map((x) => x.days).filter((d) => d != null)
    g.days = days.length ? Math.min(...days) : null
    g.shared = g.protocols.length > 1
    g.mixed = new Set(g.protocols.map((x) => x.class)).size > 1
    out.push(g)
  }
  // a backend presenting different certificates per protocol is a mismatch worth saying out loud
  const perBackend = {}
  for (const g of out) (perBackend[g.backend] ||= []).push(g)
  for (const list of Object.values(perBackend)) for (const g of list) g.mismatch = list.length > 1
  return out.sort((a, b) => a.backend.localeCompare(b.backend) || (a.fingerprint || '').localeCompare(b.fingerprint || ''))
}

// Search and filter for the server inventories.
export function filterRows(rows, { query = '', filter = 'all' } = {}) {
  const q = query.trim().toLowerCase()
  return rows.filter((r) => {
    if (filter === 'attention' && !r._attention) return false
    if (filter === 'offline' && r.online !== false) return false
    if (!q) return true
    return [r.name, r.agent, r.ipv4_address, r.ipv6_address, r.version, ...(r.addresses || [])].some((v) => v && String(v).toLowerCase().includes(q))
  })
}

export { PROTOCOLS }
