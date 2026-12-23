// R6.4.2 Certificate Manager helpers. Pure functions, no key material anywhere: the API never sends a key and
// nothing here would know what to do with one.

export const EXPIRY_BADGE = {
  ok: ['synced', 'Valid'],
  warning: ['drift', 'Expires soon'],
  critical: ['error', 'Critical'],
  expired: ['error', 'Expired'],
  none: ['unknown', 'No certificate'],
}

export function expiryBadge(state) {
  return EXPIRY_BADGE[state] || EXPIRY_BADGE.none
}

// Why a host cannot be authorised, in words an operator can act on.
export const REASON_TEXT = {
  director_host: 'This host runs an IPVS director; directors never receive the wildcard key.',
  no_agent: 'This server is not managed by an agent.',
  server_disabled: 'This server is disabled.',
}

export function reasonText(reason) {
  return REASON_TEXT[reason] || ''
}

// What the API says when a refusal has a fixed reason word.
export const ERROR_TEXT = {
  stale_generation: 'The certificate is older than the one already held. Use an approved rollback to go back.',
  key_mismatch: 'The private key does not belong to the certificate.',
  expired: 'The certificate has expired.',
  not_yet_valid: 'The certificate is not valid yet.',
  expiring_too_soon: 'The certificate expires in less than 24 hours.',
  weak_key: 'The key is too weak (RSA below 2048 bits, or an unsupported type).',
  encrypted_key: 'The private key is password protected.',
  name_not_allowed: 'The certificate carries a name this source may not provide.',
  untrusted_chain: 'The chain does not lead to a trusted root.',
  chain_order: 'The chain is not in order.',
  already_authorised: 'This host is already authorised.',
  key_not_retained: 'The key for that generation is no longer kept.',
  confirmation_mismatch: 'The fingerprint you typed does not match that generation.',
  already_current: 'That generation is already current.',
  ip_allow_required: 'Add at least one network the import may come from.',
  ip_allow_too_wide: 'A network that covers every address is not allowed.',
  ip_allow_invalid: 'One of the networks is not valid.',
  name_allow_required: 'Add at least one name the certificate may carry.',
  name_allow_invalid: 'One of the names is not valid.',
  threshold_invalid: 'The warning period must be longer than the critical period.',
  director_host: 'This host runs an IPVS director; directors never receive the wildcard key.',
  no_agent: 'This server is not managed by an agent.',
}

export function errorText(detail) {
  return ERROR_TEXT[detail] || ''
}

// 3f2a9c… from a 64 character fingerprint, for tables; the full value stays in a title attribute.
export function shortFp(fp) {
  return fp ? `${fp.slice(0, 12)}…${fp.slice(-4)}` : '—'
}

// "a.test, b.test" or "*.test (+1)" for a long list.
export function namesLabel(names, max = 2) {
  const list = names || []
  if (list.length <= max) return list.join(', ')
  return `${list.slice(0, max).join(', ')} (+${list.length - max})`
}

// Lines of text into a clean list: commas, spaces or newlines separate entries.
export function splitList(text) {
  return String(text || '').split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean)
}

// Delivery is not part of this release; say so once and never show a green "delivered" state.
export function deliveryLabel(a) {
  if (!a || !a.delivery) return ['unknown', 'Not enabled in this release']
  if (a.delivery.state === 'not_enabled') return ['unknown', 'Not enabled in this release']
  return ['unknown', a.delivery.state]
}

// The target of a rollback must be an older generation that still has its key.
export function canRollback(gen) {
  return !!gen && !gen.current && gen.key_retained && gen.state !== 'withdrawn' && gen.state !== 'current'
}

export function daysText(expiry) {
  if (!expiry || expiry.state === 'none') return '—'
  if (expiry.state === 'expired') return '0'
  return String(expiry.days_left)
}

// What each generation reason and state means to an operator (passed through t() by the page).
export const REASON_LABEL = { new: 'First import', renewal: 'Renewal', chain_changed: 'Chain changed' }
export const STATE_LABEL = { current: 'current', superseded: 'replaced', withdrawn: 'withdrawn' }
export const genReason = (r) => REASON_LABEL[r] || r
export const genState = (s) => STATE_LABEL[s] || s
