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
  delivery_not_enabled: 'Certificate delivery is not enabled in this deployment.',
  rollout_active: 'A distribution is already in progress.',
  no_authorised_host: 'No host is authorised.',
  canary_required: 'Choose the host that goes first.',
  canary_not_authorised: 'The first host must be an authorised host.',
  no_current_generation: 'There is no certificate to distribute.',
  batch_size_invalid: 'The number of hosts at a time must be between 1 and 20.',
  no_active_rollout: 'No distribution is in progress.',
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
// R6.4.5: what the importer on the synchronisation host says about itself: [badge, text]
export const IMPORTER_STATE = {
  off: ['unknown', '—'], never: ['unknown', 'Not reported yet'], ok: ['synced', 'Works'], trouble: ['drift', 'Last run failed'],
  failing: ['error', 'Keeps failing'], silent: ['error', 'No longer reports'],
}
export const importerState = (i) => IMPORTER_STATE[i?.state] || IMPORTER_STATE.never
export const IMPORTER_REASON = {
  files_unreadable: 'The certificate files cannot be read.', files_changing: 'The certificate files kept changing while they were read.',
  pair_mismatch: 'The private key does not belong to the certificate.', bad_certificate: 'The certificate file is damaged.', bad_key: 'The key file is damaged.',
  encrypted_key: 'The private key is protected by a password.', chain_order: 'The certificate chain is not in the right order.',
  expired: 'The certificate has expired; it was not renewed.', no_names: 'The certificate carries no name.',
}
export const importerReason = (i) => (i && !['ok', 'off', 'never'].includes(i.state) && (IMPORTER_REASON[i.reason] || ERROR_TEXT[i.reason])) || ''

export const REASON_LABEL = { new: 'First import', renewal: 'Renewal', chain_changed: 'Chain changed' }
export const STATE_LABEL = { current: 'current', superseded: 'replaced', withdrawn: 'withdrawn' }
export const genReason = (r) => REASON_LABEL[r] || r
export const genState = (s) => STATE_LABEL[s] || s

// ---- R6.4.3: delivery ----
export const HOST_STATE = {
  pending: ['unknown', 'Waiting'],
  delivering: ['drift', 'Being verified'],
  verified: ['synced', 'Verified'],
  stored: ['global', 'Stored, nothing to verify'],
  offline: ['offline', 'Offline'],
  failed: ['error', 'Failed'],
  blocked: ['error', 'Blocked'],
  host_newer: ['drift', 'Host has a newer certificate'],
}
export const hostState = (s) => HOST_STATE[s] || HOST_STATE.pending

// Fixed words from the manager and the agent. An unknown word is shown as it is rather than guessed at.
export const DELIVERY_REASON = {
  not_served: 'A service did not present the new certificate in time.',
  plain_dns_stopped: 'Plain DNS stopped answering after the change.',
  gateway_refused: 'The DoH gateway refused the certificate.',
  key_readable_by_service_user: 'Unbound can read the private key on this host. Check the file permissions.',
  service_user_cannot_read: 'The user AdGuard Home runs as cannot read the private key.',
  stalled: 'The host did not finish in time.',
  key_not_retained: 'The key for that generation is no longer kept.',
  delivery_not_authorized: 'Encrypted DNS is not authorised on this host.',
  agent_too_old: 'The agent on this host is too old. Update it first.',
  director_host: 'This host runs an IPVS director; directors never receive the wildcard key.',
  no_agent: 'This server is not managed by an agent.',
  server_disabled: 'This server is disabled.',
  older_than_live: 'The host holds a certificate that expires later. It was not replaced.',
  listener_added: 'Sent once more, because the host has an encrypted listener now.',
  interrupted_before_the_switch: 'The agent stopped before the change. Nothing was changed.',
}
export const deliveryReason = (w) => DELIVERY_REASON[w] || w || ''

export const ROLLOUT_STATE = {
  running: ['drift', 'In progress'], paused: ['error', 'Paused'], completed: ['synced', 'Completed'],
  cancelled: ['unknown', 'Cancelled'], superseded: ['unknown', 'Replaced'],
}
export const rolloutState = (s) => ROLLOUT_STATE[s] || ['unknown', s || '']
export const ROLLOUT_REASON = {
  operator: 'Paused by an administrator.',
  canary_failed: 'The first host did not accept the certificate. No other host received it.',
  canary_blocked: 'The first host cannot receive the certificate. No other host received it.',
  canary_host_newer: 'The first host already has a newer certificate. No other host received this one.',
  canary_not_authorised: 'The first host must be an authorised host.',
  host_failed: 'A host did not accept the certificate. The remaining hosts did not receive it.',
  host_host_newer: 'A host already has a newer certificate. The remaining hosts did not receive this one.',
}
export const rolloutReason = (w) => ROLLOUT_REASON[w] || ''

export const MIRROR_STATE = {
  off: 'Off', current: 'Up to date', foreign_writer: 'Stopped: something else writes these files',
  takeover_required: 'Waiting: these files belong to something else', unsafe_target: 'Stopped: the folder or a file is not safe to write',
  unsafe_permissions: 'Stopped: other users can read the existing key', write_failed: 'Stopped: the files could not be written',
  key_readable_by_service_user: 'Stopped: Unbound could read the key', service_user_cannot_read: 'Stopped: AdGuard Home could not read the key',
}
export const mirrorState = (s) => MIRROR_STATE[s] || MIRROR_STATE.off
// The files on the host belong to someone else: going on needs the operator to name exactly those files.
export const needsTakeover = (m) => !!m && ['foreign_writer', 'takeover_required'].includes(m.state) && !!m.existing_leaf_fingerprint

// "DoT IPv4 ok" per check; plain DNS is named as such.
const PROTO = { dot: 'DoT', doh: 'DoH', doq: 'DoQ', dns: 'DNS' }
export const checkLabel = (c) => `${PROTO[c.protocol] || c.protocol} ${c.family === 'ipv6' ? 'IPv6' : 'IPv4'}`
export const CHECK_RESULT = {
  served: 'serves this certificate', answers: 'answers', not_present: 'no address on this host', other_certificate: 'serves another certificate',
  no_valid_answer: 'no valid answer', was_not_answering_before: 'was already not answering',
}
export const checkResult = (r) => CHECK_RESULT[r] || r || ''
