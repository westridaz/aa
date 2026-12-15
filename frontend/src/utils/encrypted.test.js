import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  stateBadge, certBadge, daysLeft, convergence, firstBlocker, canEnable, planeRisk, compatibility, upgradeText,
  PROTOCOLS, STAGES, FORBIDDEN_FIELDS,
} from './encrypted.js'

test('every server state has a badge and unknown states are not shown as success', () => {
  for (const s of ['off', 'blocked', 'provisioning', 'verified', 'degraded', 'failed', 'draining']) {
    assert.ok(stateBadge(s).label)
  }
  assert.equal(stateBadge('verified').cls, 'synced')
  assert.equal(stateBadge('failed').cls, 'error')
  assert.equal(stateBadge('whatever').cls, 'unknown')
  assert.equal(stateBadge(undefined).label, 'Unknown')
})

test('certificate classes map to the thresholds the server computed', () => {
  assert.equal(certBadge('ok').label, 'Valid')
  assert.equal(certBadge('warning').label, 'Expiring')
  assert.equal(certBadge('critical').cls, 'error')
  assert.equal(certBadge('expired').cls, 'error')
  assert.equal(certBadge('nonsense').cls, 'unknown')
  assert.equal(daysLeft({ days_left: 13.9 }), 13)
  assert.equal(daysLeft({ days_left: null }), null)
  assert.equal(daysLeft(null), null)
})

test('applied is never presented as verified', () => {
  assert.equal(convergence({ desired: true, applied: true, verified: false }), 'applied, not verified')
  assert.equal(convergence({ desired: true, applied: true, verified: true }), 'verified')
  assert.equal(convergence({ desired: true, applied: false, verified: false }), 'not applied')
  assert.equal(convergence({ desired: false, applied: true, verified: true }), 'off')
  assert.equal(convergence(null), 'off')
})

test('the first blocker explains a protocol that is not serving', () => {
  assert.equal(firstBlocker({ blockers: ['activation: dot is not authorized'] }), 'activation: dot is not authorized')
  assert.equal(firstBlocker({ blockers: [] }), null)
  assert.equal(firstBlocker(undefined), null)
})

test('a protocol can only be offered once authorized', () => {
  const a = [{ protocol: 'dot', authorized: true }, { protocol: 'doh', authorized: false }]
  assert.equal(canEnable(a, 'dot'), true)
  assert.equal(canEnable(a, 'doh'), false)
  assert.equal(canEnable(a, 'doq'), false)
  assert.equal(canEnable(undefined, 'dot'), false)
})

test('the plain DNS risk is surfaced at two levels', () => {
  assert.equal(planeRisk({ plain_dns_at_risk: true, ineligible: ['d1'] }), 'critical')
  assert.equal(planeRisk({ plain_dns_at_risk: false, ineligible: ['d2'] }), 'warning')
  assert.equal(planeRisk({ plain_dns_at_risk: false, ineligible: [] }), null)
  assert.equal(planeRisk(null), null)
})

test('agent compatibility and upgrade wording', () => {
  assert.equal(compatibility({ compatibility: 'current' }).label, 'Current')
  assert.equal(compatibility({ compatibility: 'upgrade_available' }).cls, 'drift')
  assert.equal(compatibility({}).label, 'Unknown')
  assert.equal(upgradeText({ phase: 'installed' }), 'new version running, not confirmed')
  assert.equal(upgradeText({ phase: 'rolled_back' }), 'rolled back')
  assert.equal(upgradeText(null), null)
})

test('the three protocols and five stages are fixed and in provisioning order', () => {
  assert.deepEqual(PROTOCOLS, ['dot', 'doh', 'doq'])
  assert.deepEqual(STAGES, ['activation', 'certificates', 'backends', 'readiness', 'directors'])
})

test('the view never binds key material or credential fields', () => {
  const src = readFileSync(fileURLToPath(new URL('../views/EncryptedDns.vue', import.meta.url)), 'utf8').toLowerCase()
  for (const f of FORBIDDEN_FIELDS) {
    assert.ok(!new RegExp(`\\.${f}\\b|\\['${f}'\\]`).test(src), `the view binds ${f}`)
  }
  assert.ok(!src.includes('begin private key'))
})

// ---- R6.1: the settings form (desired setting) is never blocked by the missing authorization ----
import { validateForm, coverageNote, ENVIRONMENTS } from './encrypted.js'

const good = { enabled: true, environment: 'test', service_hostname: 'dns.example.net', port: 853, cert_warn_days: 14, cert_critical_days: 5 }

test('a valid form has no errors for any protocol, enabled or not, authorized or not', () => {
  for (const p of PROTOCOLS) {
    assert.deepEqual(validateForm(p, good), [])
    assert.deepEqual(validateForm(p, { ...good, enabled: false }), [])
  }
})

test('the form explains what blocks Save', () => {
  assert.match(validateForm('dot', { ...good, service_hostname: '' })[0], /required/)
  assert.match(validateForm('dot', { ...good, service_hostname: '192.0.2.1' })[0], /not an IP/)
  assert.match(validateForm('dot', { ...good, service_hostname: '*.example.net' })[0], /wildcard/)
  assert.match(validateForm('dot', { ...good, cert_critical_days: 14 })[0], /lower than/)
  assert.match(validateForm('dot', { ...good, environment: '' })[0], /environment/)
  assert.deepEqual(ENVIRONMENTS, ['production', 'test'])
})

test('coverage notes never turn into permission: they only explain', () => {
  const none = [{ protocol: 'dot', authorized: false }]
  assert.match(coverageNote(none, 'dot', 'test'), /Not authorized yet/)
  const testScope = [{ protocol: 'dot', authorized: true, scope: 'test' }]
  assert.match(coverageNote(testScope, 'dot', 'production'), /does not cover a production zone/)
  assert.equal(coverageNote(testScope, 'dot', 'test'), null)
  assert.equal(coverageNote([{ protocol: 'dot', authorized: true, scope: 'release' }], 'dot', 'production'), null)
})

// ---- R6.2: no false green
import * as enc62 from './encrypted.js'

test('a verified stage list never shows Verified while no director owns the VIPs', () => {
  const status = { desired: true, applied: true, verified: true, state: 'verified', availability: { state: 'outage' } }
  assert.equal(enc62.effectiveState(status), 'outage')
  assert.equal(enc62.stateBadge(enc62.effectiveState(status)).cls, 'error')
  assert.notEqual(enc62.convergence(status), 'verified')
})

test('partial or unknown availability is degraded, not verified', () => {
  for (const state of ['partial', 'unknown', 'degraded']) {
    const s = { desired: true, applied: true, verified: true, state: 'verified', availability: { state } }
    assert.equal(enc62.effectiveState(s), 'degraded')
    assert.notEqual(enc62.convergence(s), 'verified')
  }
})

test('verified is shown only with confirmed VIP owners', () => {
  const s = { desired: true, applied: true, verified: true, state: 'verified', availability: { state: 'available' } }
  assert.equal(enc62.effectiveState(s), 'verified')
  assert.equal(enc62.convergence(s), 'verified')
})

test('only fresh MASTER and BACKUP are green', () => {
  for (const [state, cls] of [['master', 'synced'], ['backup', 'synced'], ['fault', 'error'], ['stale', 'unknown'], ['offline', 'offline'], ['inconsistent', 'error'], ['unknown', 'unknown']]) {
    assert.equal(enc62.roleBadge({ vrrp_state: state }).cls, cls, state)
  }
  assert.equal(enc62.roleBadge(null).cls, 'unknown')
})

test('VIP ownership is held, not held or unknown per family', () => {
  const v = { fresh: true, vip_configured: { ipv4: true, ipv6: true }, vip_owner: { ipv4: true, ipv6: false } }
  assert.equal(enc62.vipText(v, 'ipv4').label, 'holds')
  assert.equal(enc62.vipText(v, 'ipv6').label, 'not held')
  assert.equal(enc62.vipText({ ...v, fresh: false }, 'ipv4').label, 'unknown')
})

test('the plain DNS warning is critical for an outage and a distinct level for unknown', () => {
  assert.equal(enc62.planeRisk({ plain_dns_at_risk: true, plain_dns_outage: true, ineligible: [] }), 'critical')
  assert.equal(enc62.planeRisk({ plain_dns_at_risk: false, plain_dns_unknown: true, ineligible: [] }), 'unknown')
  assert.equal(enc62.planeRisk({ plain_dns_at_risk: false, ineligible: [] }), null)
})

test('family badges separate owned, no owner, unknown and not required', () => {
  const av = { families: { ipv4: { required: true, state: 'owned' }, ipv6: { required: true, state: 'unowned' } } }
  assert.equal(enc62.familyBadge(av, 'ipv4').label, 'owned')
  assert.equal(enc62.familyBadge(av, 'ipv6').label, 'no owner')
  assert.equal(enc62.familyBadge({ families: { ipv4: { required: false } } }, 'ipv4').label, 'not required')
})

test('authorization states are distinct: none, active, revoked, expired', () => {
  assert.equal(enc62.authBadge({ state: 'active' }).label, 'Authorized')
  assert.equal(enc62.authBadge({ state: 'revoked' }).label, 'Revoked')
  assert.equal(enc62.authBadge({ state: 'expired' }).label, 'Expired')
  assert.equal(enc62.authBadge({ state: 'none', authorized: false }).label, 'Off')
  assert.match(enc62.authBadge({ state: 'revoked' }).hint, /desired setting off does not/)
})

test('withdrawal states are worded separately and blocked is never shown as complete', () => {
  assert.equal(enc62.withdrawalText({ state: 'in_progress' }).label, 'Withdrawal in progress: directors first')
  assert.equal(enc62.withdrawalText({ state: 'blocked' }).cls, 'error')
  assert.equal(enc62.withdrawalText({ state: 'none' }).label, '')
  assert.equal(enc62.worstWithdrawal([{ state: 'complete' }, { state: 'blocked' }, { state: 'in_progress' }]).state, 'blocked')
  assert.equal(enc62.worstWithdrawal([{ state: 'complete' }, null]).state, 'complete')
  assert.equal(enc62.worstWithdrawal([{ state: 'none' }]), null)
})

test('the Revoke and Refresh buttons are never disabled by an empty busy string', () => {
  // Regression for the live defect: `:disabled="busy"` with busy === '' renders a disabled attribute in Vue 3.
  const src = readFileSync(fileURLToPath(new URL('../views/EncryptedDns.vue', import.meta.url)), 'utf8')
  assert.equal(/:disabled="busy"/.test(src), false, 'a string-valued busy must be coerced with !!')
})
