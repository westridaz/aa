import { test } from 'node:test'
import assert from 'node:assert/strict'
import { expiryBadge, reasonText, errorText, shortFp, namesLabel, splitList, deliveryLabel, canRollback, daysText, genReason, genState, ERROR_TEXT, REASON_TEXT } from './certificates.js'

test('every expiry state has a badge and an unknown one falls back to none', () => {
  for (const s of ['ok', 'warning', 'critical', 'expired', 'none']) assert.equal(expiryBadge(s).length, 2)
  assert.deepEqual(expiryBadge('weird'), expiryBadge('none'))
  assert.equal(expiryBadge('expired')[0], 'error')
})

test('director and agent refusals are explained, unknown reasons are not invented', () => {
  assert.match(reasonText('director_host'), /director/i)
  assert.equal(reasonText('nonsense'), '')
  assert.match(errorText('stale_generation'), /rollback/i)
  assert.equal(errorText('nonsense'), '')
  for (const v of [...Object.values(ERROR_TEXT), ...Object.values(REASON_TEXT)]) assert.ok(!/PRIVATE KEY/.test(v))
})

test('fingerprints and name lists are shortened without losing the start and end', () => {
  const fp = 'ab'.repeat(32)
  assert.equal(shortFp(fp), 'abababababab…abab')
  assert.equal(shortFp(''), '—')
  assert.equal(namesLabel(['a', 'b']), 'a, b')
  assert.equal(namesLabel(['a', 'b', 'c', 'd']), 'a, b (+2)')
})

test('lists accept commas, spaces and new lines', () => {
  assert.deepEqual(splitList('10.0.0.0/24, 10.1.0.0/24\n192.0.2.1;;'), ['10.0.0.0/24', '10.1.0.0/24', '192.0.2.1'])
  assert.deepEqual(splitList(''), [])
})

test('delivery is never presented as delivered in this release', () => {
  assert.equal(deliveryLabel({ delivery: { state: 'not_enabled' } })[1], 'Not enabled in this release')
  assert.equal(deliveryLabel(null)[1], 'Not enabled in this release')
  assert.notEqual(deliveryLabel({ delivery: { state: 'not_enabled' } })[0], 'synced')
})

test('only an older generation that still has its key can be rolled back to', () => {
  assert.equal(canRollback({ current: true, key_retained: true, state: 'current' }), false)
  assert.equal(canRollback({ current: false, key_retained: true, state: 'superseded' }), true)
  assert.equal(canRollback({ current: false, key_retained: false, state: 'superseded' }), false)
  assert.equal(canRollback({ current: false, key_retained: true, state: 'withdrawn' }), false)
  assert.equal(canRollback(null), false)
})

test('days left', () => {
  assert.equal(daysText({ state: 'ok', days_left: 61 }), '61')
  assert.equal(daysText({ state: 'expired', days_left: 0 }), '0')
  assert.equal(daysText({ state: 'none' }), '—')
})

test('generation reasons and states have operator wording', () => {
  assert.equal(genReason('chain_changed'), 'Chain changed')
  assert.equal(genReason('new'), 'First import')
  assert.equal(genState('superseded'), 'replaced')
  assert.equal(genState('other'), 'other')
})

import { hostState, HOST_STATE, deliveryReason, rolloutState, rolloutReason, mirrorState, needsTakeover, checkLabel, checkResult } from './certificates.js'

test('only a verified host is shown as good, and every state has its own wording', () => {
  assert.deepEqual(Object.keys(HOST_STATE).filter((k) => hostState(k)[0] === 'synced'), ['verified'])
  assert.equal(new Set(Object.values(HOST_STATE).map((v) => v[1])).size, Object.keys(HOST_STATE).length)
  assert.deepEqual(hostState('weird'), hostState('pending'))
})

test('a reason is explained when known and shown as it is when not', () => {
  assert.match(deliveryReason('director_host'), /director/i)
  assert.equal(deliveryReason('some_new_word'), 'some_new_word')
  assert.equal(deliveryReason(''), '')
  assert.match(rolloutReason('canary_failed'), /No other host/)
  assert.equal(rolloutState('completed')[0], 'synced')
})

test('taking over files needs a stop of the right kind and files that can be named', () => {
  assert.equal(needsTakeover({ state: 'foreign_writer', existing_leaf_fingerprint: 'ab' }), true)
  assert.equal(needsTakeover({ state: 'foreign_writer', existing_leaf_fingerprint: '' }), false)
  assert.equal(needsTakeover({ state: 'current', existing_leaf_fingerprint: 'ab' }), false)
  assert.equal(needsTakeover(null), false)
  assert.equal(mirrorState(undefined), 'Off')
})

test('checks name the protocol and the address family', () => {
  assert.equal(checkLabel({ protocol: 'doq', family: 'ipv6' }), 'DoQ IPv6')
  assert.equal(checkLabel({ protocol: 'dns', family: 'ipv4' }), 'DNS IPv4')
  assert.equal(checkResult('other_certificate'), 'serves another certificate')
})

// ---- R6.4.5
import { importerState, importerReason } from './certificates.js'
test('the importer is shown as it reports itself, and silence is not "works"', () => {
  assert.deepEqual(importerState({ state: 'ok' }), ['synced', 'Works'])
  assert.equal(importerState({ state: 'silent' })[0], 'error')
  assert.equal(importerState(undefined)[1], 'Not reported yet')
  assert.match(importerReason({ state: 'failing', reason: 'pair_mismatch' }), /does not belong/)
  assert.match(importerReason({ state: 'trouble', reason: 'stale_generation' }), /older/)
  assert.equal(importerReason({ state: 'ok', reason: 'expired' }), '')
  assert.equal(importerReason({ state: 'failing', reason: 'something_new' }), '')
})
