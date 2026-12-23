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
