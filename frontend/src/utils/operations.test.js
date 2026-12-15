import test from 'node:test'
import assert from 'node:assert/strict'
import {
  operationTarget, opState, OP_STATE, progressText, stageView, ageSeconds, ageText, clocks, anythingInProgress, failureHeading, STAGE_ORDER, STAGE_LABEL } from './operations.js'

test('every operation state the backend can report has a label, and an unknown one is never shown as healthy', () => {
  for (const s of ['waiting', 'applying', 'verifying', 'provisioning', 'blocked', 'retrying', 'degraded', 'failed', 'rolling_back', 'withdrawing', 'complete', 'unknown']) {
    assert.ok(OP_STATE[s].label && OP_STATE[s].cls, s)
  }
  assert.equal(opState('something-new').cls, 'unknown')
  assert.notEqual(opState('blocked').cls, 'synced')
  assert.equal(opState('complete').cls, 'synced')
})

test('progress is finished stages out of total and nothing else', () => {
  assert.deepEqual(progressText({ done: 3, total: 5, percent: 60 }), { done: 3, total: 5, percent: 60 })
  assert.equal(progressText({ done: 0, total: 0, percent: null }), null)
  assert.equal(progressText(null), null)
})

test('the five stages have labels in order', () => {
  assert.deepEqual(STAGE_ORDER, ['activation', 'certificates', 'backends', 'readiness', 'directors'])
  for (const s of STAGE_ORDER) assert.ok(STAGE_LABEL[s])
})

test('a stage list is shown as completed, current, blocked or waiting', () => {
  const stages = [
    { name: 'activation', state: 'done' }, { name: 'certificates', state: 'done' }, { name: 'backends', state: 'pending', detail: ['x'] },
    { name: 'readiness', state: 'blocked' }, { name: 'directors', state: 'blocked' },
  ]
  const v = stageView(stages, { current: 'backends' })
  assert.deepEqual(v.map((s) => s.role), ['completed', 'completed', 'current', 'waiting', 'waiting'])
  assert.equal(stageView(stages.map((s) => (s.name === 'backends' ? { ...s, state: 'blocked' } : s)), { current: 'backends' })[2].role, 'blocked')
})

test('an age exists only for a timestamp that was observed', () => {
  const now = Date.parse('2026-12-15T12:00:00Z')
  assert.equal(ageSeconds(null, now), null)
  assert.equal(ageSeconds('', now), null)
  assert.equal(ageSeconds('garbage', now), null)
  assert.equal(ageSeconds('2026-12-15T11:59:30Z', now), 30)
  assert.equal(ageSeconds('2026-12-15T11:59:30', now), 30, 'a naive timestamp from the server is UTC')
  assert.deepEqual(ageText(30), { key: '{n} s ago', n: 30 })
  assert.deepEqual(ageText(600), { key: '{n} min ago', n: 10 })
  assert.deepEqual(ageText(7200), { key: '{n} h ago', n: 2 })
  assert.equal(ageText(null), null)
})

test('the three clocks stay separate and a missing observation is not filled in', () => {
  const now = Date.parse('2026-12-15T12:00:00Z')
  const obs = { hosts: [
    { name: 'lb1', role: 'director', collected_at: '2026-12-15T11:59:50Z', observed_at: '2026-12-15T11:59:00Z', stale: false },
    { name: 'lb2', role: 'director', collected_at: '2026-12-15T11:59:55Z', observed_at: '2026-12-15T11:55:00Z', stale: true },
    { name: 'dns1', role: 'backend', collected_at: '2026-12-15T11:59:58Z', observed_at: null, stale: null },
  ] }
  const c = clocks(obs, now - 4000, now)
  assert.equal(c.page, 4)
  assert.equal(c.collected, 2, 'the newest collection from any host')
  assert.equal(c.observed, 300, 'the LEAST fresh director governs the observation age')
  assert.deepEqual(c.staleHosts, ['lb2'])
  const none = clocks({ hosts: [{ name: 'lb1', role: 'director', collected_at: '2026-12-15T11:59:50Z', observed_at: null }] }, null, now)
  assert.equal(none.page, null)
  assert.equal(none.observed, null)
  assert.deepEqual(none.observedMissing, ['lb1'])
})

test('polling runs fast while anything is in progress', () => {
  const idle = [{ protocols: [{ status: { desired: true, verified: true } }, { status: { desired: false, verified: false } }] }]
  assert.equal(anythingInProgress(idle, { operations: [] }), false)
  assert.equal(anythingInProgress(idle, { operations: [{}] }), true)
  assert.equal(anythingInProgress([{ protocols: [{ status: { desired: true, verified: false } }] }], null), true)
  assert.equal(anythingInProgress([{ protocols: [{ status: { desired: false, withdrawal: { state: 'in_progress' }, directors_serving: ['lb1'] } }] }], null), true)
  assert.equal(anythingInProgress([{ protocols: [{ status: { desired: false, withdrawal: { state: 'complete' }, directors_serving: [] } }] }], null), false)
})

test('a failure heading names the server and the reason', () => {
  assert.equal(failureHeading({ server: 'TEST-DNS', title: 'AdGuard Home configuration schema rejected' }), 'TEST-DNS — AdGuard Home configuration schema rejected')
})

// R6.2.5: a Details link is only offered when the application can open it.
const fakeRouter = (known) => ({
  resolve: (p) => {
    const path = p.split('?')[0]
    return known.includes(path) ? { matched: [{}], name: path.slice(1) } : { matched: [{}], name: 'not-found' }
  },
})

test('an operation link resolves against the router table, and an unknown route is not a link', () => {
  const router = fakeRouter(['/hosts', '/encrypted-dns'])
  assert.ok(operationTarget({ link: '/hosts?host=test-dns' }, router))
  assert.ok(operationTarget({ link: '/encrypted-dns?zone=1&protocol=doh' }, router))
  assert.equal(operationTarget({ link: '/agents' }, router), null, 'the old /agents link is no destination')
  assert.equal(operationTarget({ link: 'https://evil.example/' }, router), null)
  assert.equal(operationTarget({ link: '//evil.example/' }, router), null)
  assert.equal(operationTarget({ link: 'javascript:alert(1)' }, router), null)
  assert.equal(operationTarget({}, router), null)
  assert.equal(operationTarget(null, router), null)
})
