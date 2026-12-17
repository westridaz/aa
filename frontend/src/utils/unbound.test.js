import { test } from 'node:test'
import assert from 'node:assert/strict'
import { stateLabel, STATE_LABEL, RESERVED_STATES, checkRows, checkTone, CHECKS, supportLabel, mib, shortHash, nonLoopback, allowedActions } from './unbound.js'

test('an existing installation is shown as discovered and unmanaged, never as managed', () => {
  assert.deepEqual(stateLabel('discovered_unmanaged'), ['Discovered — unmanaged', 'neutral'])
  for (const [label] of Object.values(STATE_LABEL)) assert.ok(!/managed$/i.test(label) || /unmanaged/i.test(label), label)
  for (const s of RESERVED_STATES) assert.equal(stateLabel(s)[0], 'Not observed yet', 'a state reserved for later is not a C1 outcome')
})

test('the five observable states have distinct labels', () => {
  const labels = Object.keys(STATE_LABEL).map((k) => STATE_LABEL[k][0])
  assert.equal(new Set(labels).size, labels.length)
  assert.deepEqual(Object.keys(STATE_LABEL).sort(), ['discovered_unmanaged', 'existing_unsupported', 'not_installed', 'unknown', 'unreachable'])
})

test('the six verification statements are kept apart and a missing one is not a pass', () => {
  assert.equal(CHECKS.length, 6)
  const rows = checkRows({ config_valid: { status: 'pass', detail: 'ok' }, process_running: { status: 'pass' } })
  assert.deepEqual(rows.map((r) => r.status), ['pass', 'pass', 'not_checked', 'not_checked', 'not_checked', 'not_checked'])
  assert.equal(rows[0].text, 'Passed')
  assert.equal(rows[5].label, 'DNSSEC validation demonstrated')
  assert.equal(checkRows(null).every((r) => r.status === 'not_checked' && r.tone === 'neutral'), true)
  assert.equal(checkRows({ dnssec_validation: { status: 'maybe' } })[5].status, 'not_checked', 'an unknown status is not a pass')
})

test('tones: only a performed and successful check is green', () => {
  assert.equal(checkTone('pass'), 'ok')
  assert.equal(checkTone('fail'), 'bad')
  assert.equal(checkTone('not_checked'), 'neutral')
  assert.equal(checkTone(undefined), 'neutral')
})

test('support levels separate tested, observed and unsupported', () => {
  assert.equal(supportLabel('tested_partial')[0], 'Tested in part')
  assert.equal(supportLabel('reference_host')[1], 'warn')
  assert.equal(supportLabel('anything else')[0], 'Not in the support matrix')
})

test('formatting helpers', () => {
  assert.equal(mib(134217728), '128 MiB')
  assert.equal(mib(268435456), '256 MiB')
  assert.equal(mib(0), '—')
  assert.equal(shortHash('0123456789abcdef'), '0123456789ab')
  assert.equal(shortHash(''), '—')
})

test('non-loopback listeners are singled out', () => {
  const l = [{ address: '127.0.0.1', loopback: true }, { address: '0.0.0.0', loopback: false }]
  assert.deepEqual(nonLoopback(l).map((x) => x.address), ['0.0.0.0'])
  assert.deepEqual(nonLoopback(null), [])
})

test('only discovery can ever be offered in this release', () => {
  assert.deepEqual(allowedActions({ discover: true, adopt: true, install: true, apply: true, restart: true }), { discover: true, adopt: false, install: false, apply: false, restart: false })
  assert.deepEqual(allowedActions(null), { discover: false, adopt: false, install: false, apply: false, restart: false })
})

// ---- R6.3 C2 ------------------------------------------------------------------------------------------------------
import { installPhase, installSteps, installFacts, INSTALL_PHASE, INSTALL_HELP, MANAGED_LABEL } from './unbound.js'

test('only the agent proof makes an installation ready, and every other phase says what is missing', () => {
  assert.equal(installPhase('ready')[0], 'Ready')
  for (const p of Object.keys(INSTALL_PHASE)) if (p !== 'ready') assert.notEqual(INSTALL_PHASE[p][0], 'Ready', p)
  assert.equal(installPhase('nonsense')[0], 'Not requested', 'an unknown phase is never shown as ready')
  for (const p of ['awaiting_approval', 'approval_stale', 'installing', 'not_verified', 'failed', 'ready']) assert.ok(INSTALL_HELP[p], p)
  assert.equal(MANAGED_LABEL[0], 'Managed by AdGuard Admin')
})

test('install steps follow the agent record and never run ahead of it', () => {
  const none = installSteps(null, 'awaiting_approval')
  assert.ok(none.every((s) => s.state === 'waiting'), 'nothing is in progress before the operator approves')
  const mid = installSteps({ phase: 'unpacked' }, 'installing')
  assert.deepEqual(mid.map((s) => s.state), ['done', 'done', 'done', 'current', 'waiting', 'waiting'])
  const failed = installSteps({ phase: 'unpacked' }, 'failed')
  assert.equal(failed[3].state, 'failed')
  assert.ok(installSteps({ phase: 'started' }, 'ready').every((s) => s.state === 'done'))
})

test('the six facts are separate and a missing check is never a pass', () => {
  assert.ok(installFacts(null).every((f) => f.status === 'not_checked'))
  const rep = { checks: [
    { id: 'package_installed', group: 'package', status: 'passed' },
    { id: 'config_valid', group: 'config', status: 'passed' },
    { id: 'process_running', group: 'process', status: 'passed' },
    { id: 'sockets_expected', group: 'sockets', status: 'passed' },
    { id: 'other_listeners_unchanged', group: 'sockets', status: 'failed', advisory: true },
    { id: 'resolution', group: 'resolution', status: 'failed', detail: 'no outbound DNS' },
    { id: 'dnssec_valid', group: 'dnssec', status: 'not_checked' },
  ] }
  const by = Object.fromEntries(installFacts(rep).map((f) => [f.key, f]))
  assert.equal(by.package.status, 'pass'); assert.equal(by.sockets.status, 'pass', 'an advisory check does not decide a fact')
  assert.equal(by.resolution.status, 'fail'); assert.equal(by.resolution.detail, 'no outbound DNS')
  assert.equal(by.dnssec.status, 'not_checked')
})

test('every phase the manager can report has a label and a help text, and the new ones are never ready', () => {
  for (const p of ['installing', 'not_verified', 'retrying', 'failed', 'blocked', 'unavailable']) {
    assert.ok(INSTALL_PHASE[p], p)
    assert.ok(INSTALL_HELP[p], p)
    assert.notEqual(INSTALL_PHASE[p][0], 'Ready', p)
  }
  assert.equal(installPhase('unavailable')[1], 'warn')
  assert.equal(installPhase('blocked')[1], 'bad')
})
