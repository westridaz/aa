import { test } from 'node:test'
import assert from 'node:assert/strict'
import { stateLabel, STATE_LABEL, RESERVED_STATES, checkRows, checkTone, CHECKS, supportLabel, mib, shortHash, nonLoopback, allowedActions, adoptStatus, adoptRequest, canApprove, optionStatus, ADOPT_OPTIONS, lastOutcome, stateHelp, ownershipLines, releaseLabel, effectiveValue, optionSource, installGuidance, FRAGMENT_PATH, cfgByGroup, cfgRequest, cfgSource, opFacts, opOutcome, opOpen, opSummary, headerFacts, syncFact, ownershipFact, CFG_GROUPS } from './unbound.js'

test('an existing installation is shown as discovered and unmanaged, never as managed', () => {
  assert.deepEqual(stateLabel('discovered_unmanaged'), ['Discovered — unmanaged', 'neutral'])
  for (const [label] of Object.values(STATE_LABEL)) assert.ok(!/managed$/i.test(label) || /unmanaged/i.test(label), label)
  // R6.3 C3 (modified historical assertion): only `managed` stays reserved; an adopted installation has its own labels and is never "managed"
  for (const s of RESERVED_STATES) assert.equal(stateLabel(s)[0], 'Not observed yet', 'discovery never produces a managed state')
})

test('the five observable states have distinct labels', () => {
  const labels = Object.keys(STATE_LABEL).map((k) => STATE_LABEL[k][0])
  assert.equal(new Set(labels).size, labels.length)
  // R6.3 C3 (modified historical assertion): the two adoption states are labelled too
  assert.deepEqual(Object.keys(STATE_LABEL).sort(), ['adopted_fragment', 'discovered_unmanaged', 'existing_unsupported', 'not_installed', 'observed_only', 'unknown', 'unreachable'])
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

test('C3: an adopted installation is never labelled as managed by AdGuard Admin', () => {
  for (const s of ['observed_only', 'adopted_fragment']) assert.ok(!/managed by/i.test(stateLabel(s)[0]), stateLabel(s)[0])
  assert.deepEqual(adoptStatus('drifted'), ['Drifted', 'warn'])
  assert.deepEqual(adoptStatus('nonsense'), ['Not checked', 'neutral'])
})

test('C3: the adoption request carries only what the operator picked and approved', () => {
  assert.deepEqual(adoptRequest('observe', { verbosity: '2' }, {}), { level: 'observe', options: {}, override: {} })
  assert.deepEqual(adoptRequest('fragment', { 'msg-cache-size': ' 64m ', verbosity: '', 'hide-version': 'yes' }, { 'msg-cache-size': true, verbosity: true }),
    { level: 'fragment', options: { 'msg-cache-size': '64m', 'hide-version': 'yes' }, override: { 'msg-cache-size': true } })
  assert.deepEqual(adoptRequest('fragment', null, null), { level: 'fragment', options: {}, override: {} })
})

test('C3: only options that take effect on a reload are offered', () => {
  const names = ADOPT_OPTIONS.map((o) => o[0])
  for (const forbidden of ['interface', 'port', 'num-threads', 'tls-service-pem', 'tls-service-key', 'access-control', 'forward-addr', 'control-enable']) assert.ok(!names.includes(forbidden), forbidden)
  assert.equal(new Set(names).size, names.length)
})

test('C3: a preview with a refusal, an outdated preview or an adopted host cannot be approved', () => {
  const ok = { preview: { response: { refusals: [] }, stale: false }, preview_outdated: false, approval: null, adopted: false }
  assert.equal(canApprove(ok), true)
  assert.equal(canApprove({ ...ok, preview: { response: { refusals: ['x'] } } }), false)
  assert.equal(canApprove({ ...ok, preview: { response: { refusals: [] }, stale: true } }), false)
  assert.equal(canApprove({ ...ok, preview_outdated: true }), false)
  assert.equal(canApprove({ ...ok, adopted: true }), false)
  assert.equal(canApprove({ ...ok, approval: { by: 'a' } }), false)
  assert.equal(canApprove(null), false)
  assert.deepEqual(optionStatus('conflict'), ['Conflicts with the operator', 'bad'])
})


// ---- R6.3 C3 corrective checkpoint (defects A to G, found in real operator testing on TEST-DNS) ---------------------------
const H = (action, result, detail = '') => ({ at: '2026-12-17T15:25:00Z', action, result, by: 'admin', detail })

test('A: a successful release or rollback is never shown as a failure, in either mode', () => {
  for (const [view, kind] of [
    [{ history: [H('release', 'ok', 'remove_fragment=False')], level: 'observe', record: { level: 'observe' }, result: { state: 'released', problems: [] } }, 'released'],
    [{ history: [H('release', 'ok', 'remove_fragment=False')], level: 'fragment', record: { level: 'fragment' }, result: { state: 'released', problems: [] } }, 'released'],
    [{ history: [H('release', 'ok', 'remove_fragment=True')], level: 'fragment', record: { level: 'fragment' }, result: { state: 'released', problems: [] } }, 'released'],
    [{ history: [H('rollback', 'ok')], level: 'fragment', record: { level: 'fragment' }, result: { state: 'rolled_back', problems: [] } }, 'rolled_back'],
  ]) {
    const o = lastOutcome(view, false)
    assert.equal(o.kind, kind)
    assert.equal(o.tone, 'ok')
    assert.doesNotMatch(o.title + o.text, /did not finish|failed|refused/i)
  }
})

test('A: refused, failed, undone, stale, unknown and pending outcomes are told apart', () => {
  const k = (h, extra = {}) => lastOutcome({ history: [h], level: 'fragment', record: { level: 'fragment' }, ...extra }, false)
  assert.deepEqual([k(H('apply', 'rolled_back')).kind, k(H('apply', 'rolled_back')).tone], ['undone', 'warn'])
  assert.deepEqual([k(H('apply', 'stale')).kind, k(H('apply', 'stale')).tone], ['stale', 'warn'])
  assert.deepEqual([k(H('release', 'unknown')).kind, k(H('release', 'unknown')).tone], ['unknown', 'warn'])
  assert.deepEqual([k(H('apply', 'refused')).kind, k(H('apply', 'refused')).tone], ['refused', 'bad'])
  assert.deepEqual([k(H('rollback', 'failed'), { result: { problems: ['x'] } }).kind], ['failed'])
  assert.equal(lastOutcome({ history: [H('release', 'ok')] }, true).kind, 'pending')
  assert.equal(lastOutcome({ history: [H('apply', 'ok')], level: 'fragment' }, false).kind, 'none', 'a successful adoption needs no banner: the adopted card says it')
  assert.equal(lastOutcome({ history: [H('preview', 'ok')] }, false).kind, 'none')
  assert.equal(lastOutcome(null, false).kind, 'none')
})

test('D: observe-only has its own release action; the fragment level keeps its own', () => {
  assert.equal(releaseLabel('observe'), 'Release adoption')
  assert.doesNotMatch(releaseLabel('observe'), /fragment/i)
  assert.equal(releaseLabel('fragment'), 'Release (keep the fragment file)')
})

test('E: the retained fragment is explained as the operator\'s, in effect, unreconciled and not reloaded', () => {
  const o = lastOutcome({ history: [H('release', 'ok', 'remove_fragment=False')], level: 'fragment', record: { level: 'fragment' } }, false)
  assert.match(o.text, /byte for byte/)
  assert.match(o.text, /not reloaded/)
  assert.match(o.text, /now yours/)
  assert.match(o.text, /stays in effect/)
  assert.match(o.text, /no longer checks or repairs/)
  const removed = lastOutcome({ history: [H('release', 'ok', 'remove_fragment=True')], level: 'fragment', record: { level: 'fragment' } }, false)
  assert.match(removed.title, /removed/)
  assert.doesNotMatch(removed.text, /stays in effect/)
  const observe = lastOutcome({ history: [H('release', 'ok', 'remove_fragment=False')], level: 'observe', record: { level: 'observe' } }, false)
  assert.doesNotMatch(observe.title + observe.text, /fragment/i, 'an observe-only release never talks about a fragment file')
})

test('B: every adoption state has its own observation text and never the "not observed" message', () => {
  const NOT_OBSERVED = 'This host has not been observed, or the agent could not provide an observation.'
  const texts = []
  for (const state of ['observed_only', 'adopted_fragment']) {
    for (const status of ['', 'adopted_fragment', 'observed_only', 'drifted', 'host_changed', 'unavailable']) {
      const h = stateHelp(state, { status, level: 'fragment', outcome: { kind: 'none' } })
      assert.ok(h && h !== NOT_OBSERVED, `${state}/${status}`)
      texts.push(h)
    }
  }
  assert.match(stateHelp('adopted_fragment', { status: 'drifted' }), /never repaired/)
  assert.match(stateHelp('adopted_fragment', { status: 'unavailable' }), /could not be asked/)
  assert.match(stateHelp('observed_only', null), /Nothing was written/)
  assert.match(stateHelp('adopted_fragment', null), /exactly one file/)
  assert.match(stateHelp('discovered_unmanaged', { outcome: { kind: 'released' } }), /released/)
  assert.equal(stateHelp('discovered_unmanaged', null), null, 'a plain discovered host keeps the discovery text')
  assert.ok(new Set(texts).size >= 5)
})

test('B: the ownership text never says nothing is managed while a fragment is in force', () => {
  const frag = ownershipLines('adopted_fragment', null)[0]
  assert.ok(frag.includes(FRAGMENT_PATH))
  assert.doesNotMatch(frag, /Nothing is managed/)
  assert.match(ownershipLines('observed_only', null)[0], /manages nothing/)
  const kept = ownershipLines('discovered_unmanaged', { outcome: { kind: 'released', title: 'Adoption released, fragment file kept' } })[0]
  assert.match(kept, /still in effect and is now yours/)
  assert.equal(ownershipLines('discovered_unmanaged', { outcome: { kind: 'released', title: 'Adoption released' } }), null)
  assert.equal(ownershipLines('discovered_unmanaged', null), null)
})

test('C: installation is unavailable for an existing or adopted Unbound and offered only when none was found', () => {
  assert.equal(installGuidance('observed_only'), 'unavailable_adopted')
  assert.equal(installGuidance('adopted_fragment'), 'unavailable_adopted')
  assert.equal(installGuidance('discovered_unmanaged'), 'unavailable_existing')
  assert.equal(installGuidance('existing_unsupported'), 'unavailable_existing')
  assert.equal(installGuidance('not_installed'), 'offer')
  assert.equal(installGuidance('unknown'), 'offer')
  assert.equal(installGuidance('unreachable'), 'unavailable_unobserved')
})

test('F: current values come from discovery only, never invented, and the preview says where a value is set', () => {
  const s = { msg_cache_bytes: 134217728, prefetch: 'no', cache_min_ttl: 0, rrset_cache_bytes: 0 }
  assert.deepEqual(effectiveValue('msg-cache-size', s), { known: true, text: '128 MiB' })
  assert.deepEqual(effectiveValue('prefetch', s), { known: true, text: 'no' })
  assert.deepEqual(effectiveValue('cache-min-ttl', s), { known: true, text: '0' }, 'zero is a value, not an absence')
  assert.equal(effectiveValue('rrset-cache-size', s).known, false)
  assert.equal(effectiveValue('verbosity', s).known, false, 'an option discovery does not report is not guessed')
  assert.equal(effectiveValue('prefetch', null).known, false)
  assert.equal(optionSource({ current: 'no', where: '/etc/unbound/x.conf:5' }), 'operator')
  assert.equal(optionSource({ current: '', where: '' }), 'default')
  assert.equal(effectiveValue('prefetch-key', {}).known, false)
  assert.ok(ADOPT_OPTIONS.every(([name]) => typeof name === 'string'))
})

test('no-op, conflict and stale protection are unchanged: approval needs a clean, current, unapproved preview', () => {
  const ok = { preview: { response: { refusals: [] }, stale: false }, preview_outdated: false, approval: null, adopted: false }
  assert.equal(canApprove(ok), true)
  assert.equal(canApprove({ ...ok, preview: { response: { refusals: ['no-op'] }, stale: false } }), false)
  assert.equal(canApprove({ ...ok, preview: { response: { refusals: [] }, stale: true } }), false)
  assert.equal(canApprove({ ...ok, preview_outdated: true }), false)
  assert.deepEqual(adoptRequest('fragment', { prefetch: 'yes' }, { prefetch: true }), { level: 'fragment', options: { prefetch: 'yes' }, override: { prefetch: true } })
  assert.deepEqual(adoptRequest('observe', { prefetch: 'yes' }, {}), { level: 'observe', options: {}, override: {} })
})

// ---- R6.3 C4 ----
test('options are grouped in page order and an empty group is not invented', () => {
  const g = cfgByGroup([{ name: 'a', group: 'logging' }, { name: 'b', group: 'performance' }, { name: 'c', group: 'performance' }])
  assert.deepEqual(g.map((x) => [x.id, x.options.length]), [['performance', 2], ['logging', 1]])
  assert.equal(CFG_GROUPS.length, 4)
  assert.deepEqual(cfgByGroup(null), [])
})

test('a request carries only what was chosen: values, removals, and the overrides and expansions ticked for options being set', () => {
  const r = cfgRequest({ 'msg-cache-size': ' 96m ', prefetch: 'yes', 'hide-version': null, empty: '  ' }, { prefetch: true, 'hide-version': true, other: true }, { prefetch: true, 'msg-cache-size': false })
  assert.deepEqual(r, { kind: 'apply', set: { 'msg-cache-size': '96m', prefetch: 'yes' }, unset: ['hide-version'], override: { prefetch: true }, expand: ['prefetch'] })
  assert.deepEqual(cfgRequest({}, {}, {}).set, {})
})

test('sources are never presented as a default unless the agent established it', () => {
  assert.equal(cfgSource('default')[0], 'Unbound default')
  assert.deepEqual(cfgSource('something else'), ['Source not established', 'warn'])
  assert.equal(cfgSource(undefined)[1], 'warn')
})

test('approval, application and verification are separate facts and the outcome is not derived from them', () => {
  const op = { approval: 'approved', application: 'restored', verification: 'failed', outcome: 'rolled_back' }
  assert.deepEqual(opFacts(op).map((f) => [f.key, f.text, f.tone]), [['approval', 'Approved', 'ok'], ['application', 'Previous file restored', 'warn'], ['verification', 'Did not verify', 'bad']])
  assert.deepEqual(opOutcome(op), ['Rolled back', 'warn'])
  assert.equal(opOpen({ outcome: '' }), true)
  assert.equal(opOpen(op), false)
  assert.deepEqual(opFacts(null), [])
  // an accepted-but-unfinished change is "in progress", never a success
  assert.deepEqual(opOutcome({ outcome: '' }), ['In progress', 'warn'])
  assert.match(opSummary({ outcome: '' }), /nothing is assumed/)
  assert.match(opSummary({ outcome: 'committed', new_revision: 3 }), /Revision 3 .*without a restart.*running process/)
  for (const o of ['refused', 'stale', 'not_started', 'abandoned']) assert.match(opSummary({ outcome: o }), /Nothing was written/)
})

test('the header states five separate facts and one good one does not make the others good', () => {
  const f = headerFacts({ service: 'active', ownership: ['Operator-owned', 'neutral'], sync: null, agent: 'not_listed', observedAt: '2026-12-17T10:00:00Z', now: Date.parse('2026-12-17T10:30:00Z') })
  assert.deepEqual(f.map((x) => [x.key, x.tone]), [['health', 'ok'], ['ownership', 'neutral'], ['sync', 'neutral'], ['agent', 'warn'], ['observed', 'neutral']])
  assert.equal(f[2].text, 'Not compared')
  assert.equal(f[4].text, '30 min ago')
  assert.equal(headerFacts({ service: 'failed' })[0].tone, 'bad')
  assert.equal(headerFacts({ observedAt: '2026-12-10T10:00:00Z', now: Date.parse('2026-12-17T10:00:00Z') })[4].tone, 'warn')
  assert.equal(headerFacts({})[4].text, 'Not observed yet')
})

test('sync is only claimed when the agent compared the runtime, and a change in progress is never "in sync"', () => {
  assert.deepEqual(syncFact({ state: 'in_sync' }, false), ['In sync with the host', 'ok'])
  assert.deepEqual(syncFact({ state: 'in_sync' }, true), ['Change in progress', 'warn'])
  assert.equal(syncFact({ state: 'needs_attention' }, false)[1], 'warn')
  assert.equal(syncFact(null, false), null)
  assert.deepEqual(ownershipFact('adopted_fragment', false), ['Adopted: one fragment', 'ok'])
  assert.deepEqual(ownershipFact('discovered_unmanaged', false), ['Operator-owned', 'neutral'])
  assert.equal(ownershipFact('managed', true)[0], 'Managed by AdGuard Admin')
})

import { cfgDisplayValue, cfgDiffRows, cfgRecoveryText } from './unbound.js'

test('C4-R1: ownership drift never changes the independent syntax fact', () => {
  const facts = installFacts({ checks: [
    { id: 'config_valid', group: 'config', status: 'passed' },
    { id: 'configuration_ownership', group: 'config', status: 'failed', detail: 'checksum mismatch' },
  ] })
  assert.equal(facts.find(f => f.key === 'config').status, 'pass')
  assert.equal(facts.find(f => f.key === 'ownership').status, 'fail')
  assert.equal(installPhase('configuration_drift')[1], 'warn')
  assert.match(INSTALL_HELP.configuration_drift, /no automatic configuration repair/)
})

test('C4-R1: equivalent cache sizes, raw evidence and line-level diff are preserved', () => {
  assert.equal(cfgDisplayValue('msg-cache-size', '33554432'), '32 MiB (33554432)')
  assert.equal(cfgDisplayValue('msg-cache-size', '32m'), '32 MiB (32m)')
  assert.equal(cfgDisplayValue('rrset-cache-size', '64m'), '64 MiB (64m)')
  assert.equal(cfgDisplayValue('cache-max-ttl', '3600'), '3600')
  const rows = cfgDiffRows('server:\n  msg-cache-size: 32m\n', 'server:\n  msg-cache-size: 48m\n')
  assert.deepEqual(rows.before.map(r => r.changed), [false, true, false])
  assert.deepEqual(rows.after.map(r => r.changed), [false, true, false])
  assert.match(cfgRecoveryText('drift; Roll back or release on the Management tab'), /blocked until the last verified/)
})

import { upModeFact, upRequest, upCanApply, upReadinessRows, upReasonText, upOpFact, upOpOpen, upActions, upVerdictTone } from './unbound.js'

test('C5: upstream modes and the request shape', () => {
  assert.equal(upModeFact('off')[1], 'neutral')
  assert.equal(upModeFact('replace')[1], 'warn')
  assert.equal(upModeFact('nope')[0], 'Off')
  assert.deepEqual(upRequest({ action: 'restore', port: 5335, ipv6: true }), { action: 'restore' })
  assert.deepEqual(upRequest({ action: 'add', port: '5335', ipv6: 1, confirm_replace: true }), { action: 'add', port: 5335, ipv6: true, confirm_replace: false })
  assert.equal(upRequest({ action: 'replace', port: 5335, confirm_replace: true }).confirm_replace, true)
})

test('C5-R1: which actions are offered and when approving is allowed', () => {
  assert.deepEqual(upActions(null), [])
  assert.deepEqual(upActions({ mode: 'off', can_add: true }), ['add', 'replace'])
  assert.deepEqual(upActions({ mode: 'off', can_add: false }), [])
  // a withdrawal stays offered when adding is refused (Unbound failed or gone)
  assert.deepEqual(upActions({ mode: 'add', can_add: false, can_restore: true }), ['restore'])
  assert.deepEqual(upActions({ mode: 'add', can_add: true, can_restore: false }), [])
  const base = { can_add: true, can_restore: true, preview: { action: 'add' }, operation: null }
  assert.equal(upCanApply(base, false), true)
  assert.equal(upCanApply({ ...base, preview: null }, false), false)
  assert.equal(upCanApply(base, true), false)
  assert.equal(upCanApply({ ...base, operation: { state: 'ambiguous' } }, false), false)
  assert.equal(upCanApply({ ...base, operation: { state: 'applied' } }, false), true)
  assert.equal(upCanApply({ ...base, preview: { action: 'replace', confirm_replace: false } }, false), false)
  assert.equal(upCanApply({ ...base, can_add: false }, false), false)
  assert.equal(upCanApply({ ...base, can_add: false, preview: { action: 'restore' } }, false), true)
  assert.equal(upCanApply({ ...base, can_restore: false, preview: { action: 'restore' } }, false), false)
})

test('C5-R1: operation states are worded and open ones are known', () => {
  assert.equal(upOpFact(null), null)
  assert.deepEqual(upOpFact({ state: 'ambiguous' }), ['Outcome not confirmed yet', 'warn'])
  assert.equal(upOpFact({ state: 'applied' })[1], 'ok')
  assert.equal(upOpFact({ state: 'failed' })[1], 'bad')
  assert.equal(upOpFact({ state: 'new_state' })[0], 'new_state')
  for (const s of ['started', 'writing', 'ambiguous']) assert.equal(upOpOpen({ state: s }), true)
  for (const s of ['applied', 'applied_unverified', 'failed', 'diverged']) assert.equal(upOpOpen({ state: s }), false)
  assert.equal(upOpOpen(null), false)
  assert.equal(upVerdictTone('ok'), 'ok')
  assert.equal(upVerdictTone('loop'), 'bad')
})

test('C5: readiness from the last report is several facts and unknown reasons stay readable', () => {
  const rows = upReadinessRows({ checks: { install_phase: 'ready', verification_ready: true, dns_checked: false, unsafe: false }, fresh: true })
  assert.equal(rows.find(r => r.key === 'dns_checked').ok, false)
  assert.equal(rows.find(r => r.key === 'verification_ready').ok, true)
  assert.match(upReasonText('not_managed'), /not installed by AdGuard Admin/)
  assert.equal(upReasonText('some_new_code'), 'some new code')
  assert.deepEqual(upReadinessRows(null), [])
})

test('C5-R2: recovery records are named by what happened, and an unknown kind stays readable', async () => {
  const { upRecoveryText, UP_RECOVERY } = await import('./unbound.js')
  for (const k of ['diverged', 'incomplete_restore', 'late_write_possible']) assert.ok(UP_RECOVERY[k] && upRecoveryText(k) === UP_RECOVERY[k])
  assert.equal(upRecoveryText('something_new'), 'something_new')
})

// ---- R6.3 C6: the local DNS-over-TLS listener ----
import { dotState, dotHealthRows, dotFingerprint, dotRequest, dotNameProblem, dotCanDisable, DOT_FLOOR_HOURS } from './unbound.js'

const dotView = (over = {}) => ({
  desired: { enabled: true, tls_name: 'unbound.c6.test', min_remaining_hours: 24 }, authorization: { active: true, scope: 'test', expires_at: '2026-12-20T00:00:00Z' },
  status: { enabled: true, state: 'ready', listening: true, plain_dns_ok: true, plain_port: 5335, effective_config_ok: true, problems: [], certificate: { fingerprint: 'ab'.repeat(32), not_after: '2027-01-01T00:00:00Z', days_left: 12 } },
  status_stale: false, port: 8535, can_disable: true, refusal: null, ...over,
})

test('DoT is Off by default and every state is its own statement', () => {
  assert.deepEqual(dotState({ desired: { enabled: false }, authorization: { active: false } }), ['Off', 'neutral'])
  assert.deepEqual(dotState(null), ['Not loaded', 'neutral'])
  assert.deepEqual(dotState(dotView({ refusal: 'x' })), ['Not available', 'neutral'])
  assert.deepEqual(dotState(dotView({ authorization: { active: false } })), ['Waiting for the authorization', 'warn'])
  assert.deepEqual(dotState(dotView({ status_stale: true })), ['Waiting for the host', 'warn'])
  assert.deepEqual(dotState(dotView()), ['Ready', 'ok'])
})

test('a listener that is down or a problem list is never shown as ready, and expiry states are separate', () => {
  const st = (o) => dotView({ status: { ...dotView().status, ...o } })
  assert.equal(dotState(st({ listening: false }))[1], 'bad')
  assert.equal(dotState(st({ problems: ['x'] }))[1], 'bad')
  assert.equal(dotState(st({ state: 'warning' }))[0], 'Ready, certificate expires soon')
  assert.equal(dotState(st({ state: 'critical' }))[1], 'bad')
  assert.equal(dotState(st({ state: 'withdrawn', enabled: true }))[0], 'Not running')
})

test('the health rows are independent and an old report is Unknown, not a pass', () => {
  const ok = dotHealthRows(dotView())
  assert.deepEqual(ok.map((r) => [r.key, r.ok]), [['authorization', true], ['listener', true], ['plain_dns', true], ['effective_config', true], ['certificate', true]])
  const part = dotHealthRows(dotView({ status: { ...dotView().status, plain_dns_ok: false } }))
  assert.equal(part.find((r) => r.key === 'plain_dns').ok, false)
  assert.equal(part.find((r) => r.key === 'listener').ok, true)
  const stale = dotHealthRows(dotView({ status_stale: true }))
  assert.ok(stale.filter((r) => r.key !== 'authorization').every((r) => !r.ok && !r.known))
  const expired = dotHealthRows(dotView({ status: { ...dotView().status, certificate: { fingerprint: 'ab'.repeat(32), days_left: -1 } } }))
  assert.equal(expired.find((r) => r.key === 'certificate').ok, false)
})

test('the fingerprint is shown in groups and the full value stays available', () => {
  assert.equal(dotFingerprint('AB'.repeat(32)), 'ab:ab:ab:ab:ab:ab:ab:ab…')
  assert.equal(dotFingerprint(''), '')
})

test('the request never carries a validity below the floor and never a blank name as a value', () => {
  assert.deepEqual(dotRequest({ enabled: true, tls_name: ' Unbound.C6.test ', min_remaining_hours: 24 }), { enabled: true, tls_name: 'unbound.c6.test', min_remaining_hours: 24 })
  assert.equal(dotRequest({ enabled: true, tls_name: 'a.test', min_remaining_hours: 0 }).min_remaining_hours, undefined)
  assert.equal(DOT_FLOOR_HOURS, 1)
  assert.deepEqual(dotRequest({ enabled: false, tls_name: '' }), { enabled: false, tls_name: null })
})

test('names that cannot be verified are refused before anything is sent', () => {
  for (const bad of ['', '10.0.0.1', '*.c6.test', 'a b.test', 'localhost', '[::1]', 'x..test']) assert.notEqual(dotNameProblem(bad), '', bad)
  assert.equal(dotNameProblem('unbound.c6.test'), '')
})

test('turning DoT off is not offered while AdGuard Home uses it', () => {
  assert.equal(dotCanDisable(dotView()), true)
  assert.equal(dotCanDisable(dotView({ can_disable: false })), false)
  assert.equal(dotCanDisable({ desired: { enabled: false } }), false)
})

test('the upstream request carries the DoT transport and no port or IPv6 choice', () => {
  assert.deepEqual(upRequest({ action: 'add', transport: 'dot', port: 5335, ipv6: true }), { action: 'add', transport: 'dot', confirm_replace: false })
  assert.deepEqual(upRequest({ action: 'add', port: 5335, ipv6: false }), { action: 'add', port: 5335, ipv6: false, confirm_replace: false })
  assert.deepEqual(upRequest({ action: 'restore', transport: 'dot' }), { action: 'restore' })
})

// ---- R6.3 C7 ----------------------------------------------------------------------------------------------------------------------
import { lifeOutcome, lifeRollbackText, lifePackageRows, lifeRefusals, lifeCanApprove, lifeOffers, LIFE_CONFIRM, LIFE_KINDS } from './unbound.js'

test('C7: only "done" is a success; a rollback that did not restore the packages is not called one', () => {
  assert.deepEqual(lifeOutcome({ outcome: 'done' }), ['Done', 'ok'])
  assert.equal(lifeOutcome({ outcome: '' })[0], 'Running')
  assert.equal(lifeOutcome({ outcome: 'config_restored_package_kept' })[1], 'warn')
  assert.equal(lifeOutcome({ outcome: 'failed' })[1], 'bad')
  for (const o of ['stale', 'abandoned']) assert.match(lifeOutcome({ outcome: o })[0], /nothing changed/)
  assert.match(lifeOutcome({ outcome: 'not_started' })[0], /late start is not excluded/)
  assert.equal(lifeOutcome({ outcome: 'something new' })[0], 'Unknown outcome')
})

test('C7: package rollback is stated only as the host found it and never as a guarantee', () => {
  assert.match(lifeRollbackText({ rollback: { available: true } }), /simulated, not guaranteed/)
  assert.equal(lifeRollbackText({ rollback: { available: false } }), 'No package rollback available')
  assert.equal(lifeRollbackText({}), 'Not known')
  const rows = lifePackageRows({ packages: [{ name: 'unbound', from: '1', to: '2', rollback: { available: false, detail: 'gone' } }] })
  assert.deepEqual(rows[0], { name: 'unbound', from: '1', to: '2', rollback: 'No package rollback available', rollbackOk: false, detail: 'gone' })
  assert.deepEqual(lifePackageRows(null), [])
})

test('C7: an action can be approved only from an allowed preview without refusals, and an uninstall also needs the typed phrase', () => {
  const ok = { allowed: true, kind: 'update', refusals: [], manager_refusals: [] }
  assert.equal(lifeCanApprove(ok, ''), true)
  assert.equal(lifeCanApprove(null, ''), false)
  assert.equal(lifeCanApprove({ ...ok, allowed: false }, ''), false)
  assert.equal(lifeCanApprove({ ...ok, manager_refusals: ['DoT is on'] }, ''), false)
  assert.deepEqual(lifeRefusals({ refusals: ['a'], manager_refusals: ['b'] }), ['a', 'b'])
  const un = { ...ok, kind: 'uninstall' }
  assert.equal(lifeCanApprove(un, 'yes'), false)
  assert.equal(lifeCanApprove(un, 'Uninstall Unbound'), false)
  assert.equal(lifeCanApprove(un, LIFE_CONFIRM), true)
})

test('C7: the four actions are offered only where the lifecycle is available, and there is no general upgrade among them', () => {
  assert.deepEqual(LIFE_KINDS.map(([k]) => k), ['update', 'release', 'remove_config', 'uninstall'])
  assert.deepEqual(lifeOffers({ available: false }), [])
  assert.deepEqual(lifeOffers(null), [])
  assert.equal(lifeOffers({ available: true }).length, 4)
  assert.ok(!LIFE_KINDS.some(([k, l]) => /upgrade|purge|autoremove/i.test(k + l)))
})

// ---- R6.4.4
import { dotTrustState, DOT_TRUST_RESULT } from './unbound.js'
test('trust in the private CA is shown as reported and never assumed', () => {
  const st = (trust) => dotTrustState({ trust })
  assert.equal(dotTrustState(null)[0], 'Not reported by the host yet')
  assert.equal(st({ supported: true })[1], 'warn')
  assert.equal(st({ supported: false })[0], 'Not possible on this host')
  assert.equal(st({ supported: true, installed: true, active: false })[1], 'warn')
  assert.deepEqual(st({ supported: true, installed: true, active: true }), ['AdGuard Home trusts it', 'ok'])
  assert.equal(st({ installed: true, active: true, busy: true })[1], 'warn')
  assert.equal(DOT_TRUST_RESULT.unproven[1], 'bad')
})
