import test from 'node:test'
import assert from 'node:assert/strict'
import { zoneAttention, zoneHealth, protocolChip, pageSummary, defaultOpen, groupCertificates, filterRows } from './zoneview.js'

const proto = (protocol, over = {}, status = {}) => ({ protocol, enabled: true, status: { state: 'verified', verified: true, desired: true, stages: [], failures: [], certificates: [], ...status }, ...over })
const zone = (over = {}) => ({
  zone: { id: 1, name: 'TEST' }, protocols: [proto('dot'), proto('doh'), proto('doq')], directors: [], backends: [], conflicts: [],
  plain_dns: { plain_dns_outage: false, unknown: false, ineligible: [] }, observation: { hosts: [] }, ...over,
})
const cert = (backend, fp, cls, days = 84, extra = {}) => ({ backend, fingerprint: fp, class: cls, days_left: days, ...extra })

test('a healthy zone has no attention items and reads Healthy', () => {
  assert.deepEqual(zoneAttention(zone()), [])
  assert.equal(zoneHealth(zone()).label, 'Healthy')
})

test('a disabled legacy zone reads Plain DNS only, not an error', () => {
  const z = zone({ protocols: [proto('dot', { enabled: false }), proto('doh', { enabled: false }), proto('doq', { enabled: false })] })
  assert.equal(zoneHealth(z).label, 'Plain DNS only')
  assert.equal(protocolChip(z.protocols[0]).state, 'off')
})

test('stale evidence is listed as unknown in the zone header, never as healthy', () => {
  const z = zone({ observation: { hosts: [{ name: 'LB1', stale: true }, { name: 'LB2', stale: false }] } })
  const a = zoneAttention(z).find((x) => x.key === 'stale')
  assert.equal(a.level, 'unknown')
  assert.match(a.vars.names, /LB1/)
  assert.doesNotMatch(a.vars.names, /LB2/)
  assert.notEqual(zoneHealth(z).label, 'Healthy')
})

test('a held provisioning failure is critical and sorts before warnings', () => {
  const z = zone({ protocols: [proto('dot', {}, { failures: [{ server: 'TEST-DNS', component: 'listeners', held: true, title: 't', reason: 'r' }] }), proto('doh'), proto('doq')], conflicts: ['port clash'] })
  const items = zoneAttention(z)
  assert.equal(items[0].level, 'critical')
  assert.ok(items.some((x) => x.failure && x.protocol === 'dot'))
  assert.equal(zoneHealth(z).label, 'Problem')
})

test('a certificate problem on one protocol surfaces in a collapsed zone', () => {
  const z = zone({ protocols: [proto('dot', {}, { certificates: [cert('B1', 'aa', 'critical', 3)] }), proto('doh'), proto('doq')] })
  const a = zoneAttention(z).find((x) => x.key === 'cert:dot')
  assert.equal(a.level, 'critical')
})

test('page summary counts from the same zones', () => {
  const failing = proto('dot', {}, { verified: false, state: 'blocked', failures: [{ held: true, server: 's', component: 'c' }] })
  const prov = proto('doh', {}, { verified: false, state: 'provisioning', desired: true })
  const s = pageSummary([zone({ protocols: [failing, prov, proto('doq', { enabled: false })] }), zone({ zone: { id: 2, name: 'B' } })])
  assert.equal(s.zones, 2)
  assert.equal(s.enabledProtocols, 2 + 3)
  assert.equal(s.blocked, 1)
  assert.equal(s.active, 1)
})

test('default open: only zone, or a zone that needs attention; healthy extra zones start folded', () => {
  assert.equal(defaultOpen(zone(), 1), true)
  assert.equal(defaultOpen(zone(), 3), false)
  assert.equal(defaultOpen(zone({ conflicts: ['x'] }), 3), true)
})

test('shared certificate is one row, but a failing protocol is never hidden by it', () => {
  const ok = (p) => proto(p, {}, { certificates: [cert('TEST-DNS', 'fp1', 'ok', 84)] })
  const z = zone({ protocols: [ok('dot'), ok('doh'), ok('doq')] })
  const g = groupCertificates(z)
  assert.equal(g.length, 1)
  assert.equal(g[0].shared, true)
  assert.equal(g[0].days, 84)
  assert.equal(g[0].worst, 'ok')
  assert.deepEqual(g[0].protocols.map((x) => x.protocol), ['dot', 'doh', 'doq'])

  const bad = zone({ protocols: [ok('dot'), proto('doh', {}, { certificates: [cert('TEST-DNS', 'fp1', 'critical', 84, { problems: ['name mismatch'] })] }), ok('doq')] })
  const gb = groupCertificates(bad)[0]
  assert.equal(gb.worst, 'critical')
  assert.equal(gb.mixed, true)
  assert.deepEqual(gb.protocols.find((x) => x.protocol === 'doh').problems, ['name mismatch'])
  assert.equal(gb.protocols.find((x) => x.protocol === 'dot').class, 'ok')
})

test('different fingerprints on one backend are flagged as a mismatch', () => {
  const z = zone({ protocols: [proto('dot', {}, { certificates: [cert('B', 'a', 'ok')] }), proto('doh', {}, { certificates: [cert('B', 'b', 'ok')] }), proto('doq')] })
  const g = groupCertificates(z)
  assert.equal(g.length, 2)
  assert.ok(g.every((x) => x.mismatch))
})

test('search and filter over inventories', () => {
  const rows = [{ name: 'LAB-DNS-1', online: true, ipv4_address: '10.0.2.1' }, { name: 'LAB-DNS-2', online: false, ipv4_address: '10.0.2.2', _attention: true }]
  assert.equal(filterRows(rows, { query: 'dns-2' }).length, 1)
  assert.equal(filterRows(rows, { query: '10.0.2.1' })[0].name, 'LAB-DNS-1')
  assert.equal(filterRows(rows, { filter: 'offline' }).length, 1)
  assert.equal(filterRows(rows, { filter: 'attention' })[0].name, 'LAB-DNS-2')
  assert.equal(filterRows(rows, {}).length, 2)
})
