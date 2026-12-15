// SYNTHETIC fixtures for the Encrypted DNS scalability acceptance (R6.2.4). Four zones of very different size,
// written as what fake agents reported (see seed_scale.py). Nothing here is live evidence.
export const HOST = `dns-scale-${Date.now().toString(36)}.example.net`
export const HOST_OTHER = `doh-scale-${Date.now().toString(36)}.example.net`   // a name the shared certificate does not cover
const back = (name, n, over = {}) => ({ name, address: `10.0.${n.net}.${n.i}`, address6: `2001:db8:${n.net}::${n.i}`, cert_days: 84, gateway: { ready: true, state: 'ready' }, ...over })

export function fixtures() {
  const mk = (prefix, net, count, over = (i) => ({})) => Array.from({ length: count }, (_, k) => back(`${prefix}-DNS-${k + 1}`, { net, i: 10 + k }, over(k + 1)))
  const dir = (name, net, i, over = {}) => ({ name, address: `10.0.${net}.${i}`, services: ['dns-udp', 'dns-tcp', 'dot', 'doh', 'doq'], ...over })
  return {
    // a legacy zone: plain DNS only, nothing encrypted configured, and the director has not reported runtime state
    CLEAN: { vip: '10.0.9.53/24', vip6: '2001:db8:9::53/64', host: HOST, directors: [dir('CLEAN-LB', 9, 5, { no_runtime: true, services: [] })],
      backends: [back('CLEAN-DNS', { net: 9, i: 10 }, { cert_days: null, gateway: null, tls: false, doh_backend: false })] },
    // the real TEST shape: one director, one backend, all three protocols, verified
    TEST: { vip: '10.0.1.165/24', vip6: '2001:db8:1::165/64', host: HOST, directors: [dir('TEST-LB', 1, 170)], backends: mk('TEST', 1, 1, () => ({ address: '10.0.1.175', address6: '2001:db8:1::175' })) },
    // many directors and backends; DoH is still provisioning, one backend is offline, one director's evidence is old
    LAB: { vip: '10.0.2.53/24', vip6: '2001:db8:2::53/64', host: HOST,
      directors: [dir('LAB-LB-1', 2, 5), dir('LAB-LB-2', 2, 6, { owner: false }), dir('LAB-LB-3', 2, 7, { owner: false, age: 900 })],
      backends: mk('LAB', 2, 4, (i) => (i === 3 ? { online: false, state: 'error', message: 'agent unreachable' } : i === 4 ? { gateway: { ready: false, state: 'starting' }, doh_backend: false } : {})) },
    // the largest: six backends, a held DoH failure, and a certificate that does not cover the DoH name
    LAN: { vip: '10.0.3.53/24', vip6: '2001:db8:3::53/64', host: HOST,
      directors: [dir('LAN-LB-1', 3, 5), dir('LAN-LB-2', 3, 6, { owner: false })],
      backends: mk('LAN', 3, 6, (i) => (i === 5 ? { state: 'error', tls: true, doh_backend: false, message: 'AdGuardHome.yaml does not carry the DoH policy after the restart',
        retry: { blocked: true, class: 'config_rewritten', scope: 'doh_policy', reason: 'AdGuardHome.yaml does not carry the DoH policy after the restart', since: '2026-12-15T11:55:34Z', attempts: 2, manual_retries: 0, next_auto_retry: '2030-01-01T00:00:00Z' } } : i === 2 ? { cert_days: 4 } : {})) },
  }
}
