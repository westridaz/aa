// R6.2.5 browser acceptance: every category of Active operations "Details" link is CLICKED and the page it
// opens is checked (not only the href), the old /agents address ends on the not-found page, and sign-in is still required.
// The agents are fake (written to the throwaway test database by e2e/seed.py); the router, the interface and the
// operations feed are the real code. No live daemon is exercised here.
import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import { chromium } from 'playwright-core'

const BASE = process.env.E2E_URL || 'http://127.0.0.1:8000'
const PASSWORD = process.env.E2E_PASSWORD
const CHROME = process.env.E2E_CHROME || '/usr/bin/google-chrome'
const HERE = path.dirname(fileURLToPath(import.meta.url))
const BACKEND = path.resolve(HERE, '../../backend')
const PY = process.env.E2E_PYTHON || 'python3'
const HOST = `links-${Date.now().toString(36)}.example.net`
let browser, token, zone

async function api(method, p, body) {
  const r = await fetch(`${BASE}/api${p}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const text = await r.text()
  return { status: r.status, json: text ? JSON.parse(text) : null }
}
function seed(patch) {
  execFileSync(PY, [path.join(HERE, 'seed.py'), String(zone.id), JSON.stringify(patch)], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'pipe'] })
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
async function until(fn, ms = 12000, what = 'condition') {
  const end = Date.now() + ms
  for (;;) {
    const v = await fn()
    if (v) return v
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`)
    await sleep(150)
  }
}
const cert = () => ({ certificates: { certificate: { not_after: new Date(Date.now() + 60 * 864e5).toISOString(), fingerprint: 'ab:cd:ef', names: [HOST] } } })
const runtime = () => ({ checked_at: '@now-5', keepalived_active: true, vip: { ipv4: { configured: true, owner: true }, ipv6: { configured: true, owner: true } },
  eligibility: { state: 'eligible', reason: '', source: 'standalone-process' }, vrrp_state: 'master', vrrp_state_source: 'derived' })
const caps = { capabilities: ['ipvs.services.v1', 'ipvs.doh.v1'], activation: [{ kind: 'doh' }], desired_hashes: {} }
const upgrade = (phase) => ({ ...caps, upgrade: { from: '0.6.0-rc1-dev.aaaaaaaaaaaa', to: '0.6.0-rc1-dev.bbbbbbbbbbbb', phase, at: '@now-780' } })
const base = (over = {}) => ({ agent_info: caps, lb_state: { applied_services: [], runtime: runtime() }, lb_last_seen_age: 3, backend_last_seen_age: 3, backend_status: 'online', ...over })

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })
  assert.equal(r.status, 200)
  token = (await r.json()).access_token
  const z = await api('POST', '/zones', { name: `R625 links ${Date.now()}`, slug: `r625-${Date.now()}` })
  zone = z.json
  seed(base({ setup: true, server_state: { state: 'configuring', tls_listeners: false, doh_backend: false }, agent_encrypted: cert() }))
  assert.equal((await api('PUT', `/encrypted-dns/zones/${zone.id}/doh`, { enabled: true, service_hostname: HOST, port: 443, environment: 'test' })).status, 200)
  assert.equal((await api('POST', '/encrypted-dns/authorization/doh', { scope: 'test', days: 3 })).status, 200)
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close() })

async function openAs(tok, url) {
  const ctx = await browser.newContext()
  if (tok) await ctx.addInitScript((t) => localStorage.setItem('token', t), tok)
  const page = await ctx.newPage()
  const errors = []
  page.on('pageerror', (e) => errors.push(String(e)))
  await page.goto(`${BASE}${url}`)
  return { ctx, page, errors }
}

test('Details of a provisioning operation opens that protocol in Encrypted DNS', async () => {
  seed(base({ server_state: { state: 'configuring', tls_listeners: false, doh_backend: false }, agent_encrypted: cert() }))
  const { ctx, page, errors } = await openAs(token, '/')
  try {
    const op = page.getByTestId('active-operations').locator('li.op', { hasText: HOST })
    await op.waitFor()
    await op.getByTestId('op-link-doh').click()
    await page.getByTestId(`row-${zone.id}-doh`).waitFor()
    assert.match(page.url(), /\/encrypted-dns\?zone=\d+&protocol=doh/)
    assert.equal(await page.getByTestId(`detail-toggle-${zone.id}-doh`).getAttribute('aria-expanded'), 'true')
    assert.equal(await page.getByTestId('not-found').count(), 0)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('Details of an agent upgrade opens the Hosts page with that host marked (there is no /agents page)', async () => {
  seed(base({ agent_info: upgrade('installed'), server_state: { state: 'ready', tls_listeners: true, doh_backend: true }, agent_encrypted: cert(),
    lb_state: { applied_services: ['doh'], service_verification: { state: 'verified' }, service_model: 'explicit', runtime: runtime() } }))
  const { ctx, page, errors } = await openAs(token, '/')
  try {
    const op = page.getByTestId('active-operations').locator('li.op', { hasText: 'Agent upgrade' }).first()
    await op.waitFor()
    const text = await op.innerText()
    assert.match(text, /Agent upgrade/)
    assert.match(text, /0\.6\.0-rc1-dev\.bbbbbbbbbbbb/)
    assert.doesNotMatch(text, /Last runtime observation/, 'the upgrade record time is not presented as a runtime observation')
    assert.match(text, /Not verified by the manager yet/)
    const name = (await op.locator('strong').first().innerText()).replace(/^Agent /, '')
    await op.getByRole('link', { name: 'Details' }).click()
    await page.getByTestId(`host-row-${name}`).waitFor()
    assert.match(page.url(), /\/hosts\?host=/)
    assert.equal(await page.getByTestId(`host-row-${name}`).getAttribute('data-focus'), 'true')
    assert.equal(await page.getByTestId('not-found').count(), 0)
    assert.equal(await page.locator('h1', { hasText: 'Hosts' }).count(), 1)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('Details of a withdrawal opens that protocol in Encrypted DNS', async () => {
  seed(base({ agent_info: caps, server_state: { state: 'ready', tls_listeners: true, doh_backend: true }, agent_encrypted: { ...cert(), dohgateway: { ready: true, state: 'ready' } },
    lb_state: { applied_services: ['doh'], service_verification: { state: 'verified' }, service_model: 'explicit', runtime: runtime() } }))
  assert.equal((await api('PUT', `/encrypted-dns/zones/${zone.id}/doh`, { enabled: false, service_hostname: HOST, port: 443, environment: 'test' })).status, 200)
  const { ctx, page, errors } = await openAs(token, '/')
  try {
    const op = page.getByTestId('active-operations').locator('li.op', { hasText: HOST })
    await op.waitFor()
    assert.match(await op.innerText(), /Withdrawal/)
    await op.getByTestId('op-link-doh').click()
    await page.getByTestId(`row-${zone.id}-doh`).waitFor()
    assert.match(page.url(), /\/encrypted-dns\?zone=\d+&protocol=doh/)
    assert.equal(await page.getByTestId('not-found').count(), 0)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('a recorded upgrade that is confirmed leaves Active operations by itself', async () => {
  seed(base({ agent_info: upgrade('installed') }))
  const { ctx, page } = await openAs(token, '/')
  try {
    const ops = page.getByTestId('active-operations')
    await ops.locator('li.op', { hasText: 'Agent upgrade' }).first().waitFor()
    seed(base({ agent_info: upgrade('confirmed') }))
    await until(async () => (await ops.locator('li.op', { hasText: 'Agent upgrade' }).count()) === 0, 30000, 'the confirmed upgrade to disappear')
  } finally { await ctx.close() }
})

test('an unknown address shows the not-found page, not an empty layout, and /agents is one of them', async () => {
  for (const url of ['/agents', '/no/such/page']) {
    const { ctx, page, errors } = await openAs(token, url)
    try {
      await page.getByTestId('not-found').waitFor()
      assert.equal(await page.getByTestId('not-found-path').innerText(), url)
      await page.getByTestId('not-found-home').click()
      await page.waitForURL(`${BASE}/`)
      assert.deepEqual(errors, [])
    } finally { await ctx.close() }
  }
})

test('an unknown address still requires sign-in', async () => {
  const { ctx, page } = await openAs(null, '/agents')
  try {
    await page.waitForURL(/\/login/)
    assert.equal(await page.getByTestId('not-found').count(), 0, 'nothing of the application is shown before sign-in')
  } finally { await ctx.close() }
})

test('a host link to a host that is not known says so', async () => {
  const { ctx, page } = await openAs(token, '/hosts?host=no-such-host')
  try {
    await page.getByTestId('host-focus-missing').waitFor()
    assert.match(await page.getByTestId('host-focus-missing').innerText(), /No host named "no-such-host"/)
  } finally { await ctx.close() }
})
