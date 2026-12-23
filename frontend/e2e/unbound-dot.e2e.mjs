// R6.3 C6 browser acceptance: the DoT card and the DoT upstream choice on the Resolver tab (Management). The router, the interface and the backend
// are the real code; the host (an AdGuard Home and a mutual-TLS agent signed by the manager's own CA) is the SYNTHETIC fake_upstream_host.py.
// Nothing here is a measurement of a real host or of a real certificate: the real flow is the combined live acceptance, which has not been run.
import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import { chromium } from 'playwright-core'

const BASE = process.env.E2E_URL || 'http://127.0.0.1:8000'
const PASSWORD = process.env.E2E_PASSWORD
const CHROME = process.env.E2E_CHROME || '/usr/bin/google-chrome'
const HERE = path.dirname(fileURLToPath(import.meta.url))
const BACKEND = path.resolve(HERE, '../../backend')
const PY = process.env.E2E_PYTHON || 'python3'
const OPERATOR = ['https://dns.example.net/dns-query', '[/corp.lan/]10.0.0.53']
// R6.4.4 (changed fixture value): names are one label below the private CA's namespace
const NAME = 'dot-e2e.unbound.fournine.ltd'
const ENTRY = `tls://${NAME}:8535`
let browser, token, zone, host, ports

async function api(method, p, body, tok = token) {
  const r = await fetch(`${BASE}/api${p}`, { method, headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const t = await r.text()
  return { status: r.status, json: t ? JSON.parse(t) : null }
}
const ctl = async (obj) => fetch(`http://127.0.0.1:${ports.ctl_port}/`, { method: 'POST', body: JSON.stringify(obj) })
const world = async () => (await fetch(`http://127.0.0.1:${ports.ctl_port}/`)).json()
const writes = async () => (await world()).log.filter((e) => e[0] === 'write')
function seed(patch) {
  return Number(execFileSync(PY, [path.join(HERE, 'seed_unbound_upstream.py'), String(zone.id), JSON.stringify({ agent_port: ports.agent_port, adguard_port: ports.adguard_port, ...patch })],
    { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim())
}
async function open(id, { tok = token, lang = 'en' } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1100 } })
  await ctx.addInitScript(([t, l]) => { localStorage.setItem('token', t); localStorage.setItem('lang', l) }, [tok, lang])
  const page = await ctx.newPage()
  const errors = []
  page.on('pageerror', (e) => errors.push(String(e)))
  await page.goto(`${BASE}/servers/${id}?tab=resolver&section=management`)
  await page.getByTestId('dot-root').waitFor()
  await page.locator('[data-testid="dot-rows"], [data-testid="dot-refused"], [data-testid="dot-error"]').first().waitFor()
  await page.locator('[data-testid="up-current"], [data-testid="up-adguard-error"], [data-testid="up-refused"]').first().waitFor()
  return { ctx, page, errors }
}
const T = (page, id) => page.getByTestId(id)
const text = async (page, id) => (await T(page, id).innerText())
const current = async (page) => (await T(page, 'up-current').locator('li').allInnerTexts())
let n = 0
const fresh = async (variant) => { await ctl({ reset: true }); return seed({ name: `dot-${++n}-${Date.now()}`, variant }) }

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })
  assert.equal(r.status, 200)
  token = (await r.json()).access_token
  zone = (await api('POST', '/zones', { name: `C6 dot ${Date.now()}`, slug: `c6-${Date.now()}` })).json
  host = spawn(PY, [path.join(HERE, 'fake_upstream_host.py')], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'inherit'] })
  ports = await new Promise((resolve, reject) => {
    let buf = ''
    host.stdout.on('data', (d) => { buf += d; const i = buf.indexOf('\n'); if (i >= 0) resolve(JSON.parse(buf.slice(0, i))) })
    host.on('exit', (c) => reject(new Error(`fake host exited ${c}`)))
    setTimeout(() => reject(new Error('fake host did not start')), 20000)
  })
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close(); host?.kill() })

test('DoT is off by default; turning it on records the wish, shows the authorization, and the transport choice appears only then', async () => {
  const id = await fresh('dot')
  const { ctx, page, errors } = await open(id)
  try {
    assert.match(await text(page, 'dot-state'), /Off/)
    assert.equal(await T(page, 'up-transport').count(), 0, 'DoT is not offered as a transport while it is off')
    assert.match(await text(page, 'dot-auth-text'), /Authorized \(test scope\)/)
    assert.equal(await T(page, 'dot-enable').isDisabled(), true, 'no name yet')
    await T(page, 'dot-name').fill('10.0.0.1')
    await T(page, 'dot-name-problem').waitFor()
    assert.equal(await T(page, 'dot-enable').isDisabled(), true, 'an IP address is not a name')
    await T(page, 'dot-name').fill(NAME)
    await T(page, 'dot-enable').click()
    await page.waitForFunction(() => !document.querySelector('[data-testid="dot-state"]')?.textContent.includes('Off'))
    const v = (await api('GET', `/servers/${id}/unbound/dot`)).json
    assert.deepEqual(v.desired, { enabled: true, tls_name: NAME, min_remaining_hours: 24 })
    assert.equal((await writes()).length, 0, 'turning DoT on never touches AdGuard Home')
    await T(page, 'up-transport').waitFor()
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('a viewer sees the state but has no control, and the server refuses the change', async () => {
  const id = await fresh('dotenabled')
  const name = `dot-viewer-${Date.now()}`
  assert.equal((await api('POST', '/users', { username: name, password: 'viewer-Passw0rd-123', role: 'viewer' })).status, 201)
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: name, password: 'viewer-Passw0rd-123' }) })
  const vt = (await r.json()).access_token
  const { ctx, page } = await open(id, { tok: vt })
  try {
    assert.equal(await T(page, 'dot-form').count(), 0)
    assert.equal((await api('PUT', `/servers/${id}/unbound/dot`, { enabled: false }, vt)).status, 403)
  } finally { await ctx.close() }
})

test('Check now measures on the host and shows the certificate fingerprint, expiry and each health row', async () => {
  const id = await fresh('dotenabled')
  const { ctx, page, errors } = await open(id)
  try {
    await T(page, 'dot-check').click()
    await T(page, 'dot-cert').waitFor()
    assert.match(await text(page, 'dot-fingerprint'), /^ab:ab:ab:ab:ab:ab:ab:ab/)
    assert.match(await text(page, 'dot-days'), /30 days left/)
    for (const k of ['listener', 'plain_dns', 'effective_config', 'certificate', 'authorization']) assert.equal(await T(page, `dot-row-${k}`).getAttribute('data-ok'), 'yes', k)
    await ctl({ dot_listening: false })
    await T(page, 'dot-check').click()
    await T(page, 'dot-problems').waitFor()
    assert.equal(await T(page, 'dot-row-listener').getAttribute('data-ok'), 'no')
    assert.match(await text(page, 'dot-problems'), /nothing listens/)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('the DoT upstream: the preview shows the fingerprint and the loopback proof, approval writes only the list, and DoT cannot be switched off until the upstream is withdrawn', async () => {
  const id = await fresh('dotenabled')
  const { ctx, page, errors } = await open(id)
  try {
    await page.getByTestId('up-transport').selectOption('dot')
    assert.equal(await T(page, 'up-port').count(), 0, 'DoT has one fixed port')
    assert.match(await text(page, 'up-dot-note'), new RegExp(ENTRY))
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    assert.match(await text(page, 'up-dot-fp'), /^ab:ab/)
    assert.equal(await text(page, 'up-dot-name'), NAME)
    assert.equal(await text(page, 'up-dot-addrs'), '127.0.0.1')
    assert.ok((await text(page, 'up-preview-box')).includes(ENTRY))
    assert.equal((await writes()).length, 0, 'a preview writes nothing')
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-op-state"]')?.textContent.includes('Applied and read back'))
    assert.deepEqual(await current(page), [...OPERATOR, ENTRY])
    await T(page, 'up-transport-dot').waitFor()
    const w = await writes()
    assert.equal(w.length, 1)
    assert.deepEqual(Object.keys(w[0][1]), ['upstream_dns'])
    const tested = (await world()).log.filter((e) => e[0] === 'test')
    assert.deepEqual(tested.at(-1)[1], [ENTRY])
    // DoT cannot be switched off while AdGuard Home uses it
    await page.getByTestId('dot-integrated').waitFor()
    assert.equal(await T(page, 'dot-disable').isDisabled(), true)
    const refused = await api('PUT', `/servers/${id}/unbound/dot`, { enabled: false })
    assert.equal(refused.status, 409)
    assert.match(refused.json.detail, /still uses/)
    // the coordinated withdrawal: restore the upstream with an approved preview, then switch DoT off
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelectorAll('[data-testid="up-current"] li').length === 2)
    assert.deepEqual(await current(page), OPERATOR)
    await page.waitForFunction(() => !document.querySelector('[data-testid="dot-integrated"]'))
    assert.equal(await T(page, 'dot-disable').isDisabled(), false)
    await T(page, 'dot-disable').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="dot-state"]')?.textContent.includes('Off'))
    assert.equal((await api('GET', `/servers/${id}/unbound/dot`)).json.desired.enabled, false)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('refused: a listener that is down, a name that does not lead to loopback and a short-lived certificate each stop the preview, and nothing is written', async () => {
  const id = await fresh('dotenabled')
  const { ctx, page, errors } = await open(id)
  try {
    await page.getByTestId('up-transport').selectOption('dot')
    for (const [patch, re] of [[{ dot_listening: false }, /handshake|listens/], [{ dot_listening: true, dot_addrs: ['203.0.113.7'] }, /loopback/], [{ dot_addrs: ['127.0.0.1'], dot_days: 0 }, /less than one hour|expired/]]) {
      await ctl(patch)
      await T(page, 'up-preview').click()
      await page.waitForFunction((src) => new RegExp(src).test(document.querySelector('[data-testid="up-error"]')?.textContent || ''), re.source)
      assert.match(await text(page, 'up-error'), re)
      assert.equal(await T(page, 'up-preview-box').count(), 0)
    }
    assert.equal((await writes()).length, 0)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('Dutch: the card and the transport choice are translated', async () => {
  const id = await fresh('dotenabled')
  const { ctx, page } = await open(id, { lang: 'nl' })
  try {
    assert.match(await page.getByTestId('dot-root').innerText(), /Lokale DNS-over-TLS-luisteraar/)
    assert.match(await page.getByTestId('dot-root').innerText(), /Nu controleren/)
    assert.match(await page.getByTestId('up-root').innerText(), /DNS-over-TLS \(geverifieerd certificaat en naam\)/)
  } finally { await ctx.close() }
})

// ---- R6.4.4: AdGuard Home's trust in the private CA
test('trust: the upstream is refused without it; a preview changes nothing; the restart needs its own approval; the result is shown', async () => {
  const id = await fresh('dotenabled')
  await ctl({ dot_trust: false })
  const { ctx, page, errors } = await open(id)
  const calls = async () => (await world()).dot_log.filter((e) => e[0] === 'trust')
  try {
    await T(page, 'dot-check').click()
    await page.waitForFunction(() => /does not trust it yet/.test(document.querySelector('[data-testid="dot-trust-state"]')?.textContent || ''))
    await page.getByTestId('up-transport').selectOption('dot')
    await T(page, 'up-preview').click()
    await page.waitForFunction(() => /does not trust the private DoT CA/.test(document.querySelector('[data-testid="up-error"]')?.textContent || ''))
    await T(page, 'dot-trust-install').click()
    await T(page, 'dot-trust-plan').waitFor()
    assert.match(await text(page, 'dot-trust-plan'), /restarts once[\s\S]*20-adguard-admin-dot-trust\.conf/)
    assert.equal((await calls()).length, 0, 'a preview changes nothing')
    assert.equal(await T(page, 'dot-trust-apply').isDisabled(), true, 'the restart is not approved yet')
    await T(page, 'dot-trust-approve').check()
    await T(page, 'dot-trust-apply').click()
    await page.waitForFunction(() => /AdGuard Home trusts it/.test(document.querySelector('[data-testid="dot-trust-state"]')?.textContent || ''))
    assert.match(await text(page, 'dot-trust-result'), /plain DNS works/)
    assert.deepEqual((await calls()).map((e) => e[1].action), ['install'])
    assert.equal((await writes()).length, 0, 'AdGuard Home\'s settings are not touched')
    // a change that fails on the host is shown as undone
    await ctl({ dot_trust_answer: 'rolled_back' })
    await T(page, 'dot-trust-remove').click()
    await T(page, 'dot-trust-approve').check()
    await T(page, 'dot-trust-apply').click()
    await page.waitForFunction(() => /was undone/.test(document.querySelector('[data-testid="dot-trust-result"]')?.textContent || ''))
    assert.match(await text(page, 'dot-trust-state'), /trusts it/)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('names: a suggestion under the private namespace, another namespace is refused, and Dutch', async () => {
  const id = await fresh('dot')
  const { ctx, page } = await open(id)
  try {
    await T(page, 'dot-suggest').click()
    const v = await T(page, 'dot-name').inputValue()
    assert.match(v, /^[a-z0-9-]+\.unbound\.fournine\.ltd$/)
    await T(page, 'dot-name').fill('unbound.example.net')
    await T(page, 'dot-enable').click()
    await page.waitForFunction(() => /directly below unbound\.fournine\.ltd/.test(document.querySelector('[data-testid="dot-error"]')?.textContent || ''))
    await T(page, 'dot-name').fill(v)
    await T(page, 'dot-enable').click()
    await page.waitForFunction(() => !document.querySelector('[data-testid="dot-state"]')?.textContent.includes('Off'))
  } finally { await ctx.close() }
  const nl = await open(id, { lang: 'nl' })
  try {
    await nl.page.getByTestId('dot-trust').waitFor()
    assert.match(await nl.page.getByTestId('dot-trust').innerText(), /Eigen certificaatautoriteit/)
  } finally { await nl.ctx.close() }
})
