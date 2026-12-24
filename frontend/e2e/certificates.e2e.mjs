// R6.4.2 browser acceptance: the Certificate Manager. The interface and the backend are the real code; every certificate and key is
// SYNTHETIC (seed_certificates.py, names under the reserved .invalid TLD). Nothing is delivered to a host in this release, and the
// page must never show a private key.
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
let browser, token, seedData, source

async function api(method, p, body, tok = token) {
  const r = await fetch(`${BASE}/api${p}`, { method, headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const t = await r.text()
  return { status: r.status, json: t ? JSON.parse(t) : null }
}
const push = (b, tok = source.token) => fetch(`${BASE}/api/certificates/import/${source.id}`, { method: 'POST', headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json' }, body: JSON.stringify(b) })
const keyCanary = (b) => b.privkey_pem.split('\n').filter((l) => l && !l.startsWith('-----'))[0]
const T = (page, id) => page.getByTestId(id)

async function open(tok = token, lang = 'en') {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1100 } })
  await ctx.addInitScript(([t, l]) => { localStorage.setItem('token', t); localStorage.setItem('lang', l) }, [tok, lang])
  const page = await ctx.newPage()
  const errors = []
  const bodies = []
  page.on('pageerror', (e) => errors.push(String(e)))
  page.on('response', async (r) => { if (r.url().includes('/api/')) { try { bodies.push(await r.text()) } catch { /* redirects */ } } })
  await page.goto(`${BASE}/certificates`)
  await T(page, 'cert-root').waitFor()
  return { ctx, page, errors, bodies }
}

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })
  assert.equal(r.status, 200)
  token = (await r.json()).access_token
  seedData = JSON.parse(execFileSync(PY, [path.join(HERE, 'seed_certificates.py')], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim())
  const s = await api('POST', '/certificates/sources', { name: `e2e-${seedData.stamp}`, ip_allow: ['127.0.0.1/32', '::1/128'], name_allow: seedData.names, trust_anchors_pem: seedData.root })
  assert.equal(s.status, 201, JSON.stringify(s.json))
  source = s.json
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close() })

test('the page says delivery is not enabled and an empty inventory invites an import', async () => {
  const { ctx, page, errors } = await open()
  try {
    assert.match(await T(page, 'delivery-notice').innerText(), /not enabled in this release/i)
    assert.equal(await T(page, 'cert-row').count(), 0)
    assert.equal(await T(page, 'source-row').count(), 1)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('an imported certificate appears with its expiry and fingerprint, and no private key reaches the page or the network', async () => {
  const r = await push(seedData.first)
  assert.equal(r.status, 200)
  const { ctx, page, errors, bodies } = await open()
  try {
    await T(page, 'cert-row').waitFor()
    assert.match(await T(page, 'cert-status').innerText(), /Valid/)
    await T(page, 'cert-open').click()
    await T(page, 'generation-row').first().waitFor()
    const html = await page.content()
    assert.ok(!html.includes('PRIVATE KEY') && !html.includes(keyCanary(seedData.first)), 'the key is not in the page')
    assert.ok(!bodies.join('\n').includes(keyCanary(seedData.first)) && !bodies.join('\n').includes('PRIVATE KEY'), 'the key is in no API response')
    assert.equal(await T(page, 'generation-row').count(), 1)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('a new import source shows its token once and never again', async () => {
  const { ctx, page } = await open()
  try {
    await T(page, 'source-add').click()
    await T(page, 'source-name').fill('second-source')
    await T(page, 'source-ip').fill('203.0.113.7/32')
    await T(page, 'source-names').fill('*.e2e.invalid e2e.invalid')
    await T(page, 'source-create').click()
    await T(page, 'token-box').waitFor()
    const token1 = (await T(page, 'token-box').locator('.mono').innerText()).trim()
    assert.ok(token1.length >= 40)
    await page.reload()
    await T(page, 'cert-root').waitFor()
    assert.equal(await T(page, 'token-box').count(), 0)
    assert.ok(!(await page.content()).includes(token1), 'the token is gone after a reload')
    const list = (await api('GET', '/certificates/sources')).json
    assert.ok(!JSON.stringify(list).includes(token1))
    assert.equal(list.length, 2)
  } finally { await ctx.close() }
})

test('authorising a host is explicit; a director host is not offered and is explained; nothing is delivered', async () => {
  const { ctx, page, errors } = await open()
  try {
    await T(page, 'cert-open').click()
    await T(page, 'assign-select').waitFor()
    const options = await T(page, 'assign-select').locator('option').allInnerTexts()
    assert.ok(options.some((o) => o === seedData.ok_name), 'the backend can be chosen')
    assert.ok(!options.some((o) => o === seedData.director_name), 'the director host is not offered')
    assert.match(await T(page, 'assign-refused').innerText(), /IPVS director/)
    assert.equal(await T(page, 'assign-submit').isDisabled(), true, 'nothing is chosen by default')
    assert.equal(await T(page, 'assign-row').count(), 0, 'no host is authorised by default')
    await T(page, 'assign-select').selectOption({ label: seedData.ok_name })
    await T(page, 'assign-submit').click()
    await T(page, 'assign-row').waitFor()
    assert.match(await T(page, 'assign-row').innerText(), /Not enabled in this release/)
    const detail = (await api('GET', `/certificates`)).json.certificates[0]
    assert.equal(detail.assignments_active, 1)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('a renewal adds a generation; a stale push is refused; rollback needs the typed fingerprint', async () => {
  assert.equal((await push(seedData.second)).status, 200)
  const stale = await push(seedData.first)
  assert.equal((await stale.json()).outcome, 'duplicate', 'the old one is known and never becomes current again')
  const { ctx, page, errors } = await open()
  try {
    await T(page, 'cert-open').click()
    await T(page, 'generation-row').nth(1).waitFor()
    assert.equal(await T(page, 'generation-row').count(), 2)
    await T(page, 'rollback-open').click()
    await T(page, 'rollback-input').waitFor()
    assert.equal(await T(page, 'rollback-submit').isDisabled(), true)
    await T(page, 'rollback-input').fill('0'.repeat(64))
    assert.equal(await T(page, 'rollback-submit').isDisabled(), true, 'the wrong fingerprint does not enable it')
    const cert = (await api('GET', '/certificates')).json.certificates[0]
    const old = (await api('GET', `/certificates/${cert.id}`)).json.generations.find((g) => g.number === 1)
    await T(page, 'rollback-input').fill(old.leaf_fingerprint)
    await T(page, 'rollback-submit').click()
    await page.waitForFunction(() => [...document.querySelectorAll('[data-testid="generation-row"]')].some((r) => /withdrawn|ingetrokken/.test(r.textContent)))
    assert.equal((await api('GET', `/certificates/${cert.id}`)).json.current.number, 1)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('a viewer can read the inventory but has no controls to change it, and the server refuses them', async () => {
  const name = `e2e-viewer-${Date.now()}`
  assert.equal((await api('POST', '/users', { username: name, password: 'uitest-Passw0rd-456', role: 'viewer' })).status, 201)
  const login = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: name, password: 'uitest-Passw0rd-456' }) })
  const low = (await login.json()).access_token
  assert.equal((await api('POST', '/certificates/sources', { name: 'x', ip_allow: ['10.0.0.1/32'], name_allow: ['a.e2e.invalid'] }, low)).status, 403)
  const { ctx, page } = await open(low)
  try {
    await T(page, 'cert-row').waitFor()
    assert.equal(await T(page, 'source-add').count(), 0)
    assert.equal(await T(page, 'source-rotate').count(), 0)
    await T(page, 'cert-open').click()
    await T(page, 'generation-row').first().waitFor()
    assert.equal(await T(page, 'assign-select').count(), 0)
    assert.equal(await T(page, 'rollback-open').count(), 0)
  } finally { await ctx.close() }
})

test('the page works in Dutch', async () => {
  const { ctx, page, errors } = await open(token, 'nl')
  try {
    assert.match(await page.locator('h1').first().innerText(), /Certificaten/)
    assert.match(await T(page, 'delivery-notice').innerText(), /niet ingeschakeld/i)
    await T(page, 'cert-open').click()
    await T(page, 'generation-row').first().waitFor()
    const body = await page.locator('body').innerText()
    assert.match(body, /Geautoriseerde hosts/)
    assert.match(body, /Generaties/)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('R6.4.5: the importer column shows what the importer itself reported, and explains a failure', async () => {
  const report = (b) => fetch(`${BASE}/api/certificates/import/${source.id}/report`, { method: 'POST', headers: { authorization: `Bearer ${source.token}`, 'content-type': 'application/json' }, body: JSON.stringify(b) })
  const cell = (page) => page.getByTestId('source-row').filter({ hasText: `e2e-${seedData.stamp}` }).getByTestId('source-importer')
  let { ctx, page, errors } = await open()
  try { assert.match(await cell(page).innerText(), /Not reported yet/) } finally { await ctx.close() }
  assert.equal((await report({ state: 'unchanged', ok: true, failures: 0, interval_seconds: 900, version: 'e2e' })).status, 200);
  ({ ctx, page, errors } = await open())
  try { assert.match(await cell(page).innerText(), /^Works/) } finally { await ctx.close() }
  assert.equal((await report({ state: 'pair_mismatch', ok: false, failures: 3, interval_seconds: 900 })).status, 200);
  ({ ctx, page, errors } = await open())
  try {
    assert.match(await cell(page).innerText(), /Keeps failing[\s\S]*does not belong to the certificate/)
    assert.match(await cell(page).locator('.badge').getAttribute('class'), /error/)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
  ({ ctx, page } = await open(token, 'nl'))
  try { assert.match(await cell(page).innerText(), /Mislukt steeds|privésleutel/) } finally { await ctx.close() }
})
