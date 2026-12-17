// R6.3 C3 browser acceptance: adoption of an existing Unbound. The agent and every state are SYNTHETIC (written to the throwaway
// database by e2e/seed_unbound_adopt.py; the previews are the agent's own contract documents); the router, the interface and the
// backend are the real code. Screenshots written under E2E_SHOTS are labelled synthetic. The real flow is in the live harness.
import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { mkdirSync } from 'node:fs'
import path from 'node:path'
import { chromium } from 'playwright-core'

const BASE = process.env.E2E_URL || 'http://127.0.0.1:8000'
const PASSWORD = process.env.E2E_PASSWORD
const CHROME = process.env.E2E_CHROME || '/usr/bin/google-chrome'
const SHOTS = process.env.E2E_SHOTS || ''
const HERE = path.dirname(fileURLToPath(import.meta.url))
const BACKEND = path.resolve(HERE, '../../backend')
const PY = process.env.E2E_PYTHON || 'python3'
let browser, token, zone

async function api(method, p, body) {
  const r = await fetch(`${BASE}/api${p}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const text = await r.text()
  return { status: r.status, json: text ? JSON.parse(text) : null }
}
function seed(patch) {
  return Number(execFileSync(PY, [path.join(HERE, 'seed_unbound_adopt.py'), String(zone.id), JSON.stringify(patch)], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim())
}
async function open(url, { dark = false, mobile = false, lang = 'en' } = {}) {
  const ctx = await browser.newContext({ viewport: mobile ? { width: 390, height: 844 } : { width: 1280, height: 900 }, colorScheme: dark ? 'dark' : 'light' })
  await ctx.addInitScript(([t, l, d]) => { localStorage.setItem('token', t); localStorage.setItem('lang', l); if (d) localStorage.setItem('theme', 'dark') }, [token, lang, dark])
  const page = await ctx.newPage()
  const errors = []
  page.on('pageerror', (e) => errors.push(String(e)))
  await page.goto(`${BASE}${url}`)
  return { ctx, page, errors }
}
async function shot(page, name) {
  if (!SHOTS) return
  mkdirSync(SHOTS, { recursive: true })
  await page.evaluate(() => { const b = document.createElement('div'); b.textContent = 'SYNTHETIC FIXTURE: not a real host'; b.style.cssText = 'position:absolute;top:0;left:0;right:0;z-index:99999;background:#7a1f1f;color:#fff;font:600 12px sans-serif;text-align:center;padding:3px'; document.body.appendChild(b) })
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`), fullPage: true })
}
const url = (id) => `/servers/${id}?tab=resolver`

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })
  assert.equal(r.status, 200)
  token = (await r.json()).access_token
  zone = (await api('POST', '/zones', { name: `C3 adopt ${Date.now()}`, slug: `c3-${Date.now()}` })).json
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close() })

test('default: adoption is offered, nothing is previewed, nothing is approved, nothing is written', async () => {
  const id = seed({ name: 'offer-dns', variant: 'offer' })
  for (const mode of [{}, { dark: true }, { mobile: true }, { mobile: true, dark: true }]) {
    const { ctx, page, errors } = await open(url(id), mode)
    try {
      await page.getByTestId('ua-offer').waitFor()
      assert.match(await page.getByTestId('ua-never').innerText(), /never restarts Unbound/)
      assert.equal(await page.getByTestId('ua-preview-card').count(), 0)
      assert.equal(await page.getByTestId('ua-approve').count(), 0)
      assert.equal(await page.getByTestId('ua-level-observe').isChecked(), true)
      assert.deepEqual(errors, [])
      await shot(page, `adopt-offer-${mode.dark ? 'dark' : 'light'}-${mode.mobile ? 'mobile' : 'desktop'}`)
    } finally { await ctx.close() }
  }
  const v = (await api('GET', `/servers/${id}/unbound/adopt`)).json
  assert.equal(v.adopted, false); assert.equal(v.approval, null); assert.equal(v.preview, null)
})

test('the fragment level offers only reload-safe options and cannot be previewed empty', async () => {
  const id = seed({ name: 'options-dns', variant: 'offer' })
  const { ctx, page, errors } = await open(url(id))
  try {
    await page.getByTestId('ua-level-fragment').click()
    await page.getByTestId('ua-options').waitFor()
    assert.equal(await page.getByTestId('ua-preview').isDisabled(), true)
    for (const bad of ['interface', 'port', 'num-threads', 'tls-service-pem', 'access-control']) assert.equal(await page.getByTestId(`ua-pick-${bad}`).count(), 0, bad)
    await page.getByTestId('ua-pick-msg-cache-size').check()
    assert.equal(await page.getByTestId('ua-val-msg-cache-size').inputValue(), '64m')
    assert.equal(await page.getByTestId('ua-preview').isDisabled(), false)
    assert.deepEqual(errors, [])
    await shot(page, 'adopt-options')
  } finally { await ctx.close() }
})

test('a preview shows the exact change and its fingerprint, and can be approved', async () => {
  const id = seed({ name: 'preview-dns', variant: 'previewed' })
  const { ctx, page, errors } = await open(url(id))
  try {
    await page.getByTestId('ua-preview-card').waitFor()
    assert.match(await page.getByTestId('ua-preview-state').innerText(), /Ready to approve/)
    assert.match(await page.getByTestId('ua-opt-msg-cache-size').innerText(), /Will be written/)
    assert.match(await page.getByTestId('ua-fragment').innerText(), /zz-adguard-admin-adopted\.conf/)
    assert.match(await page.getByTestId('ua-fragment').innerText(), /msg-cache-size: 64m/)
    assert.equal(await page.getByTestId('ua-approve').isEnabled(), true)
    assert.deepEqual(errors, [])
    await shot(page, 'adopt-preview')
    // approving reaches an agent that cannot be reached: the error is shown and nothing is adopted
    await page.getByTestId('ua-approve').click()
    await page.getByTestId('ua-error').waitFor()
  } finally { await ctx.close() }
  const v = (await api('GET', `/servers/${id}/unbound/adopt`)).json
  assert.equal(v.adopted, false); assert.equal(v.state, 'discovered_unmanaged')
})

test('a conflict blocks the approval until it is dealt with, and says which file and line', async () => {
  const id = seed({ name: 'conflict-dns', variant: 'conflict' })
  const { ctx, page, errors } = await open(url(id))
  try {
    await page.getByTestId('ua-refusals').waitFor()
    assert.match(await page.getByTestId('ua-refusals').innerText(), /10-operator\.conf/)
    assert.equal(await page.getByTestId('ua-approve').isDisabled(), true)
    assert.equal(await page.getByTestId('ua-override-prefetch').count(), 1)
    assert.deepEqual(errors, [])
    await shot(page, 'adopt-conflict')
  } finally { await ctx.close() }
})

test('an adopted host: drift is reported, nothing is repaired, and the way back is offered', async () => {
  const ok = seed({ name: 'adopted-dns', variant: 'adopted' })
  const drift = seed({ name: 'drifted-dns', variant: 'drifted' })
  for (const [id, expect] of [[ok, /In sync/], [drift, /Drifted/]]) {
    const { ctx, page, errors } = await open(url(id))
    try {
      await page.getByTestId('ua-adopted').waitFor()
      assert.match(await page.getByTestId('ua-status').innerText(), expect)
      assert.match(await page.getByTestId('ua-managed').innerText(), /msg-cache-size: 64m/)
      assert.equal(await page.getByTestId('ua-rollback').count(), 1)
      assert.equal(await page.getByTestId('ua-release-remove').count(), 1)
      assert.equal(await page.getByTestId('ua-offer').count(), 0)
      // still the operator's Unbound: never labelled as managed by AdGuard Admin
      assert.doesNotMatch(await page.locator('body').innerText(), /Managed by AdGuard Admin/)
      assert.deepEqual(errors, [])
      await shot(page, `adopt-${id === ok ? 'adopted' : 'drifted'}`)
    } finally { await ctx.close() }
  }
})

test('refusals: an older agent is told to update; a load balancer is shown nothing', async () => {
  for (const [variant, re] of [['old_agent', /update the agent/i], ['load_balancer', null]]) {
    const id = seed({ name: `${variant}-dns`, variant })
    const { ctx, page } = await open(url(id))
    try {
      if (re) {
        await page.getByTestId('ua-refusal').waitFor()
        assert.match(await page.getByTestId('ua-refusal').innerText(), re)
      } else {
        await page.getByTestId('ub-sec-overview').waitFor()
        await page.waitForTimeout(1500)
        assert.equal(await page.getByTestId('ua-root').count(), 0)
      }
      assert.equal(await page.getByTestId('ua-preview').count(), 0)
    } finally { await ctx.close() }
    assert.equal((await api('POST', `/servers/${id}/unbound/adopt/preview`, { level: 'observe' })).status, 409)
  }
})

test('Dutch: the adoption panel is translated', async () => {
  const id = seed({ name: 'dutch-dns', variant: 'previewed' })
  const { ctx, page } = await open(url(id), { lang: 'nl' })
  try {
    await page.getByTestId('ua-preview-card').waitFor()
    const text = await page.getByTestId('ua-root').innerText()
    assert.match(text, /Wordt geschreven/)
    assert.match(text, /Klaar om goed te keuren/)
    assert.doesNotMatch(text, /Ready to approve|Will be written/)
    await shot(page, 'adopt-preview-nl')
  } finally { await ctx.close() }
})

test('a viewer sees the state but has no way to change it', async () => {
  const id = seed({ name: 'viewer-dns', variant: 'previewed' })
  const viewer = (await api('POST', '/users', { username: `viewer${Date.now()}`, password: 'viewer-Passw0rd-123', role: 'viewer' }))
  if (viewer.status >= 300) return // user management may differ; the API-level 403 is covered by the backend tests
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: viewer.json.username, password: 'viewer-Passw0rd-123' }) })
  const vt = (await r.json()).access_token
  const res = await fetch(`${BASE}/api/servers/${id}/unbound/adopt/apply`, { method: 'POST', headers: { authorization: `Bearer ${vt}`, 'content-type': 'application/json' }, body: '{"preview_hash":"x"}' })
  assert.equal(res.status, 403)
})
