// R6.3 C1 browser acceptance: the read-only Resolver (Unbound) tab. The agent and its observation are SYNTHETIC
// (written to the throwaway database by e2e/seed_unbound.py from the Ubuntu 26.04 contract sample); the router, the
// interface and the backend are the real code. Screenshots written under E2E_SHOTS are labelled synthetic.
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
  return Number(execFileSync(PY, [path.join(HERE, 'seed_unbound.py'), String(zone.id), JSON.stringify(patch)], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim())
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
  await page.evaluate(() => { const b = document.createElement('div'); b.textContent = 'SYNTHETIC FIXTURE: not a real host'; b.style.cssText = 'position:absolute;top:0;left:0;right:0;z-index:99999;background:#7a1f1f;color:#fff;font:600 12px sans-serif;padding:4px 8px;text-align:center'; document.body.appendChild(b) })
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`), fullPage: true })
}

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })
  assert.equal(r.status, 200)
  token = (await r.json()).access_token
  zone = (await api('POST', '/zones', { name: `C1 unbound ${Date.now()}`, slug: `c1-${Date.now()}` })).json
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close() })

const FORBIDDEN = /\b(adopt|install|apply|restart|reload|enable management)\b/i

test('discovered, unmanaged host: six separate statements, no management controls', async () => {
  const id = seed({ name: 'TEST-DNS-ref' })
  for (const mode of [{}, { dark: true }, { mobile: true }, { mobile: true, dark: true }]) {
    const { ctx, page, errors } = await open(`/servers/${id}?tab=resolver`, mode)
    try {
      await page.getByTestId('ub-state').waitFor()
      assert.match(await page.getByTestId('ub-state').innerText(), /Discovered/)
      assert.match(await page.getByTestId('ub-state').innerText(), /unmanaged/i)
      assert.equal(await page.getByTestId('ub-checks').locator('li').count(), 6, 'six separate statements')
      await page.getByTestId('ub-readonly').waitFor()
      // R6.3 C4 also changed the wording to "Nothing is managed" (modified historical test). R6.3 C2 (modified historical test): the page is split into sections, so each fact is read in the section that holds it.
      await page.getByTestId('ub-sec-configuration').click()
      assert.match(await page.getByTestId('ub-os').innerText(), /26\.04/)
      assert.match(await page.getByTestId('ub-version').innerText(), /1\.24\.2/)
      assert.match(await page.getByTestId('ub-desired').innerText(), /Nothing is managed/)
      await page.getByTestId('ub-sec-dnssec').click()
      assert.match(await page.getByTestId('ub-cert-san').innerText(), /IP:127\.0\.0\.1/)
      await page.getByTestId('ub-sec-overview').click()
      await page.getByTestId('ub-checks').waitFor()
      const buttons = await page.getByTestId('ub-root').locator('button').allInnerTexts()
      for (const b of buttons) assert.doesNotMatch(b, FORBIDDEN, `unexpected control: ${b}`)
      assert.equal(await page.getByTestId('ub-root').getByText(/BEGIN (RSA |EC )?PRIVATE KEY/).count(), 0)
      assert.deepEqual(errors, [])
      await shot(page, `resolver-${mode.dark ? 'dark' : 'light'}-${mode.mobile ? 'mobile' : 'desktop'}`)
    } finally { await ctx.close() }
  }
})

test('Dutch rendering', async () => {
  const id = seed({ name: 'TEST-DNS-nl' })
  const { ctx, page, errors } = await open(`/servers/${id}?tab=resolver`, { lang: 'nl' })
  try {
    await page.getByTestId('ub-state').waitFor()
    assert.doesNotMatch(await page.getByTestId('ub-state').innerText(), /^Discovered/)
    assert.deepEqual(errors, [])
    await shot(page, 'resolver-nl-desktop')
  } finally { await ctx.close() }
})

test('not installed, unsupported, older agent, failed attempt, never observed', async () => {
  const cases = [
    [{ variant: 'not_installed' }, /not installed/i],
    [{ variant: 'unsupported' }, /unsupported/i],
    [{ capability: false, variant: 'none' }, /./],
  ]
  for (const [patch, re] of cases) {
    const id = seed({ name: `c-${Math.random().toString(36).slice(2, 7)}`, ...patch })
    const { ctx, page, errors } = await open(`/servers/${id}?tab=resolver`)
    try {
      await page.getByTestId('ub-root').waitFor()
      await page.waitForTimeout(400)
      assert.match(await page.getByTestId('ub-root').innerText(), re)
      if (patch.capability === false) await page.getByTestId('ub-capability').waitFor()
      assert.deepEqual(errors, [])
      if (patch.variant) await shot(page, `resolver-${patch.variant}`)
    } finally { await ctx.close() }
  }
  const failed = seed({ name: 'c-failed', variant: 'failed' })
  const { ctx, page } = await open(`/servers/${failed}?tab=resolver`)
  try {
    await page.getByTestId('ub-failed').waitFor()
    await page.getByTestId('ub-checks').waitFor()
    await shot(page, 'resolver-failed-attempt')
  } finally { await ctx.close() }
})

test('the backend offers no way to change anything, and discovery does not activate the role', async () => {
  const id = seed({ name: 'TEST-DNS-ro' })
  for (const m of ['PUT', 'PATCH', 'DELETE']) assert.ok([404, 405].includes((await api(m, `/servers/${id}/unbound`, {})).status))
  assert.ok([404, 405].includes((await api('POST', `/servers/${id}/unbound/adopt`, {})).status))
  const v = (await api('GET', `/servers/${id}/unbound`)).json
  assert.equal(v.config.managed, false)
  assert.equal(v.config.desired, null)
  assert.deepEqual(v.actions, { discover: true, adopt: false, install: false, apply: false, restart: false })
})
