// R6.3 C2 browser acceptance: optional Unbound installation. The agent and every installation state are SYNTHETIC (written to the
// throwaway database by e2e/seed_unbound_install.py); the router, the interface and the backend are the real code. The backend's
// reachability to the fake agent is deliberately absent, so a click on "Approve" exercises the real approval handshake and nothing
// more. Screenshots written under E2E_SHOTS are labelled synthetic.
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
  return Number(execFileSync(PY, [path.join(HERE, 'seed_unbound_install.py'), String(zone.id), JSON.stringify(patch)], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim())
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
// R6.3 C4 (modified historical test): installation and adoption now live in the Management section
const url = (id) => `/servers/${id}?tab=resolver&section=management`

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })
  assert.equal(r.status, 200)
  token = (await r.json()).access_token
  zone = (await api('POST', '/zones', { name: `C2 unbound ${Date.now()}`, slug: `c2-${Date.now()}` })).json
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close() })

test('default: a fresh host is offered an installation, nothing is requested, and nothing is approved', async () => {
  const id = seed({ name: 'fresh-offer', variant: 'fresh' })
  for (const mode of [{}, { dark: true }, { mobile: true }, { mobile: true, dark: true }]) {
    const { ctx, page, errors } = await open(url(id), mode)
    try {
      await page.getByTestId('ui-offer').waitFor()
      await page.getByTestId('ui-prereq').waitFor()
      assert.match(await page.getByTestId('ui-offer').innerText(), /Off by default/)
      assert.equal(await page.getByTestId('ui-plan').count(), 0)
      assert.equal(await page.getByTestId('ui-approve').count(), 0)
      assert.deepEqual(errors, [])
      await shot(page, `install-offer-${mode.dark ? 'dark' : 'light'}-${mode.mobile ? 'mobile' : 'desktop'}`)
    } finally { await ctx.close() }
  }
  assert.equal((await api('GET', `/servers/${id}/unbound/install`)).json.enabled, false)
})

test('refusals: an existing Unbound, a load balancer, an older agent', async () => {
  const existing = seed({ name: 'has-unbound', variant: 'existing' })
  let s = await open(url(existing))
  try { await s.page.getByTestId('ui-existing').waitFor(); assert.equal(await s.page.getByTestId('ui-request').count(), 0); await shot(s.page, 'install-existing-refused') } finally { await s.ctx.close() }
  const lb = seed({ name: 'a-balancer', variant: 'load_balancer' })
  s = await open(url(lb))
  try { await s.page.getByTestId('ui-refusal').waitFor(); assert.match(await s.page.getByTestId('ui-refusal').innerText(), /load balancer/i); assert.equal(await s.page.getByTestId('ui-request').count(), 0) } finally { await s.ctx.close() }
  assert.equal((await api('PUT', `/servers/${lb}/unbound/install`, {})).status, 409)
  const old = seed({ name: 'old-agent', variant: 'old_agent' })
  s = await open(url(old))
  try { await s.page.getByTestId('ui-cap').waitFor(); assert.match(await s.page.getByTestId('ui-cap').innerText(), /update the agent/i); assert.equal(await s.page.getByTestId('ui-request').isDisabled(), true) } finally { await s.ctx.close() }
})

test('the plan is shown with concrete numbers and approval is bound to it', async () => {
  const id = seed({ name: 'to-approve', variant: 'awaiting' })
  const { ctx, page, errors } = await open(url(id))
  try {
    await page.getByTestId('ui-plan').waitFor()
    const text = await page.getByTestId('ui-plan').innerText()
    assert.match(text, /128 MiB/); assert.match(text, /256 MiB/); assert.match(text, /5335/); assert.match(text, /dbef1691e51b/)
    assert.equal(await page.getByTestId('ui-progress').count(), 0, 'no progress is shown before approval')
    await shot(page, 'install-plan-awaiting-approval')
    await page.getByTestId('ui-approve').click()
    await page.getByTestId('ui-approved').waitFor()
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
  const v = (await api('GET', `/servers/${id}/unbound/install`)).json
  assert.equal(v.approval.plan_hash, 'dbef1691e51b7c9d252e78784a2da60626c35dfcb7bf201de71034194f12ca58')
  assert.equal(v.managed, false, 'approval and an unreachable agent never make the server managed')
  assert.equal((await api('POST', `/servers/${id}/unbound/install/approve`, { plan_hash: '0'.repeat(64) })).status, 409)
})

test('progress, not verified, failed and ready each say only what is established', async () => {
  const cases = [
    ['installing', /Installing/, null],
    ['not_verified', /not verified/i, null],
    ['failed', /Failed/, 'ui-retry'],
    ['ready', /Ready/, null],
  ]
  for (const [variant, re, button] of cases) {
    const id = seed({ name: `v-${variant}`, variant })
    for (const mode of [{}, { dark: true, mobile: true }]) {
      const { ctx, page, errors } = await open(url(id), mode)
      try {
        await page.getByTestId('ui-phase').waitFor()
        assert.match(await page.getByTestId('ui-phase').innerText(), re)
        if (button) await page.getByTestId(button).waitFor()
        if (variant === 'installing') {
          assert.equal(await page.locator('[data-testid="ui-step-unpacked"]').getAttribute('data-state'), 'done')
          assert.equal(await page.locator('[data-testid="ui-step-deps_configured"]').getAttribute('data-state'), 'current')
          assert.equal(await page.getByTestId('ui-facts').count(), 0, 'no verification is claimed before the agent reports one')
        }
        if (variant === 'not_verified') {
          assert.doesNotMatch(await page.getByTestId('ui-phase').innerText(), /^Ready/)
          assert.match(await page.getByTestId('ui-fact-resolution').innerText(), /Failed/)
          assert.match(await page.getByTestId('ui-fact-package').innerText(), /Passed/)
        }
        if (variant === 'ready') {
          assert.match(await page.getByTestId('ub-state').innerText(), /Managed by AdGuard Admin/)
          assert.equal(await page.getByTestId('ui-facts').locator('li').count(), 6)
          assert.equal(await page.getByTestId('ui-facts').getByText('Failed').count(), 0)
        }
        assert.deepEqual(errors, [])
        await shot(page, `install-${variant}-${mode.dark ? 'dark-mobile' : 'light-desktop'}`)
      } finally { await ctx.close() }
    }
  }
})

test('Active operations on the Overview show the installation without inventing progress', async () => {
  seed({ name: 'op-installing', variant: 'installing' })
  const { ctx, page, errors } = await open('/')
  try {
    await page.getByTestId('active-operations').waitFor()
    const li = page.locator('[data-testid^="op-unbound_install-"]').first()
    await li.waitFor()
    assert.match(await li.innerText(), /Unbound installation/)
    assert.match(await li.innerText(), /of 7 stages complete/)
    assert.deepEqual(errors, [])
    await shot(page, 'install-active-operations')
  } finally { await ctx.close() }
})

test('Dutch rendering', async () => {
  const id = seed({ name: 'nl-awaiting', variant: 'awaiting' })
  const { ctx, page, errors } = await open(url(id), { lang: 'nl' })
  try {
    await page.getByTestId('ui-plan').waitFor()
    assert.match(await page.getByTestId('ui-root').innerText(), /Goedkeuren en installeren/)
    assert.doesNotMatch(await page.getByTestId('ui-root').innerText(), /Approve and install/)
    assert.deepEqual(errors, [])
    await shot(page, 'install-nl-desktop')
  } finally { await ctx.close() }
})

test('provisioning: the Unbound option is off by default, hidden for balancers, and carried on the token', async () => {
  const { ctx, page, errors } = await open('/provision')
  try {
    await page.getByRole('button', { name: /Provision new host/ }).click()
    const box = page.getByTestId('prov-unbound-on')
    await box.waitFor()
    assert.equal(await box.isChecked(), false, 'off by default')
    await page.locator('#role-dnsdist').check()
    assert.equal(await page.getByTestId('prov-unbound').count(), 0, 'never offered with a load balancer role')
    await page.locator('#role-dnsdist').uncheck()
    await page.getByTestId('prov-unbound-on').check()
    await page.getByTestId('prov-ub-threads').fill('1')
    await shot(page, 'install-provisioning-form')
    await page.getByPlaceholder('dns-a').fill('prov-unbound-host')
    await page.getByRole('button', { name: /Generate command/ }).click()
    await page.getByText(/Run this on the new host/).waitFor()
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
  const tokens = (await api('GET', '/provision/tokens')).json
  const t = tokens.find((x) => x.name === 'prov-unbound-host')
  assert.deepEqual(t.unbound, { enabled: true, settings: { threads: 1, ipv6: 'auto' } })
  assert.equal((await api('POST', '/provision/tokens', { name: 'plain-host', roles: ['adguard'] })).json.unbound, null)
})
