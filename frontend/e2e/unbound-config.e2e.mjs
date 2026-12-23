// R6.3 C4 browser acceptance: the managed configuration of an Unbound. The agent and every state are SYNTHETIC (written to the throwaway
// database by e2e/seed_unbound_config.py; the document, previews and operations are the agent's own contract documents); the router, the
// interface and the backend are the real code. Screenshots written under E2E_SHOTS are labelled synthetic. The real flow against the real
// agent and a real Unbound is in the live harness.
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
  return Number(execFileSync(PY, [path.join(HERE, 'seed_unbound_config.py'), String(zone.id), JSON.stringify(patch)], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim())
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
const cfgUrl = (id) => `/servers/${id}?tab=resolver&section=configuration`
const mgmtUrl = (id) => `/servers/${id}?tab=resolver&section=management`
const MODES = [{}, { dark: true }, { mobile: true }, { mobile: true, dark: true }]
const label = (m) => `${m.dark ? 'dark' : 'light'}-${m.mobile ? 'mobile' : 'desktop'}`

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })
  assert.equal(r.status, 200)
  token = (await r.json()).access_token
  zone = (await api('POST', '/zones', { name: `C4 config ${Date.now()}`, slug: `c4-${Date.now()}` })).json
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close() })

test('an unmanaged or observe-only Unbound is read-only: nothing can be edited and the page says why', async () => {
  for (const variant of ['unmanaged', 'observed']) {
    const id = seed({ name: `${variant}-cfg`, variant })
    const { ctx, page, errors } = await open(cfgUrl(id))
    try {
      await page.getByTestId('cf-readonly').waitFor()
      assert.match(await page.getByTestId('cf-readonly').innerText(), /read-only/i)
      for (const t of ['cf-preview', 'cf-approve', 'cf-doc']) assert.equal(await page.getByTestId(t).count(), 0, t)
      assert.equal(await page.locator('[data-testid^="cf-edit-"]').count(), 0)
      assert.deepEqual(errors, [])
      if (variant === 'unmanaged') await shot(page, 'config-readonly')
    } finally { await ctx.close() }
    assert.equal((await api('POST', `/servers/${id}/unbound/config/preview`, { set: { prefetch: 'yes' } })).status, 409)
  }
})

test('an older agent is told to update, and nothing is offered', async () => {
  const id = seed({ name: 'old-cfg', variant: 'old_agent' })
  const { ctx, page } = await open(cfgUrl(id))
  try {
    await page.getByTestId('cf-readonly').waitFor()
    assert.match(await page.getByTestId('cf-readonly').innerText(), /update the agent/i)
  } finally { await ctx.close() }
})

test('the header states ownership, service, configuration sync, agent and observation age as separate facts', async () => {
  const id = seed({ name: 'facts-cfg', variant: 'adopted' })
  const { ctx, page, errors } = await open(cfgUrl(id))
  try {
    await page.getByTestId('ub-facts').waitFor()
    for (const k of ['health', 'ownership', 'sync', 'agent', 'observed']) assert.equal(await page.getByTestId(`ub-fact-${k}`).count(), 1, k)
    await page.getByTestId('ub-state').waitFor()     // drawn once the host's data has arrived; the facts list is there before it
    assert.match(await page.getByTestId('ub-fact-ownership').innerText(), /Adopted: one fragment/)
    await page.getByTestId('cf-doc').waitFor()
    await page.waitForFunction(() => /In sync with the host/.test(document.querySelector('[data-testid="ub-fact-sync"]')?.innerText || ''))
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
  const plain = seed({ name: 'facts-plain', variant: 'unmanaged' })
  const p2 = await open(`/servers/${plain}?tab=resolver`)
  try {
    await p2.page.getByTestId('ub-facts').waitFor()
    assert.match(await p2.page.getByTestId('ub-fact-ownership').innerText(), /Operator-owned/)
    assert.match(await p2.page.getByTestId('ub-fact-sync').innerText(), /Not compared/)
  } finally { await p2.ctx.close() }
})

test('the editor shows every option with its file value, running value, managed value and source, in four groups', async () => {
  const id = seed({ name: 'adopted-cfg', variant: 'adopted' })
  for (const mode of MODES) {
    const { ctx, page, errors } = await open(cfgUrl(id), mode)
    try {
      await page.getByTestId('cf-doc').waitFor()
      for (const g of ['performance', 'behaviour', 'security', 'logging']) assert.equal(await page.getByTestId(`cf-group-${g}`).count(), 1, g)
      assert.equal(await page.locator('[data-testid^="cf-opt-"]').count(), 17)
      assert.match(await page.getByTestId('cf-des-msg-cache-size').innerText(), /64m/)
      assert.match(await page.getByTestId('cf-src-msg-cache-size').innerText(), /Set by AdGuard Admin/)
      assert.match(await page.getByTestId('cf-src-prefetch').innerText(), /Set in your files/)
      assert.match(await page.getByTestId('cf-target').innerText(), /only the adopted fragment/)
      assert.match(await page.getByTestId('cf-revision').innerText(), /Revision 0/)
      assert.match(await page.getByTestId('cf-readonly-list').innerText(), /interface/)
      assert.equal(await page.getByTestId('cf-preview').isDisabled(), true, 'nothing to preview before an edit')
      assert.deepEqual(errors, [])
      await shot(page, `config-adopted-${label(mode)}`)
    } finally { await ctx.close() }
  }
})

test('editing: a value, a removal and a cancel, and only a managed option can be removed', async () => {
  const id = seed({ name: 'edit-cfg', variant: 'adopted' })
  const { ctx, page, errors } = await open(cfgUrl(id))
  try {
    await page.getByTestId('cf-doc').waitFor()
    assert.equal(await page.getByTestId('cf-remove-msg-cache-size').count(), 1)
    assert.equal(await page.getByTestId('cf-remove-rrset-cache-size').count(), 0, 'not in the managed file: nothing to remove')
    await page.getByTestId('cf-edit-msg-cache-size').click()
    assert.equal(await page.getByTestId('cf-val-msg-cache-size').inputValue(), '64m')
    await page.getByTestId('cf-val-msg-cache-size').fill('96m')
    await page.getByTestId('cf-edit-prefetch').click()
    assert.equal(await page.getByTestId('cf-val-prefetch').evaluate((e) => e.tagName), 'SELECT')
    await page.getByTestId('cf-preview').waitFor()
    assert.equal(await page.getByTestId('cf-preview').isEnabled(), true)
    await page.getByTestId('cf-cancel-prefetch').click()
    await page.getByTestId('cf-remove-msg-cache-size').waitFor({ state: 'detached' }).catch(() => {})
    await page.getByTestId('cf-discard').click()
    assert.equal(await page.getByTestId('cf-preview').isDisabled(), true)
    for (const bad of ['interface', 'port', 'num-threads', 'tls-service-pem', 'access-control', 'harden-dnssec-stripped-off']) assert.equal(await page.getByTestId(`cf-edit-${bad}`).count(), 0, bad)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('a preview shows the exact change, the file before and after, and what stays untouched', async () => {
  const id = seed({ name: 'preview-cfg', variant: 'previewed' })
  for (const mode of MODES) {
    const { ctx, page, errors } = await open(cfgUrl(id), mode)
    try {
      await page.getByTestId('cf-preview-card').waitFor()
      assert.match(await page.getByTestId('cf-preview-state').innerText(), /Ready to approve/)
      assert.match(await page.getByTestId('cf-pv-msg-cache-size').innerText(), /96m|100663296/)
      assert.match(await page.getByTestId('cf-untouched').innerText(), /of your files are not changed/)
      await page.getByTestId('cf-file').locator('summary').click()
      assert.match(await page.getByTestId('cf-after').innerText(), /msg-cache-size/)
      assert.equal(await page.getByTestId('cf-approve').isEnabled(), true)
      assert.deepEqual(errors, [])
      await shot(page, `config-preview-${label(mode)}`)
    } finally { await ctx.close() }
  }
})

test('approving reaches an agent that cannot be reached: the error is shown, the refusal is recorded, nothing is assumed', async () => {
  const id = seed({ name: 'approve-cfg', variant: 'previewed' })
  const { ctx, page } = await open(cfgUrl(id))
  try {
    await page.getByTestId('cf-approve').click()
    await page.getByTestId('cf-error').waitFor()
  } finally { await ctx.close() }
  const v = (await api('GET', `/servers/${id}/unbound/config`)).json
  assert.equal(v.open_operation, null)
  assert.equal(v.operations[0].outcome, 'refused')
  assert.equal(v.operations[0].application, 'pending')
  assert.equal(v.document.revision, 0)
})

test('adding an option to an adopted fragment is an ownership expansion that must be ticked and previewed again', async () => {
  const id = seed({ name: 'expand-cfg', variant: 'expansion' })
  const { ctx, page, errors } = await open(cfgUrl(id))
  try {
    await page.getByTestId('cf-expansion').waitFor()
    assert.match(await page.getByTestId('cf-expansion').innerText(), /extends what AdGuard Admin owns/)
    assert.match(await page.getByTestId('cf-refusals').innerText(), /ownership expansion/)
    assert.equal(await page.getByTestId('cf-approve').isDisabled(), true)
    assert.equal(await page.getByTestId('cf-expand-cache-max-ttl').count(), 1)
    assert.deepEqual(errors, [])
    await shot(page, 'config-expansion')
  } finally { await ctx.close() }
})

test('operator files changed since the adoption must be acknowledged before approving', async () => {
  const id = seed({ name: 'opchanged-cfg', variant: 'opchanged' })
  const { ctx, page } = await open(cfgUrl(id))
  try {
    await page.getByTestId('cf-opchanged').waitFor()
    assert.equal(await page.getByTestId('cf-approve').isDisabled(), true)
    await page.getByTestId('cf-ack').check()
    assert.equal(await page.getByTestId('cf-approve').isEnabled(), true)
  } finally { await ctx.close() }
})

test('a running change is "in progress", never a success, and editing is paused', async () => {
  const id = seed({ name: 'running-cfg', variant: 'running' })
  for (const mode of MODES) {
    const { ctx, page, errors } = await open(cfgUrl(id), mode)
    try {
      await page.getByTestId('cf-op').waitFor()
      assert.match(await page.getByTestId('cf-outcome').innerText(), /In progress/)
      assert.match(await page.getByTestId('cf-fact-approval').innerText(), /Approved/)
      assert.match(await page.getByTestId('cf-fact-application').innerText(), /Reloaded/)
      assert.match(await page.getByTestId('cf-fact-verification').innerText(), /Not verified yet/)
      assert.match(await page.getByTestId('cf-summary').innerText(), /nothing is assumed/)
      assert.equal(await page.getByTestId('cf-locked').count(), 1)
      assert.equal(await page.locator('[data-testid^="cf-edit-"]').count(), 0)
      await page.waitForFunction(() => /Change in progress/.test(document.querySelector('[data-testid="ub-fact-sync"]')?.innerText || ''))
      assert.deepEqual(errors, [])
      await shot(page, `config-running-${label(mode)}`)
    } finally { await ctx.close() }
  }
})

test('outcomes keep approval, application and verification apart: applied, rolled back, and failed', async () => {
  const cases = [['committed', /Applied and verified/, /Runtime matches/, /without a restart/], ['rolled_back', /Rolled back/, /Did not verify/, /previous file was restored/],
    ['failed', /Failed: needs attention/, /Did not verify/, /could not be completed or undone safely/]]
  for (const [variant, outcome, verification, summary] of cases) {
    const id = seed({ name: `${variant}-cfg`, variant })
    const { ctx, page, errors } = await open(cfgUrl(id))
    try {
      await page.getByTestId('cf-op').waitFor()
      assert.match(await page.getByTestId('cf-outcome').innerText(), outcome)
      assert.match(await page.getByTestId('cf-fact-verification').innerText(), verification)
      assert.match(await page.getByTestId('cf-summary').innerText(), summary)
      if (variant !== 'committed') assert.equal(await page.getByTestId('cf-problems').count(), 1)
      assert.equal(await page.getByTestId('cf-locked').count(), 0)
      assert.deepEqual(errors, [])
      await shot(page, `config-${variant}`)
    } finally { await ctx.close() }
  }
})

test('Management holds the revisions, the change history, rollback, and what is never done', async () => {
  const id = seed({ name: 'mgmt-cfg', variant: 'committed' })
  const { ctx, page, errors } = await open(mgmtUrl(id))
  try {
    await page.getByTestId('cf-rollback').waitFor()
    assert.equal(await page.getByTestId('cf-rollback').count(), 1, 'revision 1 can be restored to revision 0')
    assert.match(await page.getByTestId('cf-never').innerText(), /restart Unbound/)
    assert.equal(await page.getByTestId('cf-oprow-committed').count(), 1)
    await page.getByTestId('cf-rollback').click()
    await page.getByTestId('cf-error').waitFor()   // the agent cannot be reached; nothing is assumed
    assert.deepEqual(errors, [])
    await shot(page, 'config-management')
  } finally { await ctx.close() }
  const none = seed({ name: 'mgmt-none', variant: 'adopted' })
  const p2 = await open(mgmtUrl(none))
  try {
    await p2.page.getByTestId('cf-hist').waitFor()
    assert.equal(await p2.page.getByTestId('cf-rollback').count(), 0, 'revision 0 has nothing before it')
  } finally { await p2.ctx.close() }
})

test('the overview points an unmanaged host to Management instead of hiding the install and adopt options there', async () => {
  const id = seed({ name: 'pointer-cfg', variant: 'unmanaged' })
  const { ctx, page, errors } = await open(`/servers/${id}?tab=resolver`)
  try {
    await page.getByTestId('ub-mgmt-pointer').waitFor()
    await page.getByTestId('ub-open-management').click()
    await page.getByTestId('ua-offer').waitFor()
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('Dutch rendering of the editor', async () => {
  const id = seed({ name: 'nl-cfg', variant: 'previewed' })
  const { ctx, page, errors } = await open(cfgUrl(id), { lang: 'nl' })
  try {
    await page.getByTestId('cf-preview-card').waitFor()
    const text = await page.getByTestId('cf-root').innerText()
    assert.match(text, /Configuratie bewerken/)
    assert.match(text, /Goedkeuren en toepassen/)
    assert.doesNotMatch(text, /Approve and apply|Editing configuration/)
    assert.deepEqual(errors, [])
    await shot(page, 'config-nl-desktop')
  } finally { await ctx.close() }
})

test('every state is free of page errors, in both languages', async () => {
  for (const lang of ['en', 'nl']) {
    for (const variant of ['managed', 'unavailable']) {
      const id = seed({ name: `${variant}-${lang}`, variant })
      const { ctx, page, errors } = await open(cfgUrl(id), { lang })
      try {
        await page.getByTestId('cf-doc').waitFor()
        if (variant === 'managed') assert.match(await page.getByTestId('cf-target').innerText(), lang === 'en' ? /whole AdGuard Admin file/ : /./)
        assert.deepEqual(errors, [])
      } finally { await ctx.close() }
    }
  }
})

// R6.3 C4 corrective: the UI acceptance set. Every state a person can meet, for a managed and an adopted Unbound, in Light and Dark, on
// desktop and on a phone. The agent and the states are SYNTHETIC (seeded), and every screenshot carries a banner saying so.
test('acceptance screenshot set: managed and adopted, every state, Light and Dark, desktop and mobile', async () => {
  const states = [
    ['adopted', 'adopted-editor', cfgUrl], ['managed', 'managed-editor', cfgUrl],
    ['previewed', 'adopted-preview', cfgUrl], ['conflict', 'adopted-conflict', cfgUrl], ['expansion', 'adopted-expansion', cfgUrl], ['opchanged', 'adopted-operator-changed', cfgUrl],
    ['running', 'adopted-running', cfgUrl], ['committed', 'adopted-applied', cfgUrl], ['rolled_back', 'adopted-rolled-back-failed-verification', cfgUrl], ['failed', 'adopted-failed', cfgUrl],
    ['committed', 'adopted-history', mgmtUrl], ['rollbackpreview', 'adopted-rollback-preview', mgmtUrl],
    ['previewed', 'managed-preview', cfgUrl, 'managed'], ['rolled_back', 'managed-rolled-back-failed-verification', cfgUrl, 'managed'], ['failed', 'managed-failed', cfgUrl, 'managed'],
    ['committed', 'managed-history', mgmtUrl, 'managed'], ['rollbackpreview', 'managed-rollback-preview', mgmtUrl, 'managed'],
  ]
  const seen = []
  for (const [variant, name, url, target] of states) {
    const id = seed({ name: `shots-${name}`, variant, ...(target ? { target } : {}) })
    for (const mode of MODES) {
      const { ctx, page, errors } = await open(url(id), mode)
      try {
        await page.waitForSelector('[data-testid^="cf-"]', { timeout: 15000 })
        await page.waitForTimeout(300)
        assert.deepEqual(errors, [], `${name} ${label(mode)}`)
        if (SHOTS) await shot(page, `acceptance-${name}-${label(mode)}`)
        seen.push(`${name}-${label(mode)}`)
      } finally { await ctx.close() }
    }
  }
  assert.equal(seen.length, states.length * MODES.length)
})

test('C4-R1: managed drift explains recovery, distinguishes syntax from integrity, and never offers a write', async () => {
  const id = seed({ name: 'c4-r1-drift', variant: 'drifted_managed' })
  for (const mode of MODES) {
    const { ctx, page, errors } = await open(mgmtUrl(id), mode)
    try {
      await page.getByTestId('cf-recovery').waitFor()
      assert.match(await page.getByTestId('cf-recovery').innerText(), /last verified managed file/)
      assert.equal(await page.getByTestId('cf-rollback').count(), 0)
      assert.equal(await page.getByTestId('ui-retry').count(), 0)
      assert.match(await page.getByTestId('ui-phase').innerText(), /configuration drift/i)
      assert.match(await page.getByTestId('ui-fact-config').innerText(), /Passed/)
      assert.match(await page.getByTestId('ui-fact-ownership').innerText(), /Failed/)
      assert.match(await page.getByTestId('ub-raw-classification').innerText(), /Not an ownership status/)
      assert.equal(await page.getByTestId('ub-config-checked').count(), 1)
      if (mode.mobile) assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1), 'no horizontal viewport overflow')
      await shot(page, 'c4-r1-drift-' + label(mode))
      assert.deepEqual(errors, [])
    } finally { await ctx.close() }
  }
})

test('C4-R1: rollback preview gives a highlighted diff and cancel makes no mutation', async () => {
  const id = seed({ name: 'c4-r1-cancel', variant: 'rollbackpreview', target: 'managed' })
  const { ctx, page, errors } = await open(mgmtUrl(id), { mobile: true })
  try {
    await page.getByTestId('cf-rollback-card').waitFor()
    assert.match(await page.getByTestId('cf-rollback-summary').innerText(), /MiB/)
    assert.ok(await page.locator('.cf-removed').count() > 0)
    assert.ok(await page.locator('.cf-added').count() > 0)
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1))
    assert.ok(await page.evaluate(() => {
      const footer = document.querySelector('.site-footer'), content = document.querySelector('.content')
      return !footer || (getComputedStyle(footer).position !== 'sticky' && footer.getBoundingClientRect().top >= content.getBoundingClientRect().bottom - 1)
    }), 'footer is in document flow after content')
    let mutations = 0
    page.on('request', r => { if (r.method() === 'POST' && r.url().endsWith('/unbound/config/apply')) mutations++ })
    await page.getByTestId('cf-cancel-rollback').click()
    await page.getByTestId('cf-rollback-card').waitFor({ state: 'detached' })
    assert.equal(mutations, 0)
    await page.reload()
    await page.getByTestId('cf-hist').waitFor()
    assert.equal(await page.getByTestId('cf-rollback-card').count(), 0, 'cancelled preview must stay cancelled after reload')
    assert.equal((await api('GET', `/servers/${id}/unbound/config`)).json.preview, null)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})
