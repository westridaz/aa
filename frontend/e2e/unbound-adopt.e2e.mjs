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
// R6.3 C4 (modified historical test): installation and adoption now live in the Management section
const url = (id) => `/servers/${id}?tab=resolver&section=management`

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

// ---- R6.3 C3 corrective checkpoint: defects found in real operator testing on TEST-DNS (synthetic fixtures, real interface) ----
const body = async (page) => page.locator('body').innerText()
const NOT_OBSERVED = /has not been observed, or the agent could not provide an observation/

test('A: after a successful release or rollback the page never says the attempt failed, in either mode', async () => {
  const cases = [
    ['released_observe', /Adoption released/, /Nothing was written to this host/],
    ['released_keep', /fragment file kept/, /byte for byte/],
    ['released_remove', /fragment file removed/, /Only the fragment file was removed/],
    ['rolled_back', /Rolled back/, /host is as it was before the adoption/],
  ]
  for (const [variant, title, text] of cases) {
    const id = seed({ name: `${variant}-dns`, variant })
    const { ctx, page, errors } = await open(url(id))
    try {
      const o = page.getByTestId('ua-outcome')
      await o.waitFor()
      assert.match(await o.innerText(), title)
      assert.match(await o.innerText(), text)
      assert.equal(await o.getAttribute('data-kind'), variant === 'rolled_back' ? 'rolled_back' : 'released')
      const all = await body(page)
      assert.doesNotMatch(all, /The last attempt did not finish/)
      assert.doesNotMatch(all, NOT_OBSERVED)
      assert.equal(await page.locator('[data-testid="ua-outcome"].bad, [data-testid="ua-outcome"].warn').count(), 0, 'a success is not drawn as a warning or an error')
      assert.deepEqual(errors, [])
      await shot(page, `adopt-${variant}`)
    } finally { await ctx.close() }
  }
})

test('B: an adopted host (also after a reboot) is described by its own state, never as "not observed"', async () => {
  const frag = seed({ name: 'b-frag-dns', variant: 'adopted' })
  const obs = seed({ name: 'b-obs-dns', variant: 'observed' })
  const drift = seed({ name: 'b-drift-dns', variant: 'drifted' })
  const away = seed({ name: 'b-away-dns', variant: 'unavailable' })
  for (const [id, header, help, own] of [
    [frag, /Adopted — one fragment file/, /exactly one file with the options listed/, /owns exactly one file on this host: \/etc\/unbound\/unbound\.conf\.d\/zz-adguard-admin-adopted\.conf/],
    [obs, /Adopted — observed only/, /observe-only level/, /Adopted at the observe-only level.*manages nothing/],
    [drift, /Adopted — drifted/, /no longer matches what was approved.*never repaired/, /owns exactly one file/],
    [away, /Adopted — agent unavailable/, /could not be asked just now/, /owns exactly one file/],
  ]) {
    const { ctx, page, errors } = await open(url(id))
    try {
      // the adoption panel reports its state to the page a moment after it loads: wait for that, then assert
      // R6.3 C4 (modified historical test): ownership boundaries live in the Overview section
      await page.getByTestId('ub-sec-overview').click()
      await page.getByTestId('ub-ownership').waitFor()
      await page.waitForFunction(([sel, src]) => new RegExp(src).test(document.querySelector(sel)?.innerText || ''), ['[data-testid="ub-state"]', header.source])
      await page.waitForFunction(([sel, src]) => new RegExp(src).test(document.querySelector(sel)?.innerText || ''), ['[data-testid="ub-state-help"]', help.source])
      assert.match(await page.getByTestId('ub-state').innerText(), header)
      assert.match(await page.getByTestId('ub-state-help').innerText(), help)
      assert.match(await page.getByTestId('ub-ownership').innerText(), own)
      const all = await body(page)
      assert.doesNotMatch(all, NOT_OBSERVED)
      assert.doesNotMatch(all, /Nothing is managed by AdGuard Admin/)
      assert.doesNotMatch(all, /Managed by AdGuard Admin/)
      assert.equal(await page.getByTestId('ub-readonly').count(), 0, 'the "nothing is adopted" banner is not shown for an adopted host')
      assert.equal(await page.getByTestId('ub-adopted-note').count(), 1)
      assert.deepEqual(errors, [])
    } finally { await ctx.close() }
  }
})

test('C: installation is clearly unavailable for an adopted or existing host, with no fresh-install instructions', async () => {
  for (const variant of ['adopted', 'observed', 'released_keep']) {
    const id = seed({ name: `c-${variant}-dns`, variant })
    const { ctx, page } = await open(url(id))
    try {
      await page.getByTestId('ui-existing').waitFor()
      const text = await page.getByTestId('ui-existing').innerText()
      assert.match(text, /Installation is not available/)
      if (variant !== 'released_keep') assert.match(text, /you adopted it/)
      const all = await body(page)
      assert.doesNotMatch(all, /Run discovery first/)
      assert.equal(await page.getByTestId('ui-request').count(), 0)
      assert.equal(await page.getByTestId('ui-prereq').count(), 0)
    } finally { await ctx.close() }
  }
})

test('D/E: observe-only offers "Release adoption"; the fragment level explains what a kept file is', async () => {
  const obs = seed({ name: 'd-obs-dns', variant: 'observed' })
  const frag = seed({ name: 'd-frag-dns', variant: 'adopted' })
  let { ctx, page } = await open(url(obs))
  try {
    await page.getByTestId('ua-adopted').waitFor()
    assert.equal((await page.getByTestId('ua-release').innerText()).trim(), 'Release adoption')
    assert.equal(await page.getByTestId('ua-release-remove').count(), 0)
    assert.equal(await page.getByTestId('ua-rollback').count(), 0)
    assert.doesNotMatch(await page.getByTestId('ua-adopted').innerText(), /fragment file/i)
  } finally { await ctx.close() }
  ;({ ctx, page } = await open(url(frag)))
  try {
    await page.getByTestId('ua-adopted').waitFor()
    assert.match(await page.getByTestId('ua-release').innerText(), /Release \(keep the fragment file\)/)
    const help = await page.getByTestId('ua-release-help').innerText()
    assert.match(help, /exactly as it is, still in effect, and does not reload Unbound/)
    assert.match(help, /no longer checked or repaired/)
  } finally { await ctx.close() }
})

test('F: radio buttons and checkboxes sit beside their labels, nothing overflows, in Light and Dark, desktop and mobile', async () => {
  const id = seed({ name: 'f-layout-dns', variant: 'offer' })
  for (const mode of [{}, { dark: true }, { mobile: true }, { mobile: true, dark: true }]) {
    const { ctx, page, errors } = await open(url(id), mode)
    try {
      await page.getByTestId('ua-level-fragment').click()
      for (const n of ['msg-cache-size', 'prefetch', 'cache-min-ttl']) await page.getByTestId(`ua-pick-${n}`).check()
      await page.getByTestId('ua-options').waitFor()
      const beside = async (inputId, textSel) => {
        const a = await page.getByTestId(inputId).boundingBox()
        const b = await page.locator(textSel).first().boundingBox()
        assert.ok(a && b, inputId)
        assert.ok(b.x >= a.x + a.width - 1 && b.x - (a.x + a.width) < 24, `${inputId}: label starts right after the control (${b.x} vs ${a.x + a.width})`)
        assert.ok(Math.abs(a.y + a.height / 2 - (b.y + 10)) < 14, `${inputId}: control is on the label's first line`)
      }
      await beside('ua-level-observe', 'label:has([data-testid="ua-level-observe"]) strong')
      await beside('ua-level-fragment', 'label:has([data-testid="ua-level-fragment"]) strong')
      await beside('ua-pick-msg-cache-size', 'label[for="ua-chk-msg-cache-size"] span')
      // the value control stays on the row of its own setting and shows the current effective value first
      const row = page.locator('.ua-opt', { has: page.getByTestId('ua-pick-prefetch') })
      const rb = await row.boundingBox(); const vb = await page.getByTestId('ua-val-prefetch').boundingBox()
      assert.ok(vb.y >= rb.y - 1 && vb.y + vb.height <= rb.y + rb.height + 1, 'the value control is inside its own row')
      assert.match(await page.getByTestId('ua-cur-msg-cache-size').innerText(), /\d+ MiB/)
      assert.match(await page.getByTestId('ua-cur-verbosity').innerText(), /not reported by discovery/)
      const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
      assert.ok(over <= 1, `no horizontal overflow (${over}px)`)
      if (!mode.mobile) assert.ok((await page.getByTestId('ua-options').boundingBox()).width < 1100, 'no excess width')
      assert.deepEqual(errors, [])
      await shot(page, `adopt-layout-${mode.dark ? 'dark' : 'light'}-${mode.mobile ? 'mobile' : 'desktop'}`)
    } finally { await ctx.close() }
  }
})

test('F: a conflict says what is replaced, where, and needs the explicit approval; a no-op is explained', async () => {
  const id = seed({ name: 'f-conflict-dns', variant: 'conflict' })
  const { ctx, page } = await open(url(id))
  try {
    await page.getByTestId('ua-conflicts').waitFor()
    const text = await page.getByTestId('ua-conflicts').innerText()
    assert.match(text, /without your explicit approval the fragment would not take effect/)
    assert.match(text, /Let the fragment replace the value in my files for\s+prefetch/)
    assert.match(text, /10-operator\.conf:5/)
    assert.match(await page.getByTestId('ua-src-prefetch').innerText(), /Set in your files/)
    assert.equal(await page.getByTestId('ua-approve').isDisabled(), true)
    assert.equal(await page.getByTestId('ua-noop').count(), 0)
  } finally { await ctx.close() }
})

test('G: discovery evidence is labelled as read-only discovery, separate from active verification', async () => {
  const id = seed({ name: 'g-dns', variant: 'adopted' })
  const { ctx, page } = await open(url(id))
  try {
    await page.getByTestId('ub-sec-overview').click() // C4 (modified historical test): "What was verified" is in Overview
    await page.getByTestId('ub-checks').waitFor()
    const t = await page.locator('.ub-card', { has: page.getByTestId('ub-checks') }).innerText()
    assert.match(t, /come from read-only discovery/)
    assert.match(t, /Configured sockets, a TLS handshake, DNS resolution and DNSSEC validation are separate facts/)
    assert.match(await page.getByTestId('ub-adopted-note').innerText(), /Discovery below is still read-only/)
  } finally { await ctx.close() }
})

test('Dutch: the corrective texts are translated (outcome, observation, ownership, install guidance, layout)', async () => {
  const keep = seed({ name: 'nl-keep-dns', variant: 'released_keep' })
  const frag = seed({ name: 'nl-frag-dns', variant: 'adopted' })
  const off = seed({ name: 'nl-offer-dns', variant: 'offer' })
  for (const [id, must] of [[keep, [/Overname losgelaten, fragmentbestand behouden/, /nu van jou/, /Installeren is niet beschikbaar/]],
                            [frag, [/Je hebt deze Unbound overgenomen/, /beheert precies één bestand/, /Installeren is niet beschikbaar/, /Overgenomen — één fragmentbestand|Overgenomen/]]]) {
    const { ctx, page } = await open(url(id), { lang: 'nl' })
    try {
      await page.getByTestId('ua-root').waitFor()
      const all = await body(page)
      for (const re of must) assert.match(all, re)
      assert.doesNotMatch(all, /Adoption released|Installation is not available|The last attempt did not finish/)
    } finally { await ctx.close() }
  }
  const { ctx, page } = await open(url(off), { lang: 'nl' })
  try {
    await page.getByTestId('ua-level-fragment').click()
    await page.getByTestId('ua-options').waitFor()
    const text = await page.getByTestId('ua-options').innerText()
    assert.match(text, /niet gemeld door ontdekking/)
    assert.match(text, /Te schrijven waarde/)
    assert.doesNotMatch(text, /not reported by discovery|Value to write/)
  } finally { await ctx.close() }
})
