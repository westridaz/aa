// R6.3 C5-R1 browser acceptance: the AdGuard Home upstream card on the Resolver tab (Management). The router, the interface and the backend are
// the real code; the host (an AdGuard Home and a mutual-TLS agent signed by the manager's own CA) is the SYNTHETIC fake_upstream_host.py, so the
// manager really calls them over HTTP and mutual TLS. Nothing here is a measurement of a real host: the real flow is the live acceptance.
import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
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
const OPERATOR = ['https://dns.example.net/dns-query', '[/corp.lan/]10.0.0.53']
const MINE = '127.0.0.1:5335'
let browser, token, zone, host, ports

async function api(method, p, body, tok = token) {
  const r = await fetch(`${BASE}/api${p}`, { method, headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const text = await r.text()
  return { status: r.status, json: text ? JSON.parse(text) : null }
}
const ctl = async (obj) => fetch(`http://127.0.0.1:${ports.ctl_port}/`, { method: 'POST', body: JSON.stringify(obj) })
const world = async () => (await fetch(`http://127.0.0.1:${ports.ctl_port}/`)).json()
const writes = async () => (await world()).log.filter((e) => e[0] === 'write')
function seed(patch) {
  return Number(execFileSync(PY, [path.join(HERE, 'seed_unbound_upstream.py'), String(zone.id), JSON.stringify({ agent_port: ports.agent_port, adguard_port: ports.adguard_port, ...patch })],
    { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim())
}
async function open(id, { dark = false, mobile = false, lang = 'en', tok = token } = {}) {
  const ctx = await browser.newContext({ viewport: mobile ? { width: 390, height: 844 } : { width: 1280, height: 1000 }, colorScheme: dark ? 'dark' : 'light' })
  await ctx.addInitScript(([t, l, d]) => { localStorage.setItem('token', t); localStorage.setItem('lang', l); if (d) localStorage.setItem('theme', 'dark') }, [tok, lang, dark])
  const page = await ctx.newPage()
  const errors = []
  page.on('pageerror', (e) => errors.push(String(e)))
  await page.goto(`${BASE}/servers/${id}?tab=resolver&section=management`)
  await page.getByTestId('up-root').waitFor()
  await page.getByTestId('up-mode').waitFor()
  // the mode pill shows before the first answer arrives; wait for the loaded state (list, read error or refusal)
  await page.locator('[data-testid="up-current"], [data-testid="up-adguard-error"], [data-testid="up-refused"]').first().waitFor()
  return { ctx, page, errors }
}
async function shot(page, name) {
  if (!SHOTS) return
  mkdirSync(SHOTS, { recursive: true })
  await page.evaluate(() => { const b = document.createElement('div'); b.textContent = 'SYNTHETIC FIXTURE: not a real host'; b.style.cssText = 'position:absolute;top:0;left:0;right:0;z-index:99999;background:#7a1f1f;color:#fff;font:600 12px sans-serif;text-align:center;padding:3px'; document.body.appendChild(b) })
  await page.screenshot({ path: path.join(SHOTS, `${name}.png`), fullPage: true })
}
const T = (page, id) => page.getByTestId(id)
const text = async (page, id) => (await T(page, id).innerText())
const current = async (page) => (await T(page, 'up-current').locator('li').allInnerTexts())
let n = 0
const fresh = async (patch = {}) => { await ctl({ reset: true }); return seed({ name: `up-${++n}-${Date.now()}`, ...patch }) }

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })
  assert.equal(r.status, 200)
  token = (await r.json()).access_token
  zone = (await api('POST', '/zones', { name: `C5 upstream ${Date.now()}`, slug: `c5-${Date.now()}` })).json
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

test('permissions: a viewer sees the state but has no control, and the server refuses every change', async () => {
  const id = await fresh()
  const name = `up-viewer-${Date.now()}`
  const made = await api('POST', '/users', { username: name, password: 'viewer-Passw0rd-123', role: 'viewer' })
  assert.equal(made.status, 201)
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: name, password: 'viewer-Passw0rd-123' }) })
  const vt = (await r.json()).access_token
  const { ctx, page, errors } = await open(id, { tok: vt })
  try {
    assert.match(await text(page, 'up-mode'), /Off/)
    assert.deepEqual(await current(page), OPERATOR)
    for (const t of ['up-form', 'up-preview', 'up-apply', 'up-cancel']) assert.equal(await T(page, t).count(), 0, t)
    for (const [p, b] of [['/preview', { action: 'add', port: 5335 }], ['/apply', { preview_hash: 'x' }], ['/preview/cancel', { preview_hash: 'x' }]]) {
      assert.equal((await api('POST', `/servers/${id}/unbound/upstream${p}`, b, vt)).status, 403, p)
    }
    assert.deepEqual(errors, [])
    assert.equal((await writes()).length, 0)
  } finally { await ctx.close() }
})

test('add: preview shows the exact before and after and the host proof, then apply writes only the upstream list and reads it back', async () => {
  const id = await fresh()
  const { ctx, page, errors } = await open(id)
  try {
    assert.equal(await T(page, 'up-apply').count(), 0)
    assert.equal(await T(page, 'up-preview-box').count(), 0)
    assert.equal(await page.getByTestId('up-action').inputValue(), 'add')
    assert.equal(await page.getByTestId('up-port').inputValue(), '5335')
    // IPv6 is offered because the discovery saw [::1]; the host's sockets decide, and this host lists none
    await T(page, 'up-ipv6').check()
    const p0 = (await world()).proofs
    await T(page, 'up-preview').click()
    await T(page, 'up-error').waitFor()
    assert.equal((await world()).proofs, p0 + 1, 'the refused preview asked the host once')
    assert.match(await text(page, 'up-error'), /not listening on tcp ::1:5335/)
    assert.equal(await T(page, 'up-preview-box').count(), 0)
    await T(page, 'up-ipv6').uncheck()
    const p1 = (await world()).proofs
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    assert.equal(await T(page, 'up-error').count(), 0, 'a good preview clears the earlier error')
    assert.match(await text(page, 'up-no-forward'), /forwards nowhere/)
    assert.match(await text(page, 'up-proof'), /Proved by the host just now/)
    const box = await text(page, 'up-preview-box')
    assert.ok(box.includes(MINE) && OPERATOR.every((u) => box.includes(u)))
    assert.equal((await world()).proofs, p1 + 1, 'a preview asks the host once')
    assert.equal((await writes()).length, 0, 'a preview writes nothing')
    await shot(page, 'upstream-preview')
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-op-state"]')?.textContent.includes('Applied and read back'))
    assert.match(await text(page, 'up-mode'), /Added next to your upstreams/)
    assert.deepEqual(await current(page), [...OPERATOR, MINE])
    assert.equal(await T(page, 'up-preview-box').count(), 0)
    const w = await writes()
    assert.equal(w.length, 1)
    assert.deepEqual(Object.keys(w[0][1]), ['upstream_dns'])
    assert.equal((await world()).proofs, p1 + 2, 'the host was asked at preview and again at approval')
    // action-state transition: only a withdrawal is offered now
    assert.deepEqual(await page.getByTestId('up-action').locator('option').allInnerTexts(), ['Restore the previous list'])
    assert.equal(await T(page, 'up-port').count(), 0)
    assert.match(await text(page, 'up-restore-note'), /does not need Unbound/)
    assert.match(await text(page, 'up-history'), /applied/)
    await shot(page, 'upstream-applied')
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('cancel: discarding a preview removes it, nothing is written, and the preview cannot be approved afterwards', async () => {
  const id = await fresh()
  const { ctx, page } = await open(id)
  try {
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    const hash = (await api('GET', `/servers/${id}/unbound/upstream`)).json.preview.hash
    await T(page, 'up-cancel').click()
    await T(page, 'up-preview-box').waitFor({ state: 'detached' })
    assert.equal((await api('POST', `/servers/${id}/unbound/upstream/apply`, { preview_hash: hash })).status, 409)
    assert.equal((await writes()).length, 0)
    assert.deepEqual(await current(page), OPERATOR)
  } finally { await ctx.close() }
})

test('replace needs its confirmation, shows what is removed, and a withdrawal brings the previous list back', async () => {
  const id = await fresh()
  const { ctx, page } = await open(id)
  try {
    await page.getByTestId('up-action').selectOption('replace')
    await T(page, 'up-confirm-replace').waitFor()
    await T(page, 'up-preview').click()
    await T(page, 'up-error').waitFor()
    assert.match(await text(page, 'up-error'), /Confirm the replacement/)
    assert.equal(await T(page, 'up-preview-box').count(), 0)
    await T(page, 'up-confirm-replace').check()
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    assert.equal(await T(page, 'up-error').count(), 0, 'a good preview clears the earlier error')
    assert.equal(await T(page, 'up-preview-box').locator('.gone').count(), OPERATOR.length)
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-mode"]')?.textContent.includes('Replaces'))
    assert.deepEqual(await current(page), [MINE])
    // withdrawal
    const pw = (await world()).proofs
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-mode"]')?.textContent.trim() === 'Off')
    assert.deepEqual(await current(page), OPERATOR)
    assert.equal((await world()).proofs, pw, 'a withdrawal does not ask the host about Unbound')
    assert.deepEqual(await page.getByTestId('up-action').locator('option').allInnerTexts(), ['Add next to the current upstreams', 'Replace the current upstreams'])
  } finally { await ctx.close() }
})

const CASES = [
  ['a forward to the AdGuard Home listener', { zones: [{ kind: 'forward', name: '.', file: 'x', addrs: ['127.0.0.1@53'], hosts: [], tls: false }] }, /That is a loop/],
  ['configuration the host could not read in full', { zones_complete: false }, /cannot be ruled out/],
  ['a check that did not pass now', { failing_check: 'dnssec_valid' }, /not proved ready/],
  ['an agent that cannot answer', { proof: 'down' }, /could not prove Unbound ready/],
  ['an AdGuard Home that takes its upstreams from a file', { file: '/etc/adguard/upstreams.txt' }, /takes its upstreams from a file/],
]
for (const [what, patch, re] of CASES) {
  test(`error: ${what} is refused at preview, with the reason shown and nothing written`, async () => {
    const id = await fresh()
    await ctl(patch)
    const { ctx, page, errors } = await open(id)
    try {
      await T(page, 'up-preview').click()
      await T(page, 'up-error').waitFor()
      assert.match(await text(page, 'up-error'), re)
      assert.equal(await T(page, 'up-preview-box').count(), 0)
      assert.equal(await T(page, 'up-apply').count(), 0)
      assert.equal((await writes()).length, 0)
      assert.deepEqual(errors, [])
      if (what.startsWith('an AdGuard Home that takes')) assert.equal(await T(page, 'up-obs-file_based').count(), 1)
    } finally { await ctx.close() }
  })
}

test('error: a change the host stops proving after the preview is refused at approval, and a failing upstream test writes nothing', async () => {
  const id = await fresh()
  const { ctx, page } = await open(id)
  try {
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await ctl({ failing_check: 'resolution' })
    await T(page, 'up-apply').click()
    await T(page, 'up-error').waitFor()
    assert.match(await text(page, 'up-error'), /no longer proved ready/)
    assert.equal((await writes()).length, 0)
    // The error is shown as soon as the request fails, while the pending state (busy: the buttons are disabled) clears only after the view has been reloaded, so the
    // button is read after a bounded wait for that state to clear; the assertions that follow are unchanged.
    await page.waitForFunction(() => { const b = document.querySelector('[data-testid="up-apply"]'); return !!b && !b.disabled }, null, { timeout: 15000 })
    assert.equal(await T(page, 'up-apply').isDisabled(), false, 'the preview is still there and can be approved once the host passes again')
    assert.equal(await T(page, 'up-preview-box').count(), 1, 'the preview is retained after the refusal')
    assert.equal((await writes()).length, 0)
    await ctl({ failing_check: '', test: 'fail' })
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-op-state"]')?.textContent.includes('Not applied'))
    assert.match(await text(page, 'up-error'), /did not answer OK/)
    assert.equal((await writes()).length, 0)
    assert.equal(await T(page, 'up-preview-box').count(), 0, 'the failed attempt used the preview up')
    assert.match(await text(page, 'up-mode'), /Off/)
  } finally { await ctx.close() }
})

test('a lost answer: the write that landed is settled by reading, never sent again; a write that did not land is reported as not applied', async () => {
  let id = await fresh()
  await ctl({ write: 'lost' })
  let { ctx, page } = await open(id)
  try {
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-mode"]')?.textContent.includes('Added next to'))
    assert.match(await text(page, 'up-op-note'), /reading/)
    assert.equal((await writes()).length, 1)
  } finally { await ctx.close() }
  id = await fresh()
  await ctl({ write: 'drop' })
  ;({ ctx, page } = await open(id))
  try {
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-op-state"]')?.textContent.includes('Not applied'))
    assert.match(await text(page, 'up-mode'), /Off/)
    assert.equal((await writes()).length, 1, 'no second attempt')
    assert.deepEqual(await current(page), OPERATOR, 'nothing was put back over the list')
  } finally { await ctx.close() }
})

test('an outcome that cannot be read yet blocks new changes, and a later look settles it by reading', async () => {
  const id = await fresh()
  await ctl({ write: 'lost', read_down_after_write: true })
  const { ctx, page } = await open(id)
  try {
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-op-state"]')?.textContent.includes('Outcome not confirmed'))
    assert.match(await text(page, 'up-op-open'), /never by sending it again/)
    assert.equal(await T(page, 'up-preview').isDisabled(), true)
    assert.equal(await page.getByTestId('up-action').isDisabled(), true)
    assert.equal((await writes()).length, 1)
    await ctl({ read_down_after_write: false })
    await page.reload()
    await T(page, 'up-mode').waitFor()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-op-state"]')?.textContent.includes('Applied and read back'))
    assert.equal(await T(page, 'up-op-open').count(), 0)
    assert.match(await text(page, 'up-mode'), /Added next to/)
    assert.equal((await writes()).length, 1, 'settled by reading; never sent again')
  } finally { await ctx.close() }
})

const age = (id, secs) => execFileSync(PY, [path.join(HERE, 'age_upstream_op.py'), String(id), String(secs)], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: 'pipe' })

test('a lost answer with an unchanged list is not called a failure: it stays open through a quiet period, then is recorded as not applied with a recovery record, and a late arrival is noticed', async () => {
  const id = await fresh()
  await ctl({ write: 'lostdrop' })
  const { ctx, page } = await open(id)
  try {
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-op-state"]')?.textContent.includes('Outcome not confirmed'))
    assert.match(await text(page, 'up-op-note'), /may still arrive/)
    assert.equal(await T(page, 'up-preview').isDisabled(), true)
    await page.reload()                                                   // a second read straight away: still open
    await T(page, 'up-op-state').waitFor()
    assert.match(await text(page, 'up-op-state'), /Outcome not confirmed/)
    assert.equal((await writes()).length, 1)
    // AdGuard Home is switched to a file: its list says nothing about the outcome, and nothing is counted
    await ctl({ file: '/etc/agh/upstreams.txt' })
    age(id, 4000)
    await page.reload()
    await T(page, 'up-op-note').waitFor()
    assert.match(await text(page, 'up-op-note'), /from a file/)
    assert.match(await text(page, 'up-op-state'), /Outcome not confirmed/)
    await ctl({ file: '' })
    age(id, 400)
    await page.reload()                                                   // quiet for long enough on several reads: now it is recorded
    await page.waitForFunction(() => document.querySelector('[data-testid="up-op-state"]')?.textContent.includes('Not applied'))
    assert.equal(await T(page, 'up-recovery-item').getAttribute('data-kind'), 'late_write_possible')
    assert.equal(await T(page, 'up-recovery-item').getAttribute('data-resolved'), 'no')
    assert.match(await text(page, 'up-mode'), /Off/)
    assert.equal((await writes()).length, 1, 'never sent again')
    // the delayed write finally arrives
    await ctl({ list: [...OPERATOR, MINE] })
    await page.reload()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-mode"]')?.textContent.includes('Added next to'))
    assert.equal(await T(page, 'up-recovery-item').getAttribute('data-resolved'), 'yes')
    assert.deepEqual(await current(page), [...OPERATOR, MINE])
    assert.equal((await writes()).length, 1)
  } finally { await ctx.close() }
})

test('a list that ends up neither old nor intended is left alone and kept as a recovery record, and a later change does not remove it', async () => {
  const id = await fresh()
  await ctl({ write: 'divergent' })
  const { ctx, page } = await open(id)
  try {
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-op-state"]')?.textContent.includes('AdGuard Home has a different list'))
    assert.equal(await T(page, 'up-recovery-item').getAttribute('data-kind'), 'diverged')
    assert.deepEqual(await current(page), ['tls://someone-else.example.net'], 'never written over')
    assert.equal((await writes()).length, 1)
    await T(page, 'up-recovery-item').locator('summary').click()
    assert.match(await text(page, 'up-recovery-item'), /127\.0\.0\.1:5335/)
    // the operator puts the list right; a later add goes through and the record stays
    await ctl({ write: 'ok', list: OPERATOR })
    await page.reload()
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-mode"]')?.textContent.includes('Added next to'))
    assert.equal(await T(page, 'up-recovery-item').count(), 1)
  } finally { await ctx.close() }
})

test('Unbound failing later changes nothing, is reported, and the integration can still be withdrawn without Unbound', async () => {
  const id = await fresh({ variant: 'failedunbound' })
  await ctl({ list: [...OPERATOR, MINE], proof: 'down' })
  const { ctx, page } = await open(id)
  try {
    assert.equal(await T(page, 'up-obs-unbound_not_ready').count(), 1)
    assert.match(await text(page, 'up-mode'), /Added next to/)
    assert.deepEqual(await page.getByTestId('up-action').locator('option').allInnerTexts(), ['Restore the previous list'])
    assert.equal((await writes()).length, 0, 'AdGuard Admin never moved the upstreams by itself')
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-mode"]')?.textContent.trim() === 'Off')
    assert.deepEqual(await current(page), OPERATOR)
    assert.equal((await world()).proofs, 0, 'the host was never asked')
  } finally { await ctx.close() }
})

test('an operator edit made after the integration is kept by the withdrawal', async () => {
  const id = await fresh({ variant: 'integrated' })
  await ctl({ list: [...OPERATOR, MINE, 'tls://later.example.net'] })
  const { ctx, page } = await open(id)
  try {
    assert.equal(await T(page, 'up-obs-edited_since').count(), 1)
    await T(page, 'up-preview').click()
    await T(page, 'up-preview-box').waitFor()
    await T(page, 'up-apply').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="up-mode"]')?.textContent.trim() === 'Off')
    assert.deepEqual(await current(page), [...OPERATOR, 'tls://later.example.net'])
  } finally { await ctx.close() }
})

test('refusals are explained and no control is offered: an Unbound the manager did not install, and an agent without the proof capability', async () => {
  for (const [variant, re] of [['adopted', /not installed by AdGuard Admin/], ['oldagent', /update the agent/]]) {
    const id = await fresh({ variant })
    const { ctx, page, errors } = await open(id)
    try {
      assert.match(await text(page, 'up-refused'), re)
      for (const t of ['up-form', 'up-preview', 'up-apply']) assert.equal(await T(page, t).count(), 0, `${variant} ${t}`)
      assert.equal((await api('POST', `/servers/${id}/unbound/upstream/preview`, { action: 'add', port: 5335 })).status, 409)
      assert.equal((await world()).proofs, 0)
      assert.deepEqual(errors, [])
    } finally { await ctx.close() }
  }
})

test('the card follows the language and fits a phone in both themes', async () => {
  const id = await fresh()
  for (const m of [{ lang: 'nl' }, { mobile: true }, { mobile: true, dark: true, lang: 'nl' }]) {
    const { ctx, page, errors } = await open(id, m)
    try {
      if (m.lang === 'nl') assert.match(await text(page, 'up-mode'), /Uit/)
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
      assert.ok(overflow <= 1, `horizontal overflow ${overflow}px`)
      assert.deepEqual(errors, [])
      await shot(page, `upstream-${m.lang || 'en'}-${m.mobile ? 'mobile' : 'desktop'}-${m.dark ? 'dark' : 'light'}`)
    } finally { await ctx.close() }
  }
})
