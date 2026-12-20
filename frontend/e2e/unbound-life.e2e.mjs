// R6.3 C7 browser acceptance: updates, release and uninstall of a managed Unbound, on the Resolver tab (Management). The router, the interface and the
// backend are the real code; the host (an AdGuard Home and a mutual-TLS agent signed by the manager's own CA) is the SYNTHETIC fake_upstream_host.py,
// which answers with the agent's own golden documents. Nothing here is a measurement of a real host, a real package or a real rollback.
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
let browser, token, zone, host, ports

async function api(method, p, body, tok = token) {
  const r = await fetch(`${BASE}/api${p}`, { method, headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const t = await r.text()
  return { status: r.status, json: t ? JSON.parse(t) : null }
}
const ctl = async (obj) => fetch(`http://127.0.0.1:${ports.ctl_port}/`, { method: 'POST', body: JSON.stringify(obj) })
const world = async () => (await fetch(`http://127.0.0.1:${ports.ctl_port}/`)).json()
const logged = async (kind) => (await world()).life_log.filter((e) => e[0] === kind)
function seed(patch) {
  return Number(execFileSync(PY, [path.join(HERE, 'seed_unbound_life.py'), String(zone.id), JSON.stringify({ agent_port: ports.agent_port, adguard_port: ports.adguard_port, ...patch })],
    { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim())
}
async function open(id, { tok = token, lang = 'en' } = {}) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1300 } })
  await ctx.addInitScript(([t, l]) => { localStorage.setItem('token', t); localStorage.setItem('lang', l) }, [tok, lang])
  const page = await ctx.newPage()
  const errors = []
  page.on('pageerror', (e) => errors.push(String(e)))
  await page.goto(`${BASE}/servers/${id}?tab=resolver&section=management`)
  await page.getByTestId('life-root').waitFor()
  await page.locator('[data-testid="life-packages"], [data-testid="life-refused"], [data-testid="life-error"]').first().waitFor()
  return { ctx, page, errors }
}
const T = (page, id) => page.getByTestId(id)
const text = async (page, id) => (await T(page, id).innerText())
let n = 0
const fresh = async (variant) => { await ctl({ reset: true }); return seed({ name: `life-${++n}-${Date.now()}`, variant }) }

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })
  assert.equal(r.status, 200)
  token = (await r.json()).access_token
  zone = (await api('POST', '/zones', { name: `C7 life ${Date.now()}`, slug: `c7-${Date.now()}` })).json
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

test('the card lists the packages and reports the unattended-upgrades policy without changing it; checking sends no refresh unless asked', async () => {
  const id = await fresh('managed')
  const { ctx, page, errors } = await open(id)
  try {
    for (const p of ['unbound', 'unbound-anchor', 'dns-root-data']) await T(page, `life-pkg-${p}`).waitFor()
    assert.match(await text(page, 'life-pkg-unbound'), /Security update/)
    assert.match(await text(page, 'life-pkg-dns-root-data'), /Up to date/)
    assert.match(await text(page, 'life-policy'), /unattended-upgrades is installed/)
    await T(page, 'life-check').click()
    await T(page, 'life-check-note').waitFor()
    assert.match(await text(page, 'life-check-note'), /not refreshed/)
    await T(page, 'life-refresh-index').check()
    await T(page, 'life-check').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="life-check-note"]')?.textContent.includes('was refreshed'))
    assert.deepEqual((await logged('check')).map((e) => e[1]), [{ refresh: false }, { refresh: true }])
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('an update: the preview shows exact versions and the rollback statement; approval sends only the hash; the outcome is read back', async () => {
  const id = await fresh('managed')
  const { ctx, page, errors } = await open(id)
  try {
    await T(page, 'life-preview-update').click()
    await T(page, 'life-plan').waitFor()
    assert.match(await text(page, 'life-plan-unbound'), /1\.19\.2-1ubuntu3\.3.*1\.19\.2-1ubuntu3\.12/s)
    assert.match(await text(page, 'life-plan-unbound'), /A package rollback is available \(simulated, not guaranteed\)/)
    assert.equal(await T(page, 'life-plan-dns-root-data').count(), 0, 'a package without an update is not touched')
    assert.match(await text(page, 'life-package-rollback'), /not guaranteed/)
    await T(page, 'life-approve').click()
    await T(page, 'life-open').waitFor()
    const apply = (await logged('apply'))[0][1]
    assert.deepEqual(Object.keys(apply).sort(), ['approved_by', 'confirm', 'kind', 'operation_id', 'preview_hash'])
    assert.equal(await T(page, 'life-approve').count(), 0, 'no second action while one runs')
    await ctl({ life_finish: { id: apply.operation_id, as: 'done' } })
    await page.waitForSelector(`[data-testid="life-op-${apply.operation_id}"][data-outcome="done"]`, { timeout: 20000 })
    assert.equal(await T(page, 'life-open').count(), 0)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('when no package rollback is available the preview says so, and a failed update is shown as a failure with what the host did', async () => {
  const id = await fresh('managed')
  await ctl({ life_preview: 'preview_update_no_rollback' })
  const { ctx, page, errors } = await open(id)
  try {
    await T(page, 'life-preview-update').click()
    await T(page, 'life-plan').waitFor()
    assert.match(await text(page, 'life-plan-unbound'), /No package rollback available/)
    assert.match(await text(page, 'life-package-rollback'), /not available/)
    assert.ok((await text(page, 'life-warnings')).includes('rollback is not available'))
    await T(page, 'life-approve').click()
    await T(page, 'life-open').waitFor()
    const op = (await logged('apply'))[0][1].operation_id
    await ctl({ life_finish: { id: op, as: 'rolled_back' } })
    await page.waitForSelector(`[data-testid="life-op-${op}"][data-outcome="rolled_back"]`, { timeout: 20000 })
    assert.match(await text(page, `life-op-${op}`), /Failed and rolled back/)
    assert.match(await text(page, 'life-op-rollback'), /previous package versions installed again/)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('a stale plan is refused by the host and nothing is run', async () => {
  const id = await fresh('managed')
  const { ctx, page } = await open(id)
  try {
    await T(page, 'life-preview-update').click()
    await T(page, 'life-plan').waitFor()
    await ctl({ life_stale: true })
    await T(page, 'life-approve').click()
    await T(page, 'life-error').waitFor()
    assert.match(await text(page, 'life-error'), /changed/)
    assert.equal(await T(page, 'life-open').count(), 0)
  } finally { await ctx.close() }
})

test('uninstall: needs the desired state off first, then the typed phrase; withdrawing removes nothing', async () => {
  const id = await fresh('managed')
  const { ctx, page, errors } = await open(id)
  try {
    await T(page, 'life-preview-uninstall').click()
    await T(page, 'life-refusals').waitFor()
    assert.match(await text(page, 'life-refusals'), /desired state/)
    assert.equal(await T(page, 'life-approve').isDisabled(), true)
    await T(page, 'life-withdraw').click()
    await T(page, 'life-withdrawn').waitFor()
    assert.deepEqual((await logged('put_spec')).map((e) => e[1]), [{ enabled: false, requires: ['resolver.unbound.install.v1'] }])
    assert.equal((await logged('apply')).length, 0, 'withdrawing removes nothing')
    await T(page, 'life-confirm').waitFor()
    assert.match(await text(page, 'life-remove'), /unbound/)
    assert.equal(await T(page, 'life-approve').isDisabled(), true, 'the phrase has not been typed')
    await T(page, 'life-confirm').fill('yes')
    assert.equal(await T(page, 'life-approve').isDisabled(), true)
    await T(page, 'life-confirm').fill('uninstall unbound')
    assert.equal(await T(page, 'life-approve').isDisabled(), false)
    await T(page, 'life-approve').click()
    await T(page, 'life-open').waitFor()
    const op = (await logged('apply'))[0][1]
    assert.equal(op.kind, 'uninstall')
    assert.equal(op.confirm, 'uninstall unbound')
    await ctl({ life_finish: { id: op.operation_id, as: 'done' } })
    await page.waitForFunction(() => !document.querySelector('[data-testid="life-packages"]'), null, { timeout: 25000 })
    const v = (await api('GET', `/servers/${id}/unbound/lifecycle`)).json
    assert.equal(v.available, false)
    assert.equal(v.refusal, 'not_managed')
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('DoT or an AdGuard Home upstream block ending the installation', async () => {
  for (const variant of ['dot', 'upstream']) {
    const id = await fresh(variant)
    const { ctx, page } = await open(id)
    try {
      await T(page, 'life-preview-release').click()
      await T(page, 'life-preview').waitFor()
      assert.equal(await T(page, 'life-withdraw').isDisabled(), true, variant)
      await T(page, 'life-blockers').waitFor()
      assert.equal((await logged('put_spec')).length, 0)
    } finally { await ctx.close() }
  }
})

test('a viewer sees the packages but has no controls, and the server refuses the actions', async () => {
  const id = await fresh('managed')
  const name = `life-viewer-${Date.now()}`
  assert.equal((await api('POST', '/users', { username: name, password: 'viewer-Passw0rd-123', role: 'viewer' })).status, 201)
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: name, password: 'viewer-Passw0rd-123' }) })
  const vt = (await r.json()).access_token
  const { ctx: c0 } = await open(id) // an administrator's visit reads the package state once; a viewer only sees what was read
  await c0.close()
  const { ctx, page } = await open(id, { tok: vt })
  try {
    await T(page, 'life-pkg-unbound').waitFor()
    assert.equal(await T(page, 'life-actions').count(), 0)
    assert.equal(await T(page, 'life-check').isDisabled(), true)
    assert.equal((await api('POST', `/servers/${id}/unbound/lifecycle/preview`, { kind: 'update' }, vt)).status, 403)
  } finally { await ctx.close() }
})

test('an agent without the lifecycle capability is never called and the card says why', async () => {
  const id = await fresh('oldagent')
  const { ctx, page } = await open(id)
  try {
    await T(page, 'life-refused').waitFor()
    assert.match(await text(page, 'life-refused'), /update the agent first/)
    assert.equal((await world()).life_log.length, 0)
  } finally { await ctx.close() }
})

test('the Dutch interface shows the card and the confirmation in Dutch', async () => {
  const id = await fresh('managed')
  const { ctx, page } = await open(id, { lang: 'nl' })
  try {
    assert.match(await text(page, 'life-root'), /Updates, vrijgeven en verwijderen/)
    await T(page, 'life-preview-update').click()
    await T(page, 'life-plan').waitFor()
    assert.match(await text(page, 'life-plan-unbound'), /Een pakket-rollback is beschikbaar/)
  } finally { await ctx.close() }
})
