// R6.4.3 browser acceptance: distributing a certificate. The interface, the backend and the rollout logic are the real code; the hosts are
// SYNTHETIC (serve_delivery.py) and so is every certificate. This file starts its own backend with delivery switched on, because the shared
// one keeps the shipped default, which is off (certificates.e2e.mjs checks that).
import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { chromium } from 'playwright-core'

const PORT = 8017
const BASE = `http://127.0.0.1:${PORT}`
const PASSWORD = 'delivery-Passw0rd-123'
const CHROME = process.env.E2E_CHROME || '/usr/bin/google-chrome'
const HERE = path.dirname(fileURLToPath(import.meta.url))
const BACKEND = path.resolve(HERE, '../../backend')
const PY = process.env.E2E_PYTHON || 'python3'
let browser, server, token, dir, seedData, source, cid, hosts

async function api(method, p, body, tok = token) {
  const r = await fetch(`${BASE}/api${p}`, { method, headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const t = await r.text()
  return { status: r.status, json: t ? JSON.parse(t) : null }
}
const host = async (name, patch = {}) => (await fetch(`${BASE}/__host/${name}`, { method: 'POST', body: JSON.stringify(patch) })).json()
const push = (b) => fetch(`${BASE}/api/certificates/import/${source.id}`, { method: 'POST', headers: { authorization: `Bearer ${source.token}`, 'content-type': 'application/json' }, body: JSON.stringify(b) })
const delivery = async () => (await api('GET', `/certificates/${cid}/delivery`)).json
const T = (page, id) => page.getByTestId(id)
async function until(f, what) {
  for (let i = 0; i < 100; i++) { if (await f()) return; await new Promise((r) => setTimeout(r, 200)) }
  throw new Error(`timed out waiting for ${what}: ${JSON.stringify(await delivery())}`)
}
const row = (page, name) => page.getByTestId('host-row').filter({ hasText: name })

async function open(tok = token, lang = 'en') {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 1300 } })
  await ctx.addInitScript(([t, l]) => { localStorage.setItem('token', t); localStorage.setItem('lang', l) }, [tok, lang])
  const page = await ctx.newPage()
  const errors = [], bodies = []
  page.on('pageerror', (e) => errors.push(String(e)))
  page.on('dialog', (d) => d.accept())
  page.on('response', async (r) => { if (r.url().includes('/api/')) { try { bodies.push(await r.text()) } catch { /* redirects */ } } })
  await page.goto(`${BASE}/certificates`)
  await T(page, 'cert-open').first().click()
  await T(page, 'delivery').waitFor()
  return { ctx, page, errors, bodies }
}

before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aa-delivery-'))
  const secret = (n) => execFileSync(PY, ['-c', n]).toString().trim()
  const env = {
    ...process.env, PYTHONPATH: BACKEND, DATABASE_URL: `sqlite:///${dir}/db.sqlite`, PKI_DIR: `${dir}/pki`, ADMIN_USERNAME: 'admin', ADMIN_PASSWORD: PASSWORD,
    SECRET_KEY: secret('import secrets; print(secrets.token_urlsafe(48))'),
    FERNET_KEY: secret('from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'),
    SYNC_INTERVAL_SECONDS: '86400', ENCRYPTED_DNS_RELEASE_LOCK: 'false', CERTIFICATE_DELIVERY_ENABLED: 'true',
  }
  server = spawn(PY, [path.join(HERE, 'serve_delivery.py'), String(PORT)], { cwd: BACKEND, env, stdio: ['ignore', 'ignore', 'inherit'] })
  for (let i = 0; ; i++) {
    try { if ((await fetch(`${BASE}/api/health`)).ok) break } catch { /* starting */ }
    assert.ok(i < 100, 'the delivery backend did not start')
    await new Promise((r) => setTimeout(r, 300))
  }
  token = (await (await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })).json()).access_token
  const seed = () => JSON.parse(execFileSync(PY, [path.join(HERE, 'seed_certificates.py')], { cwd: BACKEND, env, stdio: ['ignore', 'pipe', 'pipe'] }).toString().trim())
  seedData = seed()
  hosts = [{ id: seedData.ok_server, name: seedData.ok_name }]
  while (hosts.length < 3) {                 // the seed names hosts by the second
    await new Promise((r) => setTimeout(r, 1100))
    const s = seed()
    hosts.push({ id: s.ok_server, name: s.ok_name })
  }
  source = (await api('POST', '/certificates/sources', { name: 's', ip_allow: ['127.0.0.1/32'], name_allow: seedData.names, trust_anchors_pem: seedData.root })).json
  const r = await push(seedData.first)
  assert.equal(r.status, 200)
  cid = (await r.json()).certificate_id
  for (const h of hosts) assert.equal((await api('POST', `/certificates/${cid}/assignments`, { server_id: h.id, consumers: ['adguard_tls'] })).status, 201)
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close(); server?.kill(); if (dir) fs.rmSync(dir, { recursive: true, force: true }) })

test('nothing is sent until an administrator starts it; then one host goes first and the rest follow', async () => {
  await new Promise((r) => setTimeout(r, 1500))
  for (const h of hosts) assert.equal((await host(h.name)).keys, 0)
  const { ctx, page, errors, bodies } = await open()
  try {
    assert.equal(await T(page, 'delivery-notice').count(), 0, 'the "not enabled" notice is gone')
    assert.equal(await T(page, 'rollout-start').isDisabled(), true, 'a first host must be chosen')
    await T(page, 'canary').selectOption({ label: hosts[1].name })
    await T(page, 'rollout-start').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="rollout-state"]')?.textContent === 'Completed', null, { timeout: 20000 })
    assert.deepEqual(await T(page, 'host-state').allInnerTexts(), ['Verified', 'Verified', 'Verified'])
    await row(page, hosts[1].name).getByTestId('host-details').click()
    assert.match(await T(page, 'host-detail').innerText(), /DoT IPv4: serves this certificate[\s\S]*DoT IPv6: serves this certificate/)
    for (const h of hosts) assert.equal((await host(h.name)).keys, 1)
    const key = seedData.first.privkey_pem.split('\n')[1]
    assert.ok(!(await page.content()).includes(key) && !bodies.join('\n').includes(key) && !bodies.join('\n').includes('PRIVATE KEY'), 'no key in the page or an answer')
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('a first host that does not accept the renewal pauses everything, says why, and can be tried again', async () => {
  await host(hosts[0].name, { fail: 'not_served' })
  assert.equal((await push(seedData.second)).status, 200)
  const { ctx, page, errors } = await open()
  try {
    assert.match(await T(page, 'delivery-generations').innerText(), /generation 1[\s\S]*Generation 2 is waiting/)
    await T(page, 'canary').selectOption({ label: hosts[0].name })
    await T(page, 'rollout-start').click()
    await T(page, 'rollout-reason').waitFor()
    assert.match(await T(page, 'rollout-reason').innerText(), /No other host received it/)
    assert.match(await row(page, hosts[0].name).innerText(), /Failed[\s\S]*did not present the new certificate/)
    await row(page, hosts[0].name).getByTestId('host-details').click()
    assert.match(await T(page, 'host-detail').innerText(), /previous certificate is back, and this was checked/)
    assert.equal((await host(hosts[1].name)).keys, 1, 'the others received nothing')
    await host(hosts[0].name, { fail: null })
    await T(page, 'rollout-resume').click()
    await page.waitForFunction(() => document.querySelector('[data-testid="rollout-state"]')?.textContent === 'Completed', null, { timeout: 20000 })
    assert.equal((await delivery()).approved_generation, 2)
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('an offline host is shown as such and recovers with the approved certificate', async () => {
  const c = hosts[2]
  await host(c.name, { online: false })
  assert.equal((await api('POST', `/certificates/${cid}/rollout`, { without_canary: true, batch_size: 3 })).status, 201)
  await until(async () => (await delivery()).rollout.state === 'completed', 'the rollout to finish without the offline host')
  const { ctx, page } = await open()
  try {
    assert.match(await row(page, c.name).innerText(), /Offline[\s\S]*since/)
    assert.match(await T(page, 'rollout').innerText(), /1 offline/)
    await host(c.name, { online: true })
    await until(async () => (await delivery()).hosts.find((h) => h.server_id === c.id).state === 'verified', 'the host to recover')
  } finally { await ctx.close() }
})

test('files of another writer are replaced only after their fingerprint was typed', async () => {
  const theirs = 'c'.repeat(64), h = hosts[0]
  await host(h.name, { existing: theirs })
  const { ctx, page, errors } = await open()
  try {
    await row(page, h.name).getByTestId('host-details').click()
    await T(page, 'mirror-on').click()
    await T(page, 'takeover').waitFor({ timeout: 20000 })
    assert.match(await T(page, 'mirror-state').innerText(), /belong to something else/)
    assert.equal(await T(page, 'takeover-submit').isDisabled(), true)
    await T(page, 'takeover').fill('d'.repeat(64))
    assert.equal(await T(page, 'takeover-submit').isDisabled(), true)
    await T(page, 'takeover').fill(theirs)
    await T(page, 'takeover-submit').click()
    await page.waitForFunction(() => /Up to date/.test(document.querySelector('[data-testid="mirror-state"]')?.textContent || ''), null, { timeout: 20000 })
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})

test('a viewer sees the state and no control, and the page works in Dutch', async () => {
  await api('POST', '/users', { username: 'looker', password: 'uitest-Passw0rd-456', role: 'viewer' })
  const low = (await (await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'looker', password: 'uitest-Passw0rd-456' }) })).json()).access_token
  assert.equal((await api('POST', `/certificates/${cid}/rollout`, { without_canary: true }, low)).status, 403)
  const { ctx, page, errors } = await open(low, 'nl')
  try {
    for (const id of ['rollout-start', 'canary', 'auto', 'stop-all', 'host-retry']) assert.equal(await T(page, id).count(), 0, id)
    assert.match(await T(page, 'delivery').innerText(), /Verspreiding[\s\S]*Goedgekeurd voor alle geautoriseerde hosts/)
    assert.ok((await T(page, 'host-state').allInnerTexts()).every((s) => s === 'Gecontroleerd' || s === 'Geverifieerd'), (await T(page, 'host-state').allInnerTexts()).join())
    assert.deepEqual(errors, [])
  } finally { await ctx.close() }
})
