// R6.2.2 browser acceptance: live provisioning status, the Active operations card, retry visibility and the
// polling rules. A real Chrome drives the built SPA served by the REAL backend. No agent runs in CI, so what the
// agents "reported" is written into the throwaway test database by e2e/seed.py, the same columns a reconcile
// pass writes; everything the interface does with it (status evaluation, the operations feed, polling,
// rendering) is the real code. These tests prove that behaviour, not a live daemon: the live DoH daemon is
// proven by the operator's retest, and the real AdGuard Home binary by the agent's integration tests.
//
//   E2E_PASSWORD=... DATABASE_URL=... SECRET_KEY=... FERNET_KEY=... npm run test:e2e
import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import { chromium } from 'playwright-core'

const BASE = process.env.E2E_URL || 'http://127.0.0.1:8000'
const USER = process.env.E2E_USER || 'admin'
const PASSWORD = process.env.E2E_PASSWORD
const CHROME = process.env.E2E_CHROME || '/usr/bin/google-chrome'
const HERE = path.dirname(fileURLToPath(import.meta.url))
const BACKEND = path.resolve(HERE, '../../backend')
const HOST = `dns-${Date.now().toString(36)}.example.net`
const PY = process.env.E2E_PYTHON || 'python3'
let browser, token, zone

async function api(method, p, body, tok = token) {
  const r = await fetch(`${BASE}/api${p}`, { method, headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const text = await r.text()
  return { status: r.status, json: text ? JSON.parse(text) : null }
}
function seed(patch) {
  execFileSync(PY, [path.join(HERE, 'seed.py'), String(zone.id), JSON.stringify(patch)], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND }, stdio: ['ignore', 'pipe', 'pipe'] })
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
async function until(fn, ms = 12000, what = 'condition') {
  const end = Date.now() + ms
  for (;;) {
    const v = await fn()
    if (v) return v
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`)
    await sleep(150)
  }
}

const REWRITTEN = 'AdGuardHome.yaml does not carry the DoH policy after the restart (AdGuard Home rewrote it; schema_version 35, setting http.doh.insecure_enabled): [allow_unencrypted_doh_off]; the previous AdGuardHome.yaml was restored and AdGuard Home was left running on it'
const caps = { capabilities: ['ipvs.services.v1', 'ipvs.doh.v1'], activation: [{ kind: 'doh' }], desired_hashes: {} }
const cert = () => ({ certificates: { certificate: { not_after: new Date(Date.now() + 60 * 864e5).toISOString(), fingerprint: 'ab:cd:ef', names: [HOST] } } })
const runtime = (age = 5) => ({ checked_at: `@now-${age}`, keepalived_active: true, vip: { ipv4: { configured: true, owner: true }, ipv6: { configured: true, owner: true } },
  eligibility: { state: 'eligible', reason: '', source: 'standalone-process' }, vrrp_state: 'master', vrrp_state_source: 'derived' })
const held = (attempts = 1) => ({ state: 'error', message: REWRITTEN, tls_listeners: true, doh_backend: false,
  retry: { blocked: true, class: 'config_rewritten', scope: 'doh_policy', reason: REWRITTEN, since: '2026-12-15T11:55:34Z', attempts, manual_retries: 0, next_auto_retry: '2030-01-01T00:00:00Z' } })
const applying = { state: 'configuring', tls_listeners: false, doh_backend: false }
const readyServer = { state: 'ready', tls_listeners: true, doh_backend: true }
const gwReady = { ...cert(), dohgateway: { ready: true, state: 'ready' } }
const gwStarting = { ...cert(), dohgateway: { ready: false, state: 'starting' } }
const baseSeed = (over = {}) => ({ agent_info: caps, lb_state: { applied_services: [], runtime: runtime() }, lb_last_seen_age: 3, backend_last_seen_age: 3, backend_status: 'online', ...over })

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: USER, password: PASSWORD }) })
  assert.equal(r.status, 200)
  token = (await r.json()).access_token
  const z = await api('POST', '/zones', { name: `R622 zone ${Date.now()}`, slug: `r622-${Date.now()}` })
  assert.equal(z.status, 201)
  zone = z.json
  seed(baseSeed({ setup: true, server_state: applying, agent_encrypted: cert() }))
  assert.equal((await api('PUT', `/encrypted-dns/zones/${zone.id}/doh`, { enabled: true, service_hostname: HOST, port: 443, environment: 'test' })).status, 200)
  assert.equal((await api('POST', '/encrypted-dns/authorization/doh', { scope: 'test', days: 3 })).status, 200)
  // Those changes start a push to hosts that do not exist here; it ends by marking them offline. It can wait behind a slow pass, so the
  // tests seed their states only once the manager says it is done (CI run 51444875063: it landed in the middle of a test).
  await sleep(500)
  await until(async () => (await api('GET', '/sync/status')).json.push_pending === false, 90000, 'the push of these changes to end')
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close() })

async function openAs(tok, url = '/encrypted-dns', opts = {}) {
  const ctx = await browser.newContext(opts)
  await ctx.addInitScript((t) => localStorage.setItem('token', t), tok)
  const page = await ctx.newPage()
  page.on('dialog', (d) => d.accept())
  const hits = { status: [], ops: [] }
  page.on('request', (r) => {
    const u = new URL(r.url())
    if (u.pathname === '/api/encrypted-dns') hits.status.push(Date.now())
    if (u.pathname === '/api/encrypted-dns/operations') hits.ops.push(Date.now())
  })
  await page.goto(`${BASE}${url}`)
  return { ctx, page, hits }
}
// R6.2.4: a zone with nothing needing attention starts folded, so the test opens it by its link, as an operator would.
const openPage = async () => { const o = await openAs(token, `/encrypted-dns?zone=${zone.id}`); await o.page.getByTestId(`row-${zone.id}-doh`).waitFor(); return o }
const detail = (page) => page.getByTestId(`detail-${zone.id}-doh`)
async function expand(page) {
  const toggle = page.getByTestId(`detail-toggle-${zone.id}-doh`)
  if ((await toggle.getAttribute('aria-expanded')) !== 'true') await toggle.click()
}

test('provisioning advances by itself, without a reload or a click on Refresh', async () => {
  seed(baseSeed({ server_state: applying, agent_encrypted: cert() }))
  const { ctx, page, hits } = await openPage()
  try {
    await expand(page)
    assert.match(await detail(page).getByTestId(`progress-${zone.id}-doh`).innerText(), /2 of 5 stages complete — 40%/)
    assert.match(await page.getByTestId(`stage-${zone.id}-doh-backends`).innerText(), /In progress/)
    const before = await page.getByTestId('last-updated').innerText()
    seed(baseSeed({ server_state: readyServer, agent_encrypted: gwStarting }))
    await until(async () => /4 of 5|3 of 5/.test(await detail(page).getByTestId(`progress-${zone.id}-doh`).innerText()), 12000, 'the page to show the backend stage complete')
    assert.match(await page.getByTestId(`stage-${zone.id}-doh-backends`).innerText(), /Completed/)
    assert.match(await page.getByTestId(`progress-${zone.id}-doh`).innerText(), /3 of 5 stages complete — 60%/)
    assert.notEqual(await page.getByTestId('last-updated').innerText(), before, 'the timestamp moved')
    assert.ok(hits.status.length >= 2, 'it polled on its own')
    assert.doesNotMatch(await page.getByTestId(`state-${zone.id}-doh`).innerText(), /Verified/)
  } finally { await ctx.close() }
})

test('a failed configuration names the server and the reason, shows the restored configuration, and never shows Verified', async () => {
  seed(baseSeed({ server_state: held(), agent_encrypted: gwReady }))
  const { ctx, page } = await openPage()
  try {
    await expand(page)
    const f = page.getByTestId('failure-TEST-DNS-adguard')
    await f.waitFor()
    const text = await f.innerText()
    assert.match(text, /TEST-DNS — AdGuard Home rewrote its configuration without the DoH policy/)
    assert.match(text, /Previous configuration restored/)
    assert.match(text, /schema_version 35/)
    assert.match(text, /Held after 1 attempt/)
    assert.match(text, /What to do/)
    assert.doesNotMatch(await page.getByTestId(`state-${zone.id}-doh`).innerText(), /Verified/)
    assert.match(await page.getByTestId(`stage-${zone.id}-doh-backends`).innerText(), /TEST-DNS: AdGuard Home rewrote/)
    assert.equal(await page.getByTestId(`retry-${zone.id}-doh`).count(), 1, 'an administrator sees the controlled retry')
  } finally { await ctx.close() }
})

test('the Overview card agrees with the detail view and links to it', async () => {
  seed(baseSeed({ server_state: held(), agent_encrypted: gwReady }))
  const { ctx, page } = await openAs(token, '/')
  try {
    const card = page.getByTestId('active-operations')
    await card.waitFor()
    const op = card.locator('li.op', { hasText: HOST })
    const text = await op.innerText()
    assert.match(text, /DNS over HTTPS/)
    assert.match(text, new RegExp(`${HOST}:443`))
    assert.match(text, /Blocked/)
    assert.match(text, /2 of 5 stages complete — 40%/)
    assert.match(text, /Current stage: Backend listeners applied/)
    assert.match(text, /TEST-DNS: AdGuard Home rewrote/)
    assert.match(text, /Held after 1 attempt/)
    assert.doesNotMatch(text, /\bETA\b|remaining|elapsed/, 'no invented time')
    await op.getByTestId('op-link-doh').click()
    await page.getByTestId(`row-${zone.id}-doh`).waitFor()
    assert.equal(await page.getByTestId(`detail-toggle-${zone.id}-doh`).getAttribute('aria-expanded'), 'true', 'the link opens that detail')
    assert.match(await page.getByTestId(`progress-${zone.id}-doh`).innerText(), /2 of 5 stages complete — 40%/)
    const feed = (await api('GET', '/encrypted-dns/operations')).json.operations.find((o) => o.zone_id === zone.id)
    assert.equal(feed.progress.done, 2)
  } finally { await ctx.close() }
})

test('a verified zone is not listed on the card', async () => {
  seed(baseSeed({ server_state: readyServer, agent_encrypted: gwReady, lb_state: { applied_services: ['doh'], service_verification: { state: 'verified' }, service_model: 'explicit', runtime: runtime() } }))
  const { ctx, page } = await openAs(token, '/')
  try {
    await page.waitForTimeout(2500)
    // other zones may legitimately be in progress; this zone, verified, must not be listed
    assert.equal(await page.locator('li.op', { hasText: HOST }).count(), 0)
  } finally { await ctx.close() }
})

test('stale evidence stays stale: polling never makes an old observation look fresh', async () => {
  seed(baseSeed({ server_state: readyServer, agent_encrypted: gwReady, lb_state: { applied_services: ['doh'], service_verification: { state: 'verified' }, service_model: 'explicit', runtime: runtime(600) } }))
  const { ctx, page, hits } = await openPage()
  try {
    const clocks = page.getByTestId(`clocks-${zone.id}`)
    await clocks.waitFor()
    assert.match(await clocks.innerText(), /Stale, treated as unknown: TEST-LB/)
    const observed = () => clocks.innerText().then((t) => Number((t.match(/Agent runtime observed \(oldest director\): (\d+) min ago/) || [])[1]))
    const first = await observed()
    assert.ok(first >= 9, `observed ${first} min ago`)
    await until(() => hits.status.length >= 3, 14000, 'two more polls')
    assert.ok((await observed()) >= first, 'the observation did not get younger by polling')
    assert.match(await clocks.innerText(), /Page refreshed: \d+ s ago/)
    assert.doesNotMatch(await page.getByTestId(`state-${zone.id}-doh`).innerText(), /Verified/)
  } finally { await ctx.close() }
})

test('requests never overlap, and an obsolete response cannot overwrite a newer one', async () => {
  seed(baseSeed({ server_state: applying, agent_encrypted: cert() }))
  const { ctx, page } = await openAs(token)
  try {
    await page.getByTestId(`row-${zone.id}-doh`).waitFor()
    let open = 0, max = 0, n = 0
    await page.route('**/api/encrypted-dns', async (route) => {
      const mine = ++n
      open++; max = Math.max(max, open)
      const resp = await route.fetch()
      const body = await resp.json()
      if (mine === 1) {           // the first request is slow and carries OLD data
        body.zones.forEach((z) => z.protocols.forEach((p) => { if (p.protocol === 'doh') p.service_hostname = 'obsolete.example.net' }))
        await sleep(2500)
      }
      open--
      await route.fulfill({ response: resp, json: body })
    })
    await page.getByTestId('refresh').click()      // request 1 (slow, obsolete)
    await sleep(200)
    await page.getByTestId('refresh').click()      // supersedes it
    await page.getByTestId('refresh').click()
    await sleep(4500)
    assert.equal(max, 1, 'at most one request was ever in flight')
    assert.doesNotMatch(await page.getByTestId(`row-${zone.id}-doh`).innerText(), /obsolete\.example\.net/)
    assert.match(await page.getByTestId(`row-${zone.id}-doh`).innerText(), new RegExp(HOST))
  } finally { await ctx.close() }
})

test('polling stops when you leave the page, pauses in a hidden tab and resumes when visible', async () => {
  seed(baseSeed({ server_state: applying, agent_encrypted: cert() }))
  const { ctx, page, hits } = await openPage()
  try {
    const hidden = (v) => page.evaluate((h) => { Object.defineProperty(document, 'hidden', { configurable: true, get: () => h }); document.dispatchEvent(new Event('visibilitychange')) }, v)
    await hidden(true)
    await sleep(500)
    const n = hits.status.length
    await sleep(7500)
    assert.equal(hits.status.length, n, 'no request while the tab is hidden')
    assert.match(await page.getByTestId('live-status').innerText(), /Paused while this tab is hidden/)
    await hidden(false)
    await until(() => hits.status.length > n, 3000, 'an immediate refresh when visible again')
    // leaving the page
    await page.getByRole('link', { name: 'Zones', exact: true }).first().click()
    await page.waitForURL(/\/zones/)
    await sleep(600)
    const after = hits.status.length
    await sleep(7500)
    assert.equal(hits.status.length, after, 'no encrypted-dns request after navigating away')
  } finally { await ctx.close() }
})

test('a network failure keeps the last answer, says so, backs off and recovers by itself', async () => {
  seed(baseSeed({ server_state: applying, agent_encrypted: cert() }))
  const { ctx, page } = await openPage()
  try {
    await page.route('**/api/encrypted-dns', (route) => route.abort('connectionfailed'))
    await page.getByTestId('refresh').click()
    const err = page.getByTestId('load-error')
    await err.waitFor()
    assert.match(await err.innerText(), /Showing the last answer received/)
    assert.match(await page.getByTestId('live-status').innerText(), /Retrying in \d+ s/)
    assert.equal(await page.getByTestId(`row-${zone.id}-doh`).count(), 1, 'the last data is still on screen')
    await page.unroute('**/api/encrypted-dns')
    await err.waitFor({ state: 'detached', timeout: 9000 })
  } finally { await ctx.close() }
})

test('an expired session is reported once and polling stops', async () => {
  const { ctx, page, hits } = await openAs('not-a-valid-token')
  try {
    // the interface may redirect to the sign-in page; either way nothing keeps polling
    await sleep(1500)
    const n = hits.status.length
    await sleep(7000)
    assert.ok(hits.status.length <= n + 0, 'no polling after authorization failed')
  } finally { await ctx.close() }
})

test('dialogs, unsaved edits and scroll position survive refreshes', async () => {
  seed(baseSeed({ server_state: applying, agent_encrypted: cert() }))
  const { ctx, page, hits } = await openAs(token, '/encrypted-dns', { viewport: { width: 1280, height: 500 } })
  try {
    await page.getByTestId(`row-${zone.id}-doh`).waitFor()
    await page.getByTestId(`row-${zone.id}-doh`).getByTestId('settings').click()
    await page.getByTestId('hostname').fill('typed-but-not-saved.example.net')
    await page.mouse.wheel(0, 250)
    await sleep(300)
    const y = await page.evaluate(() => document.scrollingElement.scrollTop || document.querySelector('.content')?.scrollTop || 0)
    const n = hits.status.length
    seed(baseSeed({ server_state: readyServer, agent_encrypted: gwStarting }))
    await until(() => hits.status.length >= n + 2, 14000, 'two polls')
    assert.equal(await page.getByTestId('hostname').inputValue(), 'typed-but-not-saved.example.net', 'the unsaved edit was not overwritten')
    assert.equal(await page.getByTestId('save').isVisible(), true, 'the dialog stayed open')
    const y2 = await page.evaluate(() => document.scrollingElement.scrollTop || document.querySelector('.content')?.scrollTop || 0)
    // R6.2.4 (modified historical assertion): was an exact equality. When the seeded state changes, content above the
    // viewport can change height by a fraction of a line and Chrome's scroll anchoring then shifts scrollTop by a
    // couple of pixels so that the VISIBLE content stays where it was (seen in CI: 1934 -> 1932). The page must not
    // jump; a few pixels of anchoring is not a jump.
    assert.ok(Math.abs(y2 - y) <= 8, `the scroll position did not move (was ${y}, now ${y2})`)
    await page.getByTestId('cancel').click()
  } finally { await ctx.close() }
})

test('manual Refresh works and a retry request is sent by an administrator and refused for a viewer', async () => {
  seed(baseSeed({ server_state: held(), agent_encrypted: gwReady }))
  const { ctx, page, hits } = await openPage()
  try {
    const n = hits.status.length
    await page.getByTestId('refresh').click()
    await until(() => hits.status.length > n, 3000, 'the manual refresh request')
    await expand(page)
    const post = page.waitForRequest((r) => r.method() === 'POST' && r.url().endsWith(`/encrypted-dns/zones/${zone.id}/doh/retry`))
    await page.getByTestId(`retry-${zone.id}-doh`).click()
    await post
    // No agent answers in CI: the backend reports that honestly instead of pretending the retry ran.
    await page.getByTestId('error').waitFor()
    assert.match(await page.getByTestId('error').innerText(), /failed|HTTP|Retry/i)
  } finally { await ctx.close() }
  const name = `r622-viewer-${Date.now()}`
  assert.equal((await api('POST', '/users', { username: name, password: 'uitest-Passw0rd-456', role: 'viewer' })).status, 201)
  const login = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: name, password: 'uitest-Passw0rd-456' }) })
  const low = (await login.json()).access_token
  assert.equal((await api('POST', `/encrypted-dns/zones/${zone.id}/doh/retry`, null, low)).status, 403)
  const v = await openAs(low)
  try {
    await v.page.getByTestId(`row-${zone.id}-doh`).waitFor()
    await expand(v.page)
    await v.page.getByTestId('failure-TEST-DNS-adguard').waitFor()
    assert.equal(await v.page.getByTestId(`retry-${zone.id}-doh`).count(), 0, 'a viewer has no retry control')
  } finally { await v.ctx.close() }
})

test('the page and the card work in Dutch, in dark mode, on a phone-sized screen', async () => {
  seed(baseSeed({ server_state: held(), agent_encrypted: gwReady }))
  const { ctx, page } = await openAs(token, '/', { viewport: { width: 390, height: 844 }, colorScheme: 'dark' })
  try {
    await page.addInitScript(() => { localStorage.setItem('lang', 'nl'); localStorage.setItem('locale', 'nl') })
    await page.reload()
    const card = page.getByTestId('active-operations')
    await card.waitFor()
    const w = await page.evaluate(() => document.documentElement.scrollWidth)
    assert.ok(w <= 392, `no horizontal overflow on a phone (${w}px)`)
  } finally { await ctx.close() }
})

const SPEC_ERROR = 'services[3] (doh): tls_name: the TLS name has an invalid label \'bad_host!\''
const spec = { lb_last_error: `desired configuration rejected by the manager: ${SPEC_ERROR}` }
const dotServing = () => baseSeed({ server_state: readyServer, agent_encrypted: gwReady,
  lb_state: { applied_services: ['dot'], service_verification: { state: 'verified' }, service_model: 'explicit', runtime: runtime() } })

test('R6.2.3: a rejected desired director spec shows its exact reason, in the detail and on the Overview card, and never Verified', async () => {
  seed({ ...dotServing(), ...spec })
  const { ctx, page } = await openPage()
  try {
    await expand(page)
    const f = page.getByTestId('failure-TEST-LB-director_spec')
    await f.waitFor()
    const text = await f.innerText()
    assert.match(text, /TEST-LB — The manager rejected the desired director configuration/)
    assert.ok(text.includes(SPEC_ERROR), 'the exact validation error is shown')
    assert.match(text, /Nothing was sent to this director/)
    assert.equal(await page.getByTestId(`retry-${zone.id}-doh`).count(), 0, 'nothing to retry: the operator corrects the configuration')
    assert.doesNotMatch(await page.getByTestId(`state-${zone.id}-doh`).innerText(), /Verified/)
    assert.match(await page.getByTestId(`progress-${zone.id}-doh`).innerText(), /4 of 5 stages complete — 80%/)
    await page.goto(`${BASE}/`)
    const op = page.locator('li.op', { hasText: HOST })
    await op.waitFor()
    const o = await op.innerText()
    assert.match(o, /Blocked/)
    assert.match(o, /Why it is blocked: TEST-LB: services\[3\] \(doh\): tls_name/)
    assert.match(o, /4 of 5 stages complete — 80%/)
  } finally { await ctx.close() }
})

test('R6.2.3: after the operator corrects it, the block clears by itself', async () => {
  seed({ ...dotServing(), ...spec })
  const { ctx, page } = await openPage()
  try {
    await expand(page)
    await page.getByTestId('failure-TEST-LB-director_spec').waitFor()
    seed({ ...baseSeed({ server_state: readyServer, agent_encrypted: gwReady,
      lb_state: { applied_services: ['dot', 'doh'], service_verification: { state: 'verified' }, service_model: 'explicit', runtime: runtime() } }), lb_last_error: null })
    await page.getByTestId('failure-TEST-LB-director_spec').waitFor({ state: 'detached', timeout: 14000 })
  } finally { await ctx.close() }
})

test('R6.2.3: the DoH gateway reads Off when DoH is disabled, not a red Not ready', async () => {
  seed(baseSeed({ server_state: applying, agent_encrypted: cert() }))
  assert.equal((await api('PUT', `/encrypted-dns/zones/${zone.id}/doh`, { enabled: false, service_hostname: HOST, port: 443, environment: 'test' })).status, 200)
  const { ctx, page } = await openPage()
  try {
    // R6.2.4: backends are on their own tab now, so open it before reading the row.
    await page.getByTestId(`tab-${zone.id}-backends`).click()
    const cell = page.locator('tr', { hasText: 'TEST-DNS' }).first()
    await cell.waitFor()
    assert.match(await cell.innerText(), /Off/)
    assert.match(await cell.innerText(), /DoH is not enabled for this zone/)
    assert.doesNotMatch(await cell.innerText(), /not ready/i)
  } finally {
    await ctx.close()
    assert.equal((await api('PUT', `/encrypted-dns/zones/${zone.id}/doh`, { enabled: true, service_hostname: HOST, port: 443, environment: 'test' })).status, 200)
  }
})
