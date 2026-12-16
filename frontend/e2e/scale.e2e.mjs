// R6.2.4 frontend scalability acceptance. SYNTHETIC fixtures (e2e/scale-fixtures.mjs + seed_scale.py): four zones of
// very different size, written as what fake agents reported. A real Chrome drives the built SPA against the real
// backend. This proves how the page behaves with many hosts; it is not live evidence.
import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import path from 'node:path'
import fs from 'node:fs'
import { chromium } from 'playwright-core'
import { fixtures, HOST, HOST_OTHER } from './scale-fixtures.mjs'

const BASE = process.env.E2E_URL || 'http://127.0.0.1:8000'
const PASSWORD = process.env.E2E_PASSWORD
const CHROME = process.env.E2E_CHROME || '/usr/bin/google-chrome'
const HERE = path.dirname(fileURLToPath(import.meta.url))
const BACKEND = path.resolve(HERE, '../../backend')
const PY = process.env.E2E_PYTHON || 'python3'
const SHOTS = process.env.E2E_SHOTS
let browser, token
const Z = {}

async function api(method, p, body) {
  const r = await fetch(`${BASE}/api${p}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const t = await r.text()
  return { status: r.status, json: t ? JSON.parse(t) : null }
}
function seedZone(name, extra = {}) {
  const spec = { ...fixtures()[name], host: HOST, ...extra }
  execFileSync(PY, [path.join(HERE, 'seed_scale.py'), String(Z[name]), JSON.stringify(spec)], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND, PYTHONWARNINGS: 'ignore' }, stdio: 'pipe' })
}
const seedAll = () => { for (const n of Object.keys(Z)) seedZone(n) }   // the manager's own probe marks fake agents offline: state what they report, again
function seedMgmt(zone, mgmt) {
  execFileSync(PY, [path.join(HERE, 'seed_scale.py'), String(Z[zone]), JSON.stringify({ mgmt_only: true, mgmt })], { cwd: BACKEND, env: { ...process.env, PYTHONPATH: BACKEND, PYTHONWARNINGS: 'ignore' }, stdio: 'pipe' })
}
async function saveDialog(page) {
  await page.getByTestId('mgmt-save').click()
  await page.getByTestId('mgmt-dialog').waitFor({ state: 'detached' })   // closed only after the API accepted it
  await page.waitForLoadState('networkidle')
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
async function until(fn, ms = 12000, what = 'condition') {
  const end = Date.now() + ms
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) throw new Error(`timed out waiting for ${what}`); await sleep(150) }
}
async function open(opts = {}, url = '/encrypted-dns') {
  const onPage = url.startsWith('/encrypted-dns')
  const { theme = 'light', ...rest } = opts
  const ctx = await browser.newContext({ colorScheme: theme, viewport: { width: 1360, height: 900 }, ...rest })
  await ctx.addInitScript(([t, th]) => { localStorage.setItem('token', t); localStorage.setItem('theme', th); sessionStorage.clear() }, [token, theme])
  const page = await ctx.newPage()
  page.on('dialog', (d) => d.accept())
  await page.goto(`${BASE}${url}`)
  if (onPage) await page.getByTestId(`zone-${Z.TEST}`).waitFor()
  return { ctx, page }
}
const open_ = async (page, zone) => { const t = page.getByTestId(`zone-toggle-${Z[zone]}`); if ((await t.getAttribute('aria-expanded')) !== 'true') await t.click() }
const tab = async (page, zone, k) => { await open_(page, zone); await page.getByTestId(`tab-${Z[zone]}-${k}`).click() }
const shot = async (page, name) => { if (SHOTS) { fs.mkdirSync(SHOTS, { recursive: true }); await page.waitForTimeout(400); await page.screenshot({ path: path.join(SHOTS, `${name}.png`), fullPage: true }) } }

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: 'admin', password: PASSWORD }) })
  token = (await r.json()).access_token
  const sfx = Date.now().toString(36)
  for (const n of Object.keys(fixtures())) {
    const z = await api('POST', '/zones', { name: `${n} ${sfx}`, slug: `${n.toLowerCase()}-s-${sfx}` })
    assert.equal(z.status, 201); Z[n] = z.json.id
  }
  seedAll()
  for (const p of ['dot', 'doh', 'doq']) await api('POST', `/encrypted-dns/authorization/${p}`, { scope: 'test', days: 3 })
  for (const n of ['TEST', 'LAB', 'LAN']) for (const p of ['dot', 'doh', 'doq']) {
    const host = n === 'LAN' && p === 'doh' ? HOST_OTHER : HOST
    assert.equal((await api('PUT', `/encrypted-dns/zones/${Z[n]}/${p}`, { enabled: true, service_hostname: host, port: 0, environment: 'test' })).status, 200)
  }
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close() })

test('compact start: healthy zones are folded, zones that need attention are open, and the page is short', async () => {
  seedAll()
  const { ctx, page } = await open()
  try {
    const ex = (n) => page.getByTestId(`zone-toggle-${Z[n]}`).getAttribute('aria-expanded')
    assert.equal(await ex('TEST'), 'false', 'a healthy zone starts folded')
    for (const n of ['CLEAN', 'LAB', 'LAN']) assert.equal(await ex(n), 'true', `${n} needs attention`)
    const total = Number((await page.getByTestId('page-summary').innerText()).match(/(\d+)\s+zones?/)[1])
    assert.ok(total >= 4, `the summary counts every zone, at least ours: ${total}`)
    await page.getByTestId('collapse-all').click()
    let sum = 0
    for (const n of Object.keys(Z)) { const b = await page.getByTestId(`zone-${Z[n]}`).boundingBox(); assert.ok(b.height < 190, `${n} header is compact (${b.height}px)`); sum += b.height }
    assert.ok(sum < 4 * 190, `four folded zones take ${sum}px together`)
    await shot(page, 'multi-zone-collapsed-desktop-light')
  } finally { await ctx.close() }
})

test('folding a zone never hides what is wrong with it', async () => {
  seedAll()
  const { ctx, page } = await open()
  try {
    await page.getByTestId('collapse-all').click()
    const attn = (n) => page.getByTestId(`attn-${Z[n]}`)
    assert.match(await attn('CLEAN').innerText(), /VIP owner unconfirmed/)
    assert.match(await attn('LAB').innerText(), /Stale evidence/)
    const lan = await attn('LAN').innerText()
    assert.match(lan, /AdGuard Home rewrote|Provisioning failure|DNS over HTTPS/)
    assert.match(lan, /Certificate attention/)
    assert.equal(await attn('TEST').count(), 0, 'a healthy zone shows no warning chips')
    assert.match(await page.getByTestId(`health-${Z.TEST}`).innerText(), /Healthy/)
    assert.doesNotMatch(await page.getByTestId(`health-${Z.CLEAN}`).innerText(), /Healthy/, 'unknown evidence is never healthy')
    // expand one zone: the others stay folded
    await page.getByTestId(`zone-toggle-${Z.LAB}`).click()
    assert.equal(await page.getByTestId(`zone-toggle-${Z.LAN}`).getAttribute('aria-expanded'), 'false')
    await page.getByTestId('expand-all').click()
    assert.equal(await page.getByTestId(`zone-toggle-${Z.TEST}`).getAttribute('aria-expanded'), 'true')
  } finally { await ctx.close() }
})

test('inventories scale: tabs, search, filters, stale and unknown evidence', async () => {
  seedAll()
  const { ctx, page } = await open()
  try {
    await tab(page, 'LAB', 'backends')
    assert.equal(await page.getByTestId(`zone-${Z.LAB}`).locator('tbody tr[data-testid^="backend-"]').count(), 4)
    await page.getByTestId(`bsearch-${Z.LAB}`).fill('LAB-DNS-2')
    assert.match(await page.getByTestId(`bcount-${Z.LAB}`).innerText(), /1 of 4/)
    await page.getByTestId(`bsearch-${Z.LAB}`).fill('10.0.2.12')
    assert.match(await page.getByTestId(`bcount-${Z.LAB}`).innerText(), /1 of 4/, 'search matches addresses')
    await page.getByTestId(`bsearch-${Z.LAB}`).fill('')
    await page.getByTestId(`bfilter-${Z.LAB}`).selectOption('offline')
    assert.equal(await page.getByTestId('backend-LAB-DNS-3').count(), 1)
    assert.equal(await page.getByTestId('backend-LAB-DNS-1').count(), 0)
    await page.getByTestId(`bfilter-${Z.LAB}`).selectOption('attention')
    assert.ok((await page.getByTestId(`bcount-${Z.LAB}`).innerText()).match(/(\d) of 4/)[1] >= 2)
    await tab(page, 'LAB', 'directors')
    assert.equal(await page.getByTestId(`zone-${Z.LAB}`).locator('tbody tr[data-testid^="director-"]').count(), 3)
    assert.match(await page.getByTestId('fresh-LAB-LB-3').innerText(), /stale/i, 'old evidence is labelled stale')
    assert.match(await page.getByTestId('fresh-LAB-LB-1').innerText(), /ago/)
    assert.match(await page.getByTestId('director-LAB-LB-1').innerText(), /derived, not read from keepalived/)
    await page.getByTestId(`dsearch-${Z.LAB}`).fill('LB-2')
    assert.match(await page.getByTestId(`dcount-${Z.LAB}`).innerText(), /1 of 3/)
    await tab(page, 'LAN', 'backends')
    assert.equal(await page.getByTestId(`zone-${Z.LAN}`).locator('tbody tr[data-testid^="backend-"]').count(), 6)
    await shot(page, 'backends-inventory-lan-desktop-light')
    await tab(page, 'LAN', 'directors')
    await shot(page, 'directors-inventory-lan-desktop-light')
  } finally { await ctx.close() }
})

test('certificates are grouped by backend without hiding a failing protocol', async () => {
  seedAll()
  const { ctx, page } = await open()
  try {
    await tab(page, 'TEST', 'certificates')
    const row = page.getByTestId(`cert-${Z.TEST}-TEST-DNS-1`)
    assert.match(await row.innerText(), /DNS over TLS, DNS over HTTPS, DNS over QUIC/)
    assert.equal(await page.getByTestId(`zone-${Z.TEST}`).locator('tbody tr[data-testid^="cert-"][data-testid$="TEST-DNS-1"]').count(), 1, 'one row for the shared certificate')
    await tab(page, 'LAN', 'certificates')
    await page.getByTestId(`cdiag-${Z.LAN}-LAN-DNS-1`).click()
    const doh = page.getByTestId(`cert-${Z.LAN}-LAN-DNS-1-doh`)
    await doh.waitFor()
    assert.match(await doh.innerText(), /does not cover/, 'the DoH name problem is shown on its own protocol')
    assert.doesNotMatch(await page.getByTestId(`cert-${Z.LAN}-LAN-DNS-1-dot`).innerText(), /does not cover/)
    assert.match(await page.getByTestId(`cert-${Z.LAN}-LAN-DNS-1`).innerText(), /protocols differ/, 'the grouped row says the protocols differ, and the details were open without a click')
    assert.match(await page.getByTestId(`cert-${Z.LAN}-LAN-DNS-2`).innerText(), /4 ?days|\b4\b/, 'a near-expiry certificate is shown')
    await shot(page, 'certificates-lan-desktop-light')
  } finally { await ctx.close() }
})

test('a refresh keeps tabs, search, filters, open diagnostics and scroll; nothing is rebuilt', async () => {
  seedAll()
  const { ctx, page } = await open()
  try {
    await tab(page, 'LAB', 'backends')
    await page.getByTestId(`bsearch-${Z.LAB}`).fill('LAB-DNS')
    await page.getByTestId(`bfilter-${Z.LAB}`).selectOption('all')
    await page.getByTestId('bdiag-LAB-DNS-2').click()
    await page.getByTestId('bdiag-body-LAB-DNS-2').waitFor()
    await page.getByTestId(`zone-toggle-${Z.LAN}`).click()          // an explicit operator choice: LAN folded
    await page.evaluate(() => window.scrollTo(0, 330))
    await page.getByTestId('backend-LAB-DNS-2').evaluate((n) => n.setAttribute('data-keep', '1'))
    const y0 = await page.evaluate(() => window.scrollY)
    const before = await page.getByTestId('last-updated').innerText()
    seedZone('LAB', { backends: fixtures().LAB.backends.map((b) => ({ ...b, online: true, state: 'ready' })) })   // something really changed
    await page.getByTestId('refresh').evaluate((b) => b.click())   // a real click would first scroll the button into view: that would be the test moving the page
    await until(async () => (await page.getByTestId('last-updated').innerText()) !== before, 8000, 'a refresh')
    await sleep(800)
    assert.equal(await page.getByTestId(`tab-${Z.LAB}-backends`).getAttribute('aria-selected'), 'true')
    assert.equal(await page.getByTestId(`bsearch-${Z.LAB}`).inputValue(), 'LAB-DNS')
    assert.equal(await page.getByTestId('bdiag-body-LAB-DNS-2').count(), 1, 'open diagnostics stay open')
    assert.equal(await page.getByTestId(`zone-toggle-${Z.LAN}`).getAttribute('aria-expanded'), 'false', 'a folded zone stays folded')
    assert.equal(await page.getByTestId('backend-LAB-DNS-2').getAttribute('data-keep'), '1', 'the row was updated in place, not rebuilt')
    const y1 = await page.evaluate(() => window.scrollY)
    assert.ok(Math.abs(y1 - y0) < 40, `scroll position kept (was ${y0}, now ${y1}, page ${await page.evaluate(() => document.documentElement.scrollHeight)}px)`)
    assert.equal(await page.getByTestId('load-error').count(), 0)
    assert.equal(await page.locator('text=/^Loading/').count(), 0, 'no loading placeholder came back')
    // the data really changed underneath: LAB-DNS-3 is online now
    assert.match(await page.getByTestId('backend-LAB-DNS-3').innerText(), /online|ready/i)
    // Documented limitation: the view state lives in memory. A full browser reload starts from the defaults again
    // (only the ?zone=&protocol= link is honoured). The automatic refresh above is what keeps the operator's place.
    await page.reload()
    await page.getByTestId(`zone-${Z.TEST}`).waitFor()
    assert.equal(await page.getByTestId(`tab-${Z.LAB}-overview`).getAttribute('aria-selected'), 'true', 'a reload starts from the default tab')
    assert.equal(await page.getByTestId(`bsearch-${Z.LAB}`).count(), 0)
  } finally { await ctx.close() }
})

test('active operations are visible without opening anything, and a held failure can be retried from the Overview', async () => {
  seedAll()
  const { ctx, page } = await open()
  try {
    const now = page.getByTestId(`now-${Z.LAB}-doh`)
    await now.waitFor()
    assert.match(await now.innerText(), /Now: /, 'the current stage is on screen without a click')
    assert.match(await page.getByTestId(`zone-${Z.LAB}`).innerText(), /stages complete|\d of 5/)
    await ctx.close()
  } catch (e) { await ctx.close(); throw e }
  const o = await open({}, '/')
  try {
    const card = o.page.getByTestId('active-operations')
    await card.waitFor()
    const text = await card.innerText()
    assert.match(text, /LAN/)
    assert.match(text, /Why it is blocked/)
    assert.equal(await o.page.getByTestId('op-retry-doh').count() >= 1, true, 'Retry is offered on a held failure')
    await shot(o.page, 'active-operations-overview-desktop-light')
  } finally { await o.ctx.close() }
})

// ---- contrast: WCAG ratio of the real rendered colours, in both themes -------------------------------------------
async function contrast(page, selector) {
  return page.evaluate((sel) => {
    const parse = (c) => { const m = c.match(/rgba?\(([^)]+)\)/); if (!m) return null; const p = m[1].split(/[ ,/]+/).filter(Boolean).map(Number); return { r: p[0], g: p[1], b: p[2], a: p[3] ?? 1 } }
    const over = (top, bot) => ({ r: top.r * top.a + bot.r * (1 - top.a), g: top.g * top.a + bot.g * (1 - top.a), b: top.b * top.a + bot.b * (1 - top.a), a: 1 })
    const lum = ({ r, g, b }) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4 }; return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b) }
    const out = []
    for (const el of document.querySelectorAll(sel)) {
      if (!el.offsetParent || !el.textContent.trim()) continue
      let bg = { r: 255, g: 255, b: 255, a: 1 }, chain = []
      for (let n = el; n; n = n.parentElement) chain.push(parse(getComputedStyle(n).backgroundColor))
      for (const c of chain.reverse()) if (c && c.a > 0) bg = over(c, bg)
      const fg = over(parse(getComputedStyle(el).color), bg)
      const [l1, l2] = [lum(fg), lum(bg)].sort((a, b) => b - a)
      out.push({ text: el.textContent.trim().slice(0, 40), ratio: (l1 + 0.05) / (l2 + 0.05) })
    }
    return out
  }, selector)
}

for (const theme of ['light', 'dark']) {
  test(`${theme} mode: warnings, errors, chips, headers and diagnostics are readable`, async () => {
    seedAll()
    const { ctx, page } = await open({ theme })
    try {
      await tab(page, 'LAN', 'overview')
      await page.getByTestId(`detail-toggle-${Z.LAN}-doh`).click()
      await page.getByTestId(`plain-dns-unknown`).first().waitFor()
      const sels = ['[data-testid="plain-dns-unknown"]', '.alert-error', '.failure .reason', '.attn .chip', '.chip', 'th', '.badge', '.hint', '.muted', '.tab', `[data-testid="health-${Z.CLEAN}"]`]
      const bad = []
      for (const s of sels) for (const r of await contrast(page, s)) if (r.ratio < 4.5) bad.push(`${s} "${r.text}" ${r.ratio.toFixed(2)}`)
      assert.deepEqual(bad.slice(0, 12), [], `${theme}: low contrast`)
      await shot(page, `multi-zone-expanded-desktop-${theme}`)
    } finally { await ctx.close() }
  })
}

for (const theme of ['light', 'dark']) {
  test(`mobile ${theme}: no sideways page scroll, controls reachable`, async () => {
    seedAll()
    const { ctx, page } = await open({ theme, viewport: { width: 390, height: 844 } })
    try {
      const w = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth])
      assert.ok(w[0] <= w[1] + 1, `the page scrolls sideways: ${w}`)
      await page.getByTestId(`zone-toggle-${Z.TEST}`).click()
      await tab(page, 'TEST', 'backends')
      await page.getByTestId('backend-TEST-DNS-1').waitFor()
      const w2 = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth])
      assert.ok(w2[0] <= w2[1] + 1, `the inventory forces a sideways page scroll: ${w2}`)
      await shot(page, `backends-mobile-${theme}`)
      await page.getByTestId('collapse-all').click()
      await shot(page, `multi-zone-overview-mobile-${theme}`)
    } finally { await ctx.close() }
  })
}

test('management access: settings are validated, endpoints are the real addresses, Open appears only when ready, each switch is independent', async () => {
  seedAll()
  const { ctx, page } = await open()
  try {
    await tab(page, 'TEST', 'management')
    assert.match(await page.getByTestId(`mgmt-vip-${Z.TEST}`).innerText(), /Not exposed through the VIP/, 'off by default')
    await page.getByTestId(`mgmt-edit-vip-${Z.TEST}`).click()
    await page.getByTestId('mgmt-enabled').check()
    await page.getByTestId('mgmt-port').fill('53')
    await page.getByTestId('mgmt-hop-port').fill('8098')
    await page.getByTestId('mgmt-trusted').fill('10.0.1.0/24\n2001:db8:1::/64')
    await page.getByTestId('mgmt-save').click()
    assert.match(await page.getByTestId('mgmt-error').innerText(), /reserved for DNS/, 'a reserved port is refused with the reason')
    await page.getByTestId('mgmt-port').fill('8099')
    await page.getByTestId('mgmt-trusted').fill('0.0.0.0/0')
    await page.getByTestId('mgmt-save').click()
    assert.match(await page.getByTestId('mgmt-error').innerText(), /every address/)
    await page.getByTestId('mgmt-trusted').fill('10.0.1.0/24\n2001:db8:1::/64')
    await saveDialog(page)
    assert.match(await page.getByTestId('msg').innerText(), /desired setting only/)
    // saved, but no agent has confirmed it: not Ready, and no Open link
    await until(async () => /Not confirmed|Waiting/.test(await page.getByTestId(`mgmt-vip-state-${Z.TEST}`).innerText()), 9000, 'the saved setting to show as not yet confirmed')
    assert.equal(await page.getByTestId(`mgmt-open-${Z.TEST}-4`).count(), 0, 'no Open link before the agents report it')
    assert.equal(await page.getByTestId(`mgmt-vip-url-${Z.TEST}-4`).innerText(), 'http://10.0.1.165:8099')
    assert.equal(await page.getByTestId(`mgmt-vip-url-${Z.TEST}-6`).innerText(), 'http://[2001:db8:1::165]:8099')
    assert.match(await page.getByTestId(`mgmt-vip-target-${Z.TEST}`).innerText(), /TEST-DNS-1/)
    // the agents report it running
    const L = (n) => ({ name: n, state: 'listening', upstream_reachable: true })
    seedMgmt('TEST', { 'TEST-LB': { listeners: [L('vip-v4'), L('vip-v6')] }, 'TEST-DNS-1': { listeners: [L('hop-v4')] } })
    await page.getByTestId('refresh').click()
    await until(async () => /Ready/.test(await page.getByTestId(`mgmt-vip-state-${Z.TEST}`).innerText()), 9000, 'Ready')
    assert.equal(await page.getByTestId(`mgmt-open-${Z.TEST}-4`).getAttribute('href'), 'http://10.0.1.165:8099')
    await shot(page, 'management-settings-desktop-light')
    // direct, on its own
    await page.getByTestId('mgmt-edit-server-TEST-DNS-1').click()
    await page.getByTestId('mgmt-enabled').check()
    await page.getByTestId('mgmt-port').fill('8088')
    await page.getByTestId('mgmt-trusted').fill('10.0.1.0/24')
    await saveDialog(page)
    await until(async () => (await page.getByTestId('mgmt-url-TEST-DNS-1-4').count()) === 1, 9000, 'the direct endpoint')
    assert.equal(await page.getByTestId('mgmt-url-TEST-DNS-1-4').innerText(), 'http://10.0.1.175:8088')
    assert.equal(await page.getByTestId('mgmt-url-TEST-DNS-1-6').count(), 0, 'no IPv6 network trusted: no IPv6 endpoint is offered')
    // turn the VIP off: direct stays configured
    await page.getByTestId(`mgmt-edit-vip-${Z.TEST}`).click()
    await page.getByTestId('mgmt-enabled').uncheck()
    await saveDialog(page)
    await until(async () => /Not exposed through the VIP/.test(await page.getByTestId(`mgmt-vip-${Z.TEST}`).innerText()), 9000, 'the VIP to read off')
    assert.equal(await page.getByTestId('mgmt-url-TEST-DNS-1-4').innerText(), 'http://10.0.1.175:8088')
    const st = (await api('GET', `/management/zones/${Z.TEST}`)).json
    assert.equal(st.vip.enabled, false); assert.equal(st.servers[0].enabled, true)
    // the backend inventory links to it
    await page.getByTestId(`tab-${Z.TEST}-backends`).click()
    assert.match(await page.getByTestId('bmgmt-TEST-DNS-1').innerText(), /http:\/\/10\.0\.1\.175:8088/)
    // and now off as well
    await page.getByTestId(`tab-${Z.TEST}-management`).click()
    await page.getByTestId('mgmt-edit-server-TEST-DNS-1').click()
    await page.getByTestId('mgmt-enabled').uncheck()
    await saveDialog(page)
    await until(async () => /Not exposed/.test(await page.getByTestId('mgmt-backend-TEST-DNS-1').innerText()), 9000, 'the backend to read off')
  } finally { await ctx.close() }
})

const V2_CAPS = ['ipvs.services.v1', 'ipvs.dot-probe.v1', 'ipvs.doh.v1', 'ipvs.doq.v1', 'admin-access.v1', 'admin-access.v2']
test('secure management transport: HTTPS, authenticated hop and redirect are chosen explicitly, never downgraded, and Ready only on runtime evidence', async () => {
  seedAll()
  seedZone('TEST', { caps: V2_CAPS })
  const { ctx, page } = await open()
  try {
    await tab(page, 'TEST', 'management')
    // the CA box: public certificate and fingerprint only
    const fp = await page.getByTestId(`mgmt-ca-fp-${Z.TEST}`).innerText()
    assert.match(fp, /^[0-9a-f]{64}$/)
    const ca = (await api('GET', '/management/ca')).json
    assert.equal(ca.fingerprint, fp); assert.ok(!JSON.stringify(ca).includes('PRIVATE'))
    assert.equal(await page.getByTestId(`mgmt-ca-download-${Z.TEST}`).getAttribute('href'), '/api/management/ca.crt')
    // choose HTTPS: the authenticated hop is required and shown as such
    await page.getByTestId(`mgmt-edit-vip-${Z.TEST}`).click()
    await page.getByTestId('mgmt-enabled').check()
    await page.getByTestId('mgmt-port').fill('8099')
    await page.getByTestId('mgmt-hop-port').fill('8098')
    await page.getByTestId('mgmt-trusted').fill('10.0.1.0/24\n2001:db8:1::/64')
    await page.getByTestId('mgmt-scheme').selectOption('https')
    assert.equal(await page.getByTestId('mgmt-hop-secure').isDisabled(), true, 'HTTPS requires the authenticated hop')
    await page.getByTestId('mgmt-redirect-port').fill('8099')
    await page.getByTestId('mgmt-save').click()
    assert.match(await page.getByTestId('mgmt-error').innerText(), /differ from the HTTPS port/)
    await page.getByTestId('mgmt-redirect-port').fill('8097')
    await saveDialog(page)
    await until(async () => /https:\/\/10\.0\.1\.165:8099/.test(await page.getByTestId(`mgmt-vip-url-${Z.TEST}-4`).innerText()), 9000, 'the https endpoint')
    assert.equal(await page.getByTestId(`mgmt-vip-url-${Z.TEST}-6`).innerText(), 'https://[2001:db8:1::165]:8099')
    assert.equal(await page.getByTestId(`mgmt-open-${Z.TEST}-4`).count(), 0, 'no Open link on the strength of a saved setting')
    // agents report listeners but NOT the certificate they serve: still not Ready
    const L = (n, x = {}) => ({ name: n, kind: n.startsWith('hop') ? 'direct' : 'vip', state: 'listening', upstream_reachable: true, scheme: 'https', ...x })
    seedMgmt('TEST', { 'TEST-LB': { listeners: [L('vip-v4'), L('vip-v6')] }, 'TEST-DNS-1': { listeners: [L('hop-v4')] } })
    await page.getByTestId('refresh').click()
    await until(async () => /Waiting|Not confirmed/.test(await page.getByTestId(`mgmt-vip-state-${Z.TEST}`).innerText()), 9000, 'not Ready without certificate evidence')
    assert.equal(await page.getByTestId(`mgmt-open-${Z.TEST}-4`).count(), 0)
    // full evidence: identity naming IPv4 only (a coverage gap), then complete
    const tls = { source: 'management', state: 'ok', covers_bind: true, days_left: 29 }
    const up = { state: 'verified', identity: 'aa-mgmt-hop://backend/1' }
    const ident = (names) => [{ purpose: 'server', state: 'ok', names, days_left: 29, fingerprint: 'ab'.repeat(32), ca_fingerprint: fp }]
    seedMgmt('TEST', {
      'TEST-LB': { listeners: [L('vip-v4', { tls, upstream_tls: up }), L('vip-v6', { tls, upstream_tls: up }), L('vip-v4-redirect', { kind: 'redirect', scheme: 'http', redirect_to: 'vip-v4' })], identities: ident(['10.0.1.165']) },
      'TEST-DNS-1': { listeners: [L('hop-v4', { tls: { ...tls, source: 'hop' }, mtls: { client_required: true, allowed_identities: 1 } })] },
    })
    await page.getByTestId('refresh').click()
    await until(async () => /Ready/.test(await page.getByTestId(`mgmt-vip-state-${Z.TEST}`).innerText()), 9000, 'Ready with evidence')
    const box = await page.getByTestId(`mgmt-vip-${Z.TEST}`).innerText()
    assert.match(box, /Authenticated and encrypted/); assert.match(box, /requires a director certificate/)
    assert.match(box, /IPv4 named in the certificate/); assert.match(box, /IPv6 not named/, 'the SAN gap is visible per family')
    assert.equal(await page.getByTestId(`mgmt-open-${Z.TEST}-4`).getAttribute('href'), 'https://10.0.1.165:8099')
    await shot(page, 'secure-management-desktop-light')
    // no downgrade while on: HTTP is not selectable, the hop checkbox is locked, and the API says so
    await page.getByTestId(`mgmt-edit-vip-${Z.TEST}`).click()
    assert.equal(await page.getByTestId('mgmt-no-downgrade').count(), 1)
    assert.equal(await page.getByTestId('mgmt-hop-secure').isDisabled(), true)
    await page.getByTestId('mgmt-cancel').click()
    const down = await api('PUT', `/management/zones/${Z.TEST}`, { enabled: true, port: 8099, hop_port: 8098, server_id: (await api('GET', `/management/zones/${Z.TEST}`)).json.vip.selected_server_id, trusted: ['10.0.1.0/24'], scheme: 'http', hop_secure: false })
    assert.equal(down.status, 422)
    // an agent that cannot do it is blocked, never downgraded
    seedZone('TEST', { caps: ['ipvs.services.v1', 'ipvs.dot-probe.v1', 'ipvs.doh.v1', 'ipvs.doq.v1', 'admin-access.v1'] })
    await page.getByTestId('refresh').click()
    await until(async () => /Blocked/.test(await page.getByTestId(`mgmt-vip-state-${Z.TEST}`).innerText()), 9000, 'Blocked for an old agent')
    assert.match(await page.getByTestId(`mgmt-vip-reason-${Z.TEST}`).innerText(), /admin-access\.v2.*plaintext/s)
    // explicit withdrawal is the only way back
    await page.getByTestId(`mgmt-edit-vip-${Z.TEST}`).click()
    await page.getByTestId('mgmt-enabled').uncheck()
    await saveDialog(page)
    await until(async () => /Not exposed through the VIP/.test(await page.getByTestId(`mgmt-vip-${Z.TEST}`).innerText()), 9000, 'withdrawn')
  } finally { await ctx.close() }
})

test('SYNTHETIC screenshots: authorized/active/blocked provisioning and the dark overview', async () => {
  if (!SHOTS) return
  seedAll()
  const { ctx, page } = await open({ theme: 'dark' })
  try {
    await open_(page, 'LAB')
    await page.getByTestId(`detail-toggle-${Z.LAB}-doh`).click()
    await shot(page, 'active-provisioning-desktop-dark')
    await page.getByTestId(`zone-toggle-${Z.LAB}`).click()
    await open_(page, 'LAN')
    await page.getByTestId(`detail-toggle-${Z.LAN}-doh`).click()
    await shot(page, 'blocked-provisioning-desktop-dark')
  } finally { await ctx.close() }
  const l = await open({ theme: 'light' })
  try { await shot(l.page, 'multi-zone-desktop-light') } finally { await l.ctx.close() }
})

// ---- R6.2.5 light theme -------------------------------------------------------------------------------------------
// Real rendered colours, both themes, desktop and mobile, on the pages an operator uses. The data is the synthetic
// multi-zone fixture above (written by seed_scale.py), so the screenshots made here are labelled synthetic.
const PAGES = [['overview', '/'], ['hosts', '/hosts'], ['encrypted-dns', '/encrypted-dns']]
const THEME_SELS = ['h1', '.nav-item', 'th', 'td', '.badge', '.btn:not(:disabled)', '.muted', '.hint', '.card-header h2', '.tab', '.chip', '.alert-error', 'a.btn']

async function surfaces(page) {
  return page.evaluate(() => {
    const bg = (sel) => { const e = document.querySelector(sel); return e ? getComputedStyle(e).backgroundColor : null }
    return { page: getComputedStyle(document.body).backgroundColor, sidebar: bg('.sidebar'), card: bg('.card'), head: bg('th') }
  })
}

test('light theme: page, sidebar and cards are three different tones and none is pure white; dark is unchanged', async () => {
  seedAll()
  const l = await open({ theme: 'light' }, '/hosts')
  try {
    await l.page.locator('.card').first().waitFor()
    const s = await surfaces(l.page)
    assert.equal(new Set([s.page, s.sidebar, s.card]).size, 3, `layers are distinct: ${JSON.stringify(s)}`)
    for (const [k, v] of Object.entries({ page: s.page, sidebar: s.sidebar, card: s.card })) assert.notEqual(v, 'rgb(255, 255, 255)', `${k} is not pure white`)
    assert.equal(s.page, 'rgb(241, 244, 247)')
    assert.equal(s.sidebar, 'rgb(232, 237, 242)')
    assert.equal(s.card, 'rgb(250, 251, 252)')
    assert.equal(s.head, 'rgb(233, 238, 244)', 'table headers are a band')
    assert.equal(await l.page.evaluate(() => document.documentElement.getAttribute('data-theme')), 'light')
  } finally { await l.ctx.close() }
  const d = await open({ theme: 'dark' }, '/hosts')
  try {
    await d.page.locator('.card').first().waitFor()
    const s = await surfaces(d.page)
    assert.deepEqual([s.page, s.sidebar, s.card], ['rgb(10, 15, 24)', 'rgb(13, 20, 32)', 'rgb(17, 26, 39)'], 'the dark palette is unchanged')
  } finally { await d.ctx.close() }
})

for (const theme of ['light', 'dark']) {
  for (const [name, url] of PAGES) {
    test(`${theme}: text is readable on ${name} (>= 4.5:1 on the real rendered colours)`, async () => {
      seedAll()
      const { ctx, page } = await open({ theme }, url)
      try {
        await page.locator('.card, .stat').first().waitFor()
        await page.waitForTimeout(600)
        const bad = []
        for (const s of THEME_SELS) for (const r of await contrast(page, s)) if (r.ratio < 4.5) bad.push(`${s} "${r.text}" ${r.ratio.toFixed(2)}`)
        assert.deepEqual(bad.slice(0, 12), [], `${theme} ${name}: low contrast`)
        await shot(page, `theme-${name}-desktop-${theme}`)
      } finally { await ctx.close() }
    })
  }
}

for (const theme of ['light', 'dark']) {
  test(`${theme}: settings dialog, inputs and disabled controls are legible; mobile pages do not scroll sideways`, async () => {
    seedAll()
    const { ctx, page } = await open({ theme })
    try {
      await tab(page, 'TEST', 'management')
      await page.getByTestId(`mgmt-edit-vip-${Z.TEST}`).click()
      await page.getByTestId('mgmt-dialog').waitFor()
      const bad = []
      for (const s of ['.modal-header', '.modal label', '.modal .hint', '.modal .btn', '.modal input', '.modal textarea']) {
        for (const r of await contrast(page, s)) if (r.ratio < 4.5) bad.push(`${s} "${r.text}" ${r.ratio.toFixed(2)}`)
      }
      assert.deepEqual(bad.slice(0, 8), [], `${theme} dialog`)
      const input = await page.evaluate(() => { const e = document.querySelector('.modal input'); const s = getComputedStyle(e); return { bg: s.backgroundColor, border: s.borderColor } })
      assert.notEqual(input.bg, input.border)
      await shot(page, `theme-settings-dialog-desktop-${theme}`)
      await page.keyboard.press('Escape')
    } finally { await ctx.close() }
    for (const [name, url] of PAGES) {
      const m = await open({ theme, viewport: { width: 390, height: 844 } }, url)
      try {
        await m.page.locator('.card, .stat').first().waitFor()
        await m.page.waitForTimeout(400)
        const w = await m.page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth])
        assert.ok(w[0] <= w[1] + 1, `${name} mobile ${theme} scrolls sideways: ${w}`)
        await shot(m.page, `theme-${name}-mobile-${theme}`)
      } finally { await m.ctx.close() }
    }
  })
}

// ---------------- R6.2.7: Query Log table layout ----------------
// The API is mocked (the table's layout does not depend on live servers); the SPA, its CSS and localStorage are real.
const QL = (n, extra = {}) => Array.from({ length: n }, (_, i) => ({
  time: `2026-12-16T10:${String(i % 60).padStart(2, '0')}:07.123456+01:00`, server: 'test-dns-primary', client: '2a02:a469:614a:100:250:56ff:fe8b:bce8', client_name: '',
  question: `very-long-subdomain-${i}.example-hosting-provider.co.uk`, type: 'AAAA', blocked: false, reason: '', cached: i % 3 === 0,
  answer: '2a02:a469:614a:1001:0:0:0:165, 2606:4700:4700::1111, 2001:4860:4860::8888', upstream: 'https://dns.example-resolver.net/dns-query/tenant-a', elapsed_ms: 12.34, ...extra,
}))
async function qopen(theme, viewport, rows = QL(30), pre) {
  const ctx = await browser.newContext({ colorScheme: theme, viewport })
  await ctx.addInitScript(([t, th]) => { localStorage.setItem('token', t); localStorage.setItem('theme', th); localStorage.setItem('querylog-live', '0') }, [token, theme])
  const page = await ctx.newPage()
  const state = { rows, calls: 0 }
  await page.route('**/api/querylog**', (r) => { state.calls++; r.fulfill({ json: { entries: state.rows, servers_queried: 2, total_fetched: state.rows.length, internal_health_checks: 0 } }) })
  if (pre) await page.addInitScript(pre)
  await page.goto(`${BASE}/query-log`)
  await page.getByTestId('ql-table').waitFor()
  await page.locator('.qlog tbody tr').first().waitFor()
  await page.waitForTimeout(250)
  return { ctx, page, state }
}
const geo = (page) => page.evaluate(() => {
  const s = document.querySelector('[data-testid=ql-scroll]'), t = document.querySelector('[data-testid=ql-table]')
  return { card: s.clientWidth, table: t.getBoundingClientRect().width, scrollW: s.scrollWidth, page: [document.documentElement.scrollWidth, document.documentElement.clientWidth], cols: [...document.querySelectorAll('.qlog th')].map((h) => Math.round(h.getBoundingClientRect().width)) }
})
const clipped = (page, sel) => page.evaluate((q) => [...document.querySelectorAll(q)].filter((e) => e.scrollWidth > e.clientWidth + 1).length, sel)

for (const theme of ['light', 'dark']) {
  test(`Query Log (${theme}): the table fills the card on desktop, nothing important is clipped, tooltips carry full values, toolbar is grouped`, async () => {
    const { ctx, page } = await qopen(theme, { width: 1360, height: 900 })
    try {
      const g = await geo(page)
      assert.ok(Math.abs(g.table - g.card) <= 2, `table ${g.table} should fill the card ${g.card}`)
      assert.ok(g.page[0] <= g.page[1] + 1, `page scrolls sideways ${g.page}`)
      assert.equal(await clipped(page, '.qlog tbody td:nth-child(1)'), 0, 'timestamps clipped')
      assert.equal(await clipped(page, '.qlog tbody td:nth-child(2)'), 0, 'server names clipped')
      // a 39-character IPv6 address may be shortened, but never without its full value as a tooltip (checked below)
      const tips = await page.evaluate(() => { const r = document.querySelector('.qlog tbody tr'); return [...r.children].map((c) => c.getAttribute('title')) })
      assert.equal(tips[2], '2a02:a469:614a:100:250:56ff:fe8b:bce8')
      assert.ok(tips[3].startsWith('very-long-subdomain-0'))
      assert.ok(tips[6].includes('2606:4700:4700::1111'))
      assert.equal(tips[7], 'https://dns.example-resolver.net/dns-query/tenant-a')
      // Live sits next to Refresh; the health-check filter is one of the query filters.
      assert.equal(await page.evaluate(() => document.querySelector('[data-testid=ql-live]').closest('.ql-actions') === document.querySelector('[data-testid=ql-refresh]').closest('.ql-actions')), true)
      assert.equal(await page.evaluate(() => !!document.querySelector('[data-testid=hide-internal]').closest('.filters')), true)
      await shot(page, `query-log-desktop-${theme}`)
    } finally { await ctx.close() }
  })

  test(`Query Log (${theme}): a narrow legacy saved widths grow to fill the card; resize, saved widths and reset behave`, async () => {
    // The old build saved PIXEL widths whose sum (here ~1,000) became the table width: the cause of the half-empty table.
    const { ctx, page } = await qopen(theme, { width: 1760, height: 900 }, QL(30), () => { if (!localStorage.getItem('seeded')) { localStorage.setItem('seeded', '1'); localStorage.setItem('qlog-col-widths-v1', JSON.stringify([130, 90, 130, 280, 60, 90, 220, 200, 56])) } })
    try {
      let g = await geo(page)
      assert.ok(Math.abs(g.table - g.card) <= 2, `legacy widths: table ${g.table} should fill ${g.card}`)
      // Reset restores the defaults and removes the saved key.
      await page.getByTestId('ql-reset').click()
      assert.equal(await page.evaluate(() => [localStorage.getItem('qlog-col-widths-v1'), localStorage.getItem('qlog-col-widths-v2')]).then((a) => a.join('|')), '|')
      g = await geo(page)
      assert.ok(Math.abs(g.table - g.card) <= 2)
      const before = g.cols
      // Drag the Domain column edge 80px to the right.
      const box = await page.locator('th[data-col=domain] .col-resizer').boundingBox()
      await page.mouse.move(box.x + 4, box.y + 8); await page.mouse.down(); await page.mouse.move(box.x + 84, box.y + 8, { steps: 6 }); await page.mouse.up()
      g = await geo(page)
      assert.ok(Math.abs(g.cols[3] - (before[3] + 80)) <= 3, `domain ${before[3]} -> ${g.cols[3]}`)
      assert.ok(g.page[0] <= g.page[1] + 1)
      const saved = await page.evaluate(() => JSON.parse(localStorage.getItem('qlog-col-widths-v2')))
      assert.equal(saved.length, 9)
      // The saved preference survives a reload.
      await page.reload(); await page.locator('.qlog tbody tr').first().waitFor(); await page.waitForTimeout(250)
      const after = await geo(page)
      assert.ok(Math.abs(after.cols[3] - g.cols[3]) <= 3, `reload ${g.cols[3]} -> ${after.cols[3]}`)
      // A column cannot be dragged below its minimum.
      const b2 = await page.locator('th[data-col=type] .col-resizer').boundingBox()
      await page.mouse.move(b2.x + 4, b2.y + 8); await page.mouse.down(); await page.mouse.move(b2.x - 300, b2.y + 8, { steps: 6 }); await page.mouse.up()
      assert.ok((await geo(page)).cols[4] >= 58)
      // Reset: sensible widths again, nothing saved.
      await page.getByTestId('ql-reset').click()
      g = await geo(page)
      assert.ok(Math.abs(g.table - g.card) <= 2)
      assert.ok(Math.abs(g.cols[3] - before[3]) <= 3, `reset domain ${g.cols[3]} vs ${before[3]}`)
      assert.equal(await page.evaluate(() => localStorage.getItem('qlog-col-widths-v2')), null)
    } finally { await ctx.close() }
  })

  test(`Query Log (${theme}): on a phone the table scrolls inside its card, never the page, and Live/Refresh stay together`, async () => {
    const { ctx, page } = await qopen(theme, { width: 390, height: 844 })
    try {
      const g = await geo(page)
      assert.ok(g.page[0] <= g.page[1] + 1, `page scrolls sideways ${g.page}`)
      assert.ok(g.scrollW > g.card + 50, 'the table should scroll inside the card')
      assert.ok(g.table >= g.card)
      assert.equal(await page.evaluate(() => { const l = document.querySelector('[data-testid=ql-live]').getBoundingClientRect(), r = document.querySelector('[data-testid=ql-refresh]').getBoundingClientRect(); return Math.abs(l.top - r.top) < 30 }), true)
      await page.evaluate(() => { document.querySelector('[data-testid=ql-scroll]').scrollLeft = 120 })
      assert.ok((await page.evaluate(() => document.querySelector('[data-testid=ql-scroll]').scrollLeft)) > 0)
      await shot(page, `query-log-mobile-${theme}`)
    } finally { await ctx.close() }
  })
}

test('Query Log: a live refresh keeps filters, column widths and the scroll position', async () => {
  const { ctx, page, state } = await qopen('dark', { width: 900, height: 800 })
  try {
    await page.evaluate(() => localStorage.setItem('querylog-live', '1'))
    await page.reload(); await page.locator('.qlog tbody tr').first().waitFor(); await page.waitForTimeout(250)
    await page.getByPlaceholder(/Search domain/).fill('example')
    await page.getByTestId('hide-internal').check()
    const box = await page.locator('th[data-col=answer] .col-resizer').boundingBox()
    await page.mouse.move(box.x + 4, box.y + 8); await page.mouse.down(); await page.mouse.move(box.x + 64, box.y + 8, { steps: 4 }); await page.mouse.up()
    await page.evaluate(() => { document.querySelector('[data-testid=ql-scroll]').scrollLeft = 90; window.scrollTo(0, 0) })
    const w0 = (await geo(page)).cols
    const calls0 = state.calls
    state.rows = QL(31, { server: 'test-dns-secondary' })
    await page.waitForFunction(() => document.querySelectorAll('.qlog tbody tr').length === 31, null, { timeout: 12000 })
    assert.ok(state.calls > calls0)
    assert.deepEqual((await geo(page)).cols, w0)
    assert.equal(await page.getByPlaceholder(/Search domain/).inputValue(), 'example')
    assert.equal(await page.getByTestId('hide-internal').isChecked(), true)
    assert.equal(await page.evaluate(() => document.querySelector('[data-testid=ql-scroll]').scrollLeft), 90)
  } finally { await ctx.close() }
})

// ---------------- R6.2.7: health-check identity on the DNS backends tab ----------------
const HC = (over = {}) => ({
  settings: { enabled: true, exclude_querylog: true, exclude_statistics: true, ...over }, client_id: 'aa-health-probe', client_name: 'AdGuard Admin health check', interval_seconds: 5,
  servers: [
    { server_id: 1, name: 'LAB-DNS-1', zone: 'LAB', agent: { identity: 'identified', client_id: 'aa-health-probe', interval_seconds: 5 }, status: { state: 'provisioned', querylog: 'excluded', statistics: 'configured' } },
    { server_id: 2, name: 'LAB-DNS-2', zone: 'LAB', agent: { identity: 'unconfigured' }, status: { state: 'conflict', reason: 'The client “My probe” already uses the identifier aa-health-probe.', querylog: 'unknown', statistics: 'unknown' } },
    { server_id: 3, name: 'LAB-DNS-3', zone: 'LAB', agent: { identity: 'refused' }, status: { state: 'blocked', reason: 'The allowed-clients list is not empty and lists neither aa-health-probe nor the loopback address, so AdGuard Home refuses the probe.', querylog: 'unknown', statistics: 'configured' } },
    { server_id: 4, name: 'LAB-DNS-4', zone: 'LAB', agent: { identity: 'identified' }, status: { state: 'provisioned', querylog: 'leaking', querylog_reason: '3 probe entries were logged after the exclusion was set.', statistics: 'configured' } },
    { server_id: 9, name: 'SOMEONE-ELSES', zone: 'OTHER', agent: { identity: 'identified' }, status: { state: 'provisioned', querylog: 'excluded', statistics: 'configured' } },
  ],
})
for (const theme of ['light', 'dark']) {
  for (const [dev, viewport] of [['desktop', { width: 1360, height: 900 }], ['mobile', { width: 390, height: 844 }]]) {
    test(`health-check identity (${theme}, ${dev}): identity, config, query log and statistics are shown per backend with reasons; toggles send exactly one change`, async () => {
      seedAll()
      const state = { cfg: HC(), puts: [] }
      const ctx = await browser.newContext({ colorScheme: theme, viewport })
      await ctx.addInitScript(([t, th]) => { localStorage.setItem('token', t); localStorage.setItem('theme', th); sessionStorage.clear() }, [token, theme])
      const page = await ctx.newPage()
      await page.route('**/api/health-identity', async (r) => {
        if (r.request().method() === 'PUT') { const b = r.request().postDataJSON(); state.puts.push(b); state.cfg = HC({ ...state.cfg.settings, ...b }) }
        await r.fulfill({ json: state.cfg })
      })
      try {
        await page.goto(`${BASE}/encrypted-dns`)
        await page.getByTestId(`zone-${Z.TEST}`).waitFor()
        await tab(page, 'LAB', 'backends')
        const hc = page.getByTestId(`hc-${Z.LAB}`)
        await hc.waitFor()
        await hc.getByTestId('hc-row-LAB-DNS-1').waitFor()   // the section renders before its data arrives
        const rows = hc.locator('tbody tr')
        assert.equal(await rows.count(), 4, 'only this zone\'s backends')
        const txt = (n) => hc.getByTestId(`hc-row-${n}`).innerText()
        assert.match(await txt('LAB-DNS-1'), /Identified[\s\S]*Configured and verified[\s\S]*Excluded \(verified in the query log\)[\s\S]*Excluded \(client configuration verified\)/)
        assert.match(await txt('LAB-DNS-2'), /Not identified[\s\S]*Conflict[\s\S]*My probe/)
        assert.match(await txt('LAB-DNS-3'), /Refused by AdGuard Home[\s\S]*Blocked by access lists[\s\S]*allowed-clients/)
        assert.match(await txt('LAB-DNS-4'), /Still logged/)
        assert.match(await hc.innerText(), /every 5 seconds as client aa-health-probe/)
        // one change per click, the other settings untouched; the displayed state is what the API returned
        await hc.getByTestId('hc-statistics').uncheck()
        await until(() => state.puts.length === 1, 5000, 'PUT sent')
        assert.deepEqual(state.puts[0], { exclude_statistics: false })
        await until(async () => !(await hc.getByTestId('hc-statistics').isChecked()), 5000, 'unchecked from the response')
        assert.equal(await hc.getByTestId('hc-querylog').isChecked(), true)
        await hc.getByTestId('hc-enabled').uncheck()
        await until(() => state.puts.length === 2, 5000, 'second PUT')
        assert.deepEqual(state.puts[1], { enabled: false })
        assert.equal(await hc.getByTestId('hc-querylog').isDisabled(), true, 'exclusions follow the master switch')
        await hc.getByTestId('hc-enabled').check()
        await until(() => state.puts.length === 3, 5000, 'third PUT')
        // no page-level overflow, readable pills
        const w = await page.evaluate(() => [document.documentElement.scrollWidth, document.documentElement.clientWidth])
        assert.ok(w[0] <= w[1] + 1, `scrolls sideways: ${w}`)
        const bad = (await contrast(page, `[data-testid="hc-${Z.LAB}"] .hc-pill`)).filter((r) => r.ratio < 4.5).map((r) => `${r.text} ${r.ratio.toFixed(2)}`)
        assert.deepEqual(bad, [], `${theme} pill contrast`)
        await shot(page, `health-identity-${dev}-${theme}`)
      } finally { await ctx.close() }
    })
  }
}
