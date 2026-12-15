// Browser-level regression test for the Encrypted DNS settings and authorization workflow (R6.1).
// A real Chrome drives the built SPA served by the REAL backend; nothing is mocked. It proves that an
// administrator can configure each protocol BEFORE authorization, save without activating it, choose the
// environment, and then authorize with TEST scope, and that the backend gates still hold (a TEST grant does
// not cover a production zone; nothing becomes verified or serves).
//
//   E2E_URL=http://127.0.0.1:8000 E2E_USER=admin E2E_PASSWORD=... npm run test:e2e
// Chrome: E2E_CHROME (default /usr/bin/google-chrome).
import test, { before, after } from 'node:test'
import assert from 'node:assert/strict'
import { chromium } from 'playwright-core'

const BASE = process.env.E2E_URL || 'http://127.0.0.1:8000'
const USER = process.env.E2E_USER || 'admin'
const PASSWORD = process.env.E2E_PASSWORD
const CHROME = process.env.E2E_CHROME || '/usr/bin/google-chrome'
const LABEL = { dot: 'DNS over TLS', doh: 'DNS over HTTPS', doq: 'DNS over QUIC' }
const HOST = 'dns-e2e.example.net'
let browser, token, zone

async function api(method, path, body) {
  const r = await fetch(`${BASE}/api${path}`, { method, headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const text = await r.text()
  return { status: r.status, json: text ? JSON.parse(text) : null }
}
const status = async (proto) => {
  const z = (await api('GET', `/encrypted-dns/zones/${zone.id}`)).json
  return z.protocols.find((p) => p.protocol === proto)
}

before(async () => {
  assert.ok(PASSWORD, 'E2E_PASSWORD is required')
  const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: USER, password: PASSWORD }) })
  assert.equal(r.status, 200, 'the test administrator can sign in')
  token = (await r.json()).access_token
  const z = await api('POST', '/zones', { name: `E2E zone ${Date.now()}`, slug: `e2e-${Date.now()}` })
  assert.equal(z.status, 201)
  zone = z.json
  browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
})
after(async () => { await browser?.close() })

async function open() {
  const ctx = await browser.newContext()
  await ctx.addInitScript((t) => localStorage.setItem('token', t), token)
  const page = await ctx.newPage()
  page.on('dialog', (d) => d.accept())            // the Authorize confirmation
  await page.goto(`${BASE}/encrypted-dns`)
  await page.getByTestId(`row-${zone.id}-dot`).waitFor()
  return { ctx, page }
}

for (const proto of ['dot', 'doh', 'doq']) {
  test(`${proto}: configure before authorization, save without activating, then authorize with TEST scope`, async () => {
    const { ctx, page } = await open()
    try {
      const row = page.getByTestId(`row-${zone.id}-${proto}`)
      assert.equal(await page.getByTestId(`auth-${proto}`).getByText('Off').count(), 1, 'not authorized at the start')

      await row.getByTestId('settings').click()
      // The reported defect: "Enabled" could not be ticked and Save looked dead before authorization.
      assert.equal(await page.getByTestId('enabled').isDisabled(), false, 'Enabled is selectable before authorization')
      await page.getByTestId('enabled').check()
      assert.ok(await page.getByTestId('environment').isVisible(), 'the environment selector is present')
      assert.deepEqual(await page.getByTestId('environment').locator('option').allTextContents(), ['production', 'test'])
      assert.equal(await page.getByTestId('environment').inputValue(), 'production', 'new settings default to production')

      // An empty hostname: Save is disabled and the reason is on screen.
      assert.equal(await page.getByTestId('save').isDisabled(), true)
      assert.match(await page.getByTestId('form-errors').innerText(), /hostname is required/)
      assert.match(await page.getByTestId('coverage').innerText(), /Not authorized yet/)

      await page.getByTestId('hostname').fill(HOST)
      await page.getByTestId('environment').selectOption('test')
      assert.equal(await page.getByTestId('save').isDisabled(), false, 'valid settings can be saved')
      await page.getByTestId('save').click()
      await page.getByTestId('msg').waitFor()
      assert.match(await page.getByTestId('msg').innerText(), /desired setting only/)

      // Saved as desired, and NOT activated: the server's gates are untouched.
      let p = await status(proto)
      assert.equal(p.enabled, true); assert.equal(p.environment, 'test'); assert.equal(p.service_hostname, HOST)
      assert.equal(p.status.desired, true); assert.equal(p.status.verified, false); assert.equal(p.status.state, 'blocked')
      assert.deepEqual(p.status.directors_serving, [])
      assert.ok(p.status.blockers.some((b) => /not authorized/.test(b)))

      // Reopening shows what was saved.
      await row.getByTestId('settings').click()
      assert.equal(await page.getByTestId('enabled').isChecked(), true)
      assert.equal(await page.getByTestId('environment').inputValue(), 'test')
      await page.getByTestId('cancel').click()

      // Authorize with TEST scope from the page.
      await page.getByTestId('auth-protocol').selectOption(proto)
      assert.equal(await page.getByTestId('auth-scope').inputValue(), 'test')
      await page.getByTestId('authorize').click()
      await page.getByTestId(`auth-${proto}`).getByText('Authorized').waitFor()
      assert.match(await page.getByTestId(`auth-${proto}`).innerText(), /test/)
      p = await status(proto)
      assert.ok(!p.status.blockers.some((b) => /not authorized/.test(b)), 'the authorization is now seen by the gate')
      assert.equal(p.status.verified, false, 'authorizing does not verify or activate anything')
      assert.deepEqual(p.status.directors_serving, [])
    } finally { await ctx.close() }
  })
}

test('a TEST authorization does not cover a zone saved as production (backend gate intact)', async () => {
  const { ctx, page } = await open()
  try {
    const row = page.getByTestId(`row-${zone.id}-dot`)
    await row.getByTestId('settings').click()
    await page.getByTestId('environment').selectOption('production')
    assert.match(await page.getByTestId('coverage').innerText(), /does not cover a production zone/)
    await page.getByTestId('save').click()
    await page.getByTestId('msg').waitFor()
    const p = await status('dot')
    assert.equal(p.environment, 'production')
    assert.ok(p.status.blockers.some((b) => /TEST-scope/.test(b)), p.status.blockers.join('; '))
    assert.equal(p.status.state, 'blocked')
    // Disabling is just as free, and takes the protocol back to off.
    await row.getByTestId('settings').click()
    await page.getByTestId('enabled').uncheck()
    await page.getByTestId('save').click()
    await page.getByTestId('msg').waitFor()
    assert.equal((await status('dot')).status.state, 'off')
  } finally { await ctx.close() }
})

test('a server-side refusal is shown inside the dialog, next to Save', async () => {
  const { ctx, page } = await open()
  try {
    await page.getByTestId(`row-${zone.id}-doh`).getByTestId('settings').click()
    await page.getByTestId('hostname').fill(HOST)
    await page.getByTestId('port').fill('53')    // plain DNS port: passes the form check, the server refuses
    assert.equal(await page.getByTestId('save').isDisabled(), false)
    await page.getByTestId('save').click()
    await page.getByTestId('dialog-error').waitFor()
    assert.match(await page.getByTestId('dialog-error').innerText(), /plain DNS or a management interface/)
  } finally { await ctx.close() }
})
