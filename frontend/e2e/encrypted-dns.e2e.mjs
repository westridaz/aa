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
    // The success message of the FIRST save is still on screen, so waiting for it proves nothing about this
    // save: wait for the server to report the new state instead of reading it once (R6.2.2: this assertion
    // was racing the second save and failed once in CI; the intent is unchanged).
    let state
    for (let i = 0; i < 50; i++) { state = (await status('dot')).status.state; if (state === 'off') break; await new Promise((r) => setTimeout(r, 100)) }
    assert.equal(state, 'off')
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

// ---------------------------------------------------------------------------------------------------
// R6.2 defect 3: revoking an authorization from the page. In live TEST the Revoke button could not be
// used. Cause (reproduced with this browser against this backend before the fix): the button was bound
// `:disabled="busy"` with busy === '', and Vue 3 renders an empty string as a present `disabled`
// attribute, so the button was permanently disabled. The backend route was never the problem.
// ---------------------------------------------------------------------------------------------------
const authState = async (proto) => (await api('GET', '/encrypted-dns')).json.authorization.find((a) => a.protocol === proto)
const authorizeViaApi = async (proto) => assert.equal((await api('POST', `/encrypted-dns/authorization/${proto}`, { scope: 'test', days: 3 })).status, 200)
const auditCount = async (target) => (await api('GET', `/audit?action=encrypted.revoke&q=${target}&limit=200`)).json.items.filter((i) => i.target === target).length

for (const proto of ['dot', 'doh', 'doq']) {
  test(`${proto}: an administrator can revoke an active TEST authorization from the page`, async () => {
    await authorizeViaApi(proto)
    const { ctx, page } = await open()
    try {
      const btn = page.getByTestId(`revoke-${proto}`)
      assert.equal(await btn.isEnabled(), true, 'the Revoke button is enabled (the live defect: it was permanently disabled)')
      assert.equal(await page.getByTestId('refresh').isEnabled(), true)
      const before = await auditCount(proto)
      const request = page.waitForResponse((r) => r.url().endsWith(`/encrypted-dns/authorization/${proto}`) && r.request().method() === 'DELETE')
      await btn.click()
      assert.equal((await request).status(), 200)
      await page.getByTestId(`auth-${proto}`).getByText('Revoked').first().waitFor()
      assert.match(await page.getByTestId('msg').innerText(), /revoked/i)
      // Revoked is its own state: not "Off", and the desired setting is untouched.
      assert.match(await page.getByTestId(`auth-${proto}`).innerText(), /Turning the desired setting off does not do this/)
      assert.equal((await authState(proto)).state, 'revoked')
      assert.equal((await authState(proto)).authorized, false)
      assert.equal(await page.getByTestId(`revoke-${proto}`).count(), 0, 'nothing left to revoke')
      assert.equal(await auditCount(proto), before + 1, 'the revocation is in the audit log')
    } finally { await ctx.close() }
  })
}

test('declining the confirmation sends nothing and leaves the authorization active', async () => {
  await authorizeViaApi('dot')
  const ctx = await browser.newContext()
  await ctx.addInitScript((t) => localStorage.setItem('token', t), token)
  const page = await ctx.newPage()
  let deletes = 0
  page.on('request', (r) => { if (r.method() === 'DELETE') deletes++ })
  page.on('dialog', (d) => d.dismiss())
  try {
    await page.goto(`${BASE}/encrypted-dns`)
    await page.getByTestId('revoke-dot').click()
    await page.waitForTimeout(500)
    assert.equal(deletes, 0)
    assert.equal((await authState('dot')).state, 'active')
  } finally { await ctx.close() }
})

test('revoking twice is harmless and a server refusal is shown, not swallowed', async () => {
  await authorizeViaApi('dot')
  const { ctx, page } = await open()
  try {
    // Another administrator revokes first; the page still shows the button until it reloads.
    assert.equal((await api('DELETE', '/encrypted-dns/authorization/dot')).status, 200)
    await page.getByTestId('revoke-dot').click()
    await page.getByTestId('auth-dot').getByText('Revoked').first().waitFor()
    assert.equal((await authState('dot')).state, 'revoked')
    assert.equal((await api('DELETE', '/encrypted-dns/authorization/dot')).status, 200, 'idempotent')
    assert.equal((await api('DELETE', '/encrypted-dns/authorization/nope')).status, 404)
  } finally { await ctx.close() }
})

test('permissions: an editor and a viewer see no Revoke control and the server refuses them; nothing changes', async () => {
  await authorizeViaApi('dot')
  for (const role of ['editor', 'viewer']) {
    const name = `e2e-${role}-${Date.now()}`
    const created = await api('POST', '/users', { username: name, password: 'uitest-Passw0rd-456', role })
    assert.equal(created.status, 201, JSON.stringify(created.json))
    const login = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: name, password: 'uitest-Passw0rd-456' }) })
    const lowToken = (await login.json()).access_token
    const refused = await fetch(`${BASE}/api/encrypted-dns/authorization/dot`, { method: 'DELETE', headers: { authorization: `Bearer ${lowToken}` } })
    assert.equal(refused.status, 403, `${role} must be refused by the server`)
    const ctx = await browser.newContext()
    await ctx.addInitScript((t) => localStorage.setItem('token', t), lowToken)
    const page = await ctx.newPage()
    try {
      await page.goto(`${BASE}/encrypted-dns`)
      await page.getByTestId('auth-dot').waitFor()
      assert.equal(await page.getByTestId('revoke-dot').count(), 0, `${role} has no Revoke control`)
    } finally { await ctx.close() }
    assert.equal((await authState('dot')).state, 'active', 'a refused revocation changes nothing')
  }
})

test('disabling the desired setting is not revoking the authorization', async () => {
  await authorizeViaApi('dot')
  const { ctx, page } = await open()
  try {
    const row = page.getByTestId(`row-${zone.id}-dot`)
    await row.getByTestId('settings').click()
    await page.getByTestId('enabled').uncheck()
    await page.getByTestId('save').click()
    await page.getByTestId('msg').waitFor()
    assert.equal((await status('dot')).status.state, 'off')
    assert.equal((await authState('dot')).state, 'active', 'the authorization is still active')
    assert.equal(await page.getByTestId('revoke-dot').isEnabled(), true)
  } finally { await ctx.close() }
})

test('the page never shows Verified for a zone nobody can be confirmed to serve, and claims no end-to-end query', async () => {
  const { ctx, page } = await open()
  try {
    const panel = page.getByTestId(`availability-${zone.id}`)
    await panel.waitFor()
    assert.match(await panel.innerText(), /No end-to-end client query has been performed/)
    for (const proto of ['dot', 'doh', 'doq']) {
      assert.doesNotMatch(await page.getByTestId(`state-${zone.id}-${proto}`).innerText(), /Verified/)
    }
    assert.doesNotMatch(await panel.innerText(), /VIPs owned/, 'no director, so no confirmed owner')
  } finally { await ctx.close() }
})
