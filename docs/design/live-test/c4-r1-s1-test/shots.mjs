// Signs in through the API (the same call the e2e suite uses), opens the SPA with the token, and saves a screenshot of each path at two widths.
// Runs INSIDE the isolated network. It exercises the UI only; it asserts nothing about C4-R1 findings: the operator reads the screenshots.
import { chromium } from 'playwright-core'
const BASE = process.env.E2E_URL, CHROME = process.env.E2E_CHROME
const r = await fetch(`${BASE}/api/auth/token`, { method: 'POST', body: new URLSearchParams({ username: process.env.E2E_USER, password: process.env.E2E_PASSWORD }) })
if (!r.ok) { console.error('sign-in failed', r.status); process.exit(1) }
const token = (await r.json()).access_token
const browser = await chromium.launch({ executablePath: CHROME, args: ['--no-sandbox'] })
for (const width of [1280, 360]) {
  const page = await (await browser.newContext({ viewport: { width, height: 900 } })).newPage()
  await page.goto(`${BASE}/login#token=${token}`); await page.waitForLoadState('networkidle')
  for (const p of (process.env.SHOT_PATHS || '/').split(',')) {
    await page.goto(`${BASE}${p}`); await page.waitForLoadState('networkidle')
    const f = `/out/${width}${p.replace(/[^a-z0-9]+/gi, '_')}.png`; await page.screenshot({ path: f, fullPage: true }); console.log('saved', f)
  }
}
await browser.close()
