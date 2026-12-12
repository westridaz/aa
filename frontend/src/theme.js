import { ref } from 'vue'

const KEY = 'theme'
// `theme` is what is on screen (light or dark); `themePref` is the choice,
// which can also be "system" (follow the operating system) or "auto"
// (light from 07:00 to 19:00, dark otherwise, by the device's clock).
export const theme = ref('light')
export const themePref = ref('system')

const mq = typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null

export const AUTO_LIGHT_FROM = 7
export const AUTO_DARK_FROM = 19
const byClock = () => {
  const h = new Date().getHours()
  return h >= AUTO_LIGHT_FROM && h < AUTO_DARK_FROM ? 'light' : 'dark'
}

function apply() {
  const t = themePref.value === 'system' ? (mq && mq.matches ? 'dark' : 'light')
    : themePref.value === 'auto' ? byClock() : themePref.value
  document.documentElement.setAttribute('data-theme', t)
  theme.value = t
  const meta = document.querySelector('meta[name="theme-color"]')
  if (meta) meta.setAttribute('content', t === 'dark' ? '#0a0f18' : '#2c8149')
}

export function initTheme() {
  let saved = null
  try { saved = localStorage.getItem(KEY) } catch { /* private mode */ }
  themePref.value = ['system', 'auto', 'light', 'dark'].includes(saved) ? saved : 'system'
  apply()
  if (mq && mq.addEventListener) mq.addEventListener('change', () => { if (themePref.value === 'system') apply() })
  // The schedule switches by itself: check the clock every minute and when the tab comes back.
  setInterval(() => { if (themePref.value === 'auto') apply() }, 60000)
  document.addEventListener('visibilitychange', () => { if (!document.hidden && themePref.value === 'auto') apply() })
}

export function setThemePref(p) {
  themePref.value = p
  try { localStorage.setItem(KEY, p) } catch { /* ignore */ }
  apply()
}

export function toggleTheme() {
  setThemePref(theme.value === 'dark' ? 'light' : 'dark')
}
