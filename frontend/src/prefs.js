// How the app looks and formats things. The admin sets the defaults (System → General); anybody can
// override them for themselves in their profile. Personal choices live in this browser, and the last
// defaults are cached too, so the sign-in page already looks right before anything has loaded.
import { computed, ref, watch } from 'vue'
import { fontStack, useFont } from './fonts'
import { applyDefaultLang, clearLang, lang, setLang } from './i18n'

export const SIZES = [
  { key: 'xs', label: 'Extra small', scale: 0.86 },
  { key: 'sm', label: 'Small', scale: 0.93 },
  { key: 'normal', label: 'Normal', scale: 1 },
  { key: 'md', label: 'Medium', scale: 1.07 },
  { key: 'lg', label: 'Large', scale: 1.14 },
  { key: 'xl', label: 'Extra large', scale: 1.28 },
]
export const DATE_FORMATS = ['DD.MM.YYYY', 'DD/MM/YYYY', 'MM/DD/YYYY', 'YYYY-MM-DD']
export const BUILT_IN = {
  font: 'system', font_size: 'normal', language: '', time_format: '24h', date_format: 'DD.MM.YYYY', server_names: 'short', timezone: '',
  brand_name: '', tagline: '', footer: '',
}
const PERSONAL_KEYS = ['font', 'font_size', 'time_format', 'date_format', 'server_names', 'timezone']   // language is kept by i18n

const read = (k) => { try { return JSON.parse(localStorage.getItem(k) || 'null') } catch { return null } }
const write = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)) } catch { /* private mode */ } }

export const defaults = ref({ ...BUILT_IN, ...(read('appearance_defaults') || {}) })
const personal = ref(read('appearance_personal') || {})

// What is in force: a personal choice if there is one, else the admin's default.
// A try-out from the settings pages: shown on the whole site, never saved.
export const preview = ref(null)
export const setPreview = (values) => { preview.value = values }

export const effective = computed(() => {
  const out = { ...defaults.value }
  for (const k of PERSONAL_KEYS) if (personal.value[k] !== undefined) out[k] = personal.value[k]
  if (preview.value) for (const k of PERSONAL_KEYS) if (preview.value[k] !== undefined && preview.value[k] !== null) out[k] = preview.value[k]
  out.language = lang.value
  return out
})
export const hasPersonal = (key) => (key === 'language' ? !!localStorage.getItem('lang') : personal.value[key] !== undefined)

export function setDefaults(a) {
  if (!a) return
  defaults.value = { ...BUILT_IN, ...a }
  write('appearance_defaults', defaults.value)
  applyDefaultLang(defaults.value.language)
}

// value === null puts a setting back to the default.
export function setPersonal(key, value) {
  if (key === 'language') { value === null ? clearLang(defaults.value.language) : setLang(value); return }
  const next = { ...personal.value }
  if (value === null) delete next[key]
  else next[key] = value
  personal.value = next
  write('appearance_personal', next)
}

export const timeZone = computed(() => effective.value.timezone || browserZone())
export function browserZone() {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC' } catch { return 'UTC' }
}

let fontToken = 0
export async function applyLook() {
  const e = effective.value
  const root = document.documentElement
  const token = ++fontToken
  root.style.setProperty('--font', fontStack(e.font))          // right away, with the fallback fonts
  const stack = await useFont(e.font)                          // then again once the files are there
  if (token === fontToken) root.style.setProperty('--font', stack)
  const size = SIZES.find((s) => s.key === e.font_size) || SIZES[2]
  root.style.zoom = size.scale === 1 ? '' : String(size.scale)
  root.style.setProperty('--zoom', String(size.scale))
  document.title = e.brand_name || 'AdGuard Admin'
}
watch(effective, applyLook, { deep: true })

// The personal choices as a plain object (what the profile form edits). Unset keys are missing.
export const personalState = computed(() => {
  const out = { ...personal.value }
  if (lang.value && localStorage.getItem('lang')) out.language = lang.value
  return out
})
export const brand = computed(() => ({
  name: defaults.value.brand_name || 'AdGuard Admin',
  tagline: defaults.value.tagline,
  footer: (defaults.value.footer || '').replace(/[({\[]year[)}\]]/gi, String(new Date().getFullYear())),   // (year) always shows the current year
}))
