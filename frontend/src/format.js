// Dates and times the way the person chose to see them (System → General, or their profile).
import { effective, timeZone } from './prefs'

// The server stores UTC and sends it without a zone suffix; a string like that is UTC, not local time.
export function toDate(v) {
  if (v === null || v === undefined || v === '') return null
  if (v instanceof Date) return isNaN(v) ? null : v
  if (typeof v === 'number') return new Date(v)
  let s = String(v).trim()
  let dateOnly = false
  if (/^\d{4}-\d\d-\d\d$/.test(s)) { s += 'T00:00:00Z'; dateOnly = true }
  else if (!/(z|[+-]\d\d:?\d\d)$/i.test(s)) s = s.replace(' ', 'T') + 'Z'
  const d = new Date(s)
  if (isNaN(d)) return null
  d.dateOnly = dateOnly
  return d
}

// lb-1.example.net -> lb-1, unless the person chose full names. IP addresses and single-label names stay as they are.
export function serverName(name) {
  if (!name || effective.value.server_names === 'full') return name
  return /^[\d.]+$/.test(name) || name.includes(':') ? name : name.split('.')[0]
}

const cache = new Map()
function formatter(zone) {
  if (!cache.has(zone)) {
    cache.set(zone, new Intl.DateTimeFormat('en-GB', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' }))
  }
  return cache.get(zone)
}
function parts(d) {
  const zone = d.dateOnly ? 'UTC' : timeZone.value
  let f
  try { f = formatter(zone) } catch { f = formatter('UTC') }
  return Object.fromEntries(f.formatToParts(d).map((p) => [p.type, p.value]))
}
const dateOf = (p) => effective.value.date_format.replace('YYYY', p.year).replace('MM', p.month).replace('DD', p.day)
function timeOf(p, seconds) {
  const sec = seconds ? ':' + p.second : ''
  if (effective.value.time_format === '12h') {
    const h = Number(p.hour)
    return `${h % 12 || 12}:${p.minute}${sec} ${h >= 12 ? 'PM' : 'AM'}`
  }
  return `${p.hour}:${p.minute}${sec}`
}

export function fmtDate(v) {
  const d = toDate(v)
  return d ? dateOf(parts(d)) : ''
}
export function fmtTime(v, { seconds = true } = {}) {
  const d = toDate(v)
  return d ? timeOf(parts(d), seconds) : ''
}
export function fmtDateTime(v, { seconds = true } = {}) {
  const d = toDate(v)
  if (!d) return ''
  const p = parts(d)
  return d.dateOnly ? dateOf(p) : `${dateOf(p)} ${timeOf(p, seconds)}`
}
