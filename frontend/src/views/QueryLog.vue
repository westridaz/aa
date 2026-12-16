<script setup>
import { ref, computed, watch, onMounted, onUnmounted } from 'vue'
import { fmtDate, fmtTime } from '../format'
import api from '../api'
import { t, tn } from '../i18n'

const entries = ref([])
const zones = ref([])
const servers = ref([])
const loading = ref(false)
const meta = ref({ servers_queried: 0, total_fetched: 0 })

const filterZone = ref('')
const filterServer = ref('')
const search = ref('')
const status = ref('all')
const limit = ref(100)

const serverOptions = computed(() =>
  filterZone.value ? servers.value.filter((s) => String(s.zone_id) === filterZone.value) : servers.value
)

const STATUSES = [
  ['all', 'All'], ['blocked', 'Blocked'], ['filtered', 'Filtered'],
  ['processed', 'Allowed'], ['rewritten', 'Rewritten'],
  ['whitelisted', 'Allowlisted'], ['safe_search', 'Safe search'],
]

// Column definitions drive both the <colgroup> and the header. `w` is a RELATIVE weight (a starting width in px that is
// scaled to the card), `min` the narrowest a column may be made. Root cause of the half-empty table: the table width used
// to be the SUM of persisted pixel widths, so on a wide card it stayed at its old pixel total instead of using the card.
// Widths are now weights: the table fills the card when the weights add up to less than it, and scrolls inside the card
// when they add up to more.
const COLUMNS = [
  { key: 'time', label: 'Time', w: 184, min: 172 },
  { key: 'server', label: 'Server', w: 160, min: 150 },
  { key: 'client', label: 'Client', w: 200, min: 100 },
  { key: 'domain', label: 'Domain', w: 380, min: 220 },
  { key: 'type', label: 'Type', w: 64, min: 58 },
  { key: 'result', label: 'Result', w: 84, min: 70 },
  { key: 'answer', label: 'Answer', w: 200, min: 80 },
  { key: 'upstream', label: 'Upstream', w: 200, min: 80 },
  { key: 'ms', label: 'ms', w: 60, min: 54, align: 'right' },
]
const STORAGE_KEY = 'qlog-col-widths-v2'
const LEGACY_KEY = 'qlog-col-widths-v1' // pixel widths from earlier versions: kept as the user's proportions

function valid(a) { return Array.isArray(a) && a.length === COLUMNS.length && a.every((n) => Number.isFinite(n) && n > 0) }
// `custom` = the person has dragged an edge (saved widths). Defaults FIT the card instead.
let customSaved = false
function loadWidths() {
  try {
    const v2 = JSON.parse(localStorage.getItem(STORAGE_KEY))
    if (valid(v2)) { customSaved = true; return v2 }
    const v1 = JSON.parse(localStorage.getItem(LEGACY_KEY))
    if (valid(v1)) { customSaved = true; return v1.map((n, i) => Math.max(COLUMNS[i].min, n)) } // old px values become weights (their proportions)
  } catch { /* ignore bad storage */ }
  return COLUMNS.map((c) => c.w)
}
const widths = ref(loadWidths())
const custom = ref(customSaved)
const avail = ref(0)
const scroller = ref(null)
const MINS = COLUMNS.map((c) => c.min)
// px per column.
//  default widths: fit the card exactly, each column between its minimum and its preferred width (below the sum of the
//    minimums the table scrolls inside the card);
//  saved (dragged) widths: exactly what was set, grown in proportion only when the card is wider than their sum.
const colPx = computed(() => {
  const w = widths.value
  const sum = w.reduce((a, b) => a + b, 0)
  const A = avail.value
  if (!custom.value && A > 0) {
    const sMin = MINS.reduce((a, b) => a + b, 0)
    if (A >= sum) return w.map((x) => Math.round(x * A / sum))
    if (A <= sMin) return MINS.slice()
    const t = (A - sMin) / (sum - sMin)
    return w.map((x, i) => Math.round(MINS[i] + (x - MINS[i]) * t))
  }
  const k = A > sum ? A / sum : 1
  return w.map((x) => Math.round(x * k))
})
const tableWidth = computed(() => colPx.value.reduce((a, b) => a + b, 0))
let ro = null
onMounted(() => {
  if (typeof ResizeObserver !== 'undefined' && scroller.value) {
    ro = new ResizeObserver(() => { avail.value = scroller.value ? scroller.value.clientWidth : 0 })
    ro.observe(scroller.value)
  }
  avail.value = scroller.value ? scroller.value.clientWidth : 0
})

let resizing = null
function startResize(e, i) {
  const x = e.touches ? e.touches[0].clientX : e.clientX
  widths.value = colPx.value.slice() // freeze what is on screen, so the dragged edge follows the pointer exactly
  custom.value = true
  resizing = { i, startX: x, startW: widths.value[i] }
  window.addEventListener('mousemove', onResize)
  window.addEventListener('mouseup', stopResize)
  window.addEventListener('touchmove', onResize, { passive: false })
  window.addEventListener('touchend', stopResize)
  document.body.classList.add('col-resizing')
  e.preventDefault()
}
function onResize(e) {
  if (!resizing) return
  const x = e.touches ? e.touches[0].clientX : e.clientX
  const next = widths.value.slice()
  next[resizing.i] = Math.max(COLUMNS[resizing.i].min, resizing.startW + (x - resizing.startX))
  widths.value = next
  if (e.cancelable) e.preventDefault()
}
function stopResize() {
  resizing = null
  window.removeEventListener('mousemove', onResize)
  window.removeEventListener('mouseup', stopResize)
  window.removeEventListener('touchmove', onResize)
  window.removeEventListener('touchend', stopResize)
  document.body.classList.remove('col-resizing')
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(widths.value)) } catch { /* private mode */ }
}
function resetWidths() {
  widths.value = COLUMNS.map((c) => c.w)
  custom.value = false
  try { localStorage.removeItem(STORAGE_KEY); localStorage.removeItem(LEGACY_KEY) } catch { /* private mode */ }
}

async function loadFilters() {
  const [z, s] = await Promise.all([api.get('/zones'), api.get('/servers')])
  zones.value = z.data
  servers.value = s.data
}

// Optional, off by default: hide the agent's own readiness probe (loopback client, root name, type NS). Anything else stays.
const hideInternal = ref((() => { try { return localStorage.getItem('querylog-hide-internal') === '1' } catch { return false } })())
watch(hideInternal, (v) => { try { localStorage.setItem('querylog-hide-internal', v ? '1' : '0') } catch { /* private mode */ } load() })

let inFlight = false
async function load(silent = false) {
  if (silent === true && inFlight) return
  inFlight = true
  if (silent !== true) loading.value = true
  try {
    const params = { response_status: status.value, limit: limit.value }
    if (hideInternal.value) params.hide_internal = true
    if (filterZone.value) params.zone_id = Number(filterZone.value)
    if (filterServer.value) params.server_id = Number(filterServer.value)
    if (search.value.trim()) params.search = search.value.trim()
    const { data } = await api.get('/querylog', { params })
    entries.value = data.entries
    meta.value = { servers_queried: data.servers_queried, total_fetched: data.total_fetched, internal: data.internal_health_checks || 0 }
  } catch (e) {
    if (silent !== true) throw e // a background refresh just tries again
  } finally {
    inFlight = false
    loading.value = false
  }
}

// Live mode: re-read the servers' own query logs every few seconds, without
// the spinner, and only while the tab is visible.
const live = ref((() => { try { return localStorage.getItem('querylog-live') !== '0' } catch { return true } })())
let liveTimer = null
function setLiveTimer() {
  clearInterval(liveTimer)
  liveTimer = live.value ? setInterval(() => { if (!document.hidden) load(true) }, 3000) : null
}
watch(live, (v) => {
  try { localStorage.setItem('querylog-live', v ? '1' : '0') } catch { /* private mode */ }
  setLiveTimer()
})
onUnmounted(() => { clearInterval(liveTimer); if (ro) ro.disconnect() })

watch(filterZone, () => { filterServer.value = '' })
watch([filterZone, filterServer, status, limit], load)

// Debounce search typing.
let debounce
watch(search, () => { clearTimeout(debounce); debounce = setTimeout(load, 400) })

function fmt(d) {
  if (!d) return '—'
  const dt = new Date(d)
  return fmtTime(dt) + ' ' + fmtDate(dt)
}

onMounted(async () => { await loadFilters(); await load(); setLiveTimer() })
</script>

<template>
  <div class="topbar">
    <h1>{{ t('Query Log') }}</h1>
    <div class="ql-actions">
      <label class="live-toggle" :title="t('Re-read the query logs every 3 seconds')">
        <input type="checkbox" v-model="live" data-testid="ql-live" /> {{ t('Live') }}
      </label>
      <button class="btn btn-primary" data-testid="ql-refresh" :disabled="loading" @click="load()">
        <span v-if="loading" class="spinner"></span><span>{{ t('Refresh') }}</span>
      </button>
    </div>
  </div>
  <div class="content ql-content">
    <div class="toolbar ql-toolbar">
      <div class="filters">
        <input v-model="search" :placeholder="t('Search domain or client…')" style="min-width:240px" />
        <select v-model="filterZone">
          <option value="">{{ t('All zones') }}</option>
          <option v-for="z in zones" :key="z.id" :value="String(z.id)">{{ z.name }}</option>
        </select>
        <select v-model="filterServer">
          <option value="">{{ t('All servers') }}</option>
          <option v-for="s in serverOptions" :key="s.id" :value="String(s.id)">{{ s.name }}</option>
        </select>
        <select v-model="status">
          <option v-for="[v, label] in STATUSES" :key="v" :value="v">{{ t(label) }}</option>
        </select>
        <select v-model.number="limit">
          <option :value="50">50</option><option :value="100">100</option>
          <option :value="200">200</option><option :value="500">500</option>
        </select>
        <label class="ql-check" :title="t('The agent asks its own AdGuard Home for the root NS record every few seconds to prove DNS works. Only that exact query (loopback client, root name, type NS) is hidden.')">
          <input type="checkbox" v-model="hideInternal" data-testid="hide-internal" />
          {{ t('Hide internal health checks') }}<span v-if="meta.internal" data-testid="internal-count">&nbsp;({{ meta.internal }})</span>
        </label>
      </div>
      <span class="muted ql-meta">
        {{ t('{n} shown', { n: entries.length }) }} · {{ tn('{n} server', '{n} servers', meta.servers_queried) }}
        <button class="link-btn" data-testid="ql-reset" @click="resetWidths">{{ t('reset columns') }}</button>
      </span>
    </div>

    <div ref="scroller" class="card qlog-scroll" data-testid="ql-scroll">
      <table class="qlog" data-testid="ql-table" :style="{ width: tableWidth + 'px' }">
        <colgroup>
          <col v-for="(c, i) in COLUMNS" :key="c.key" :style="{ width: colPx[i] + 'px' }" />
        </colgroup>
        <thead><tr>
          <th v-for="(c, i) in COLUMNS" :key="c.key" :data-col="c.key" :style="c.align ? { textAlign: c.align } : null">
            <span>{{ t(c.label) }}</span>
            <span v-if="i < COLUMNS.length - 1" class="col-resizer"
                  @mousedown="startResize($event, i)" @touchstart="startResize($event, i)"></span>
          </th>
        </tr></thead>
        <tbody>
          <tr v-for="(e, i) in entries" :key="i">
            <td class="muted clip" :title="e.time">{{ fmt(e.time) }}</td>
            <td class="clip" :title="e.server">{{ e.server }}</td>
            <td class="clip" :class="{ mono: !e.client_name }"
                :title="e.client_name ? `${e.client_name} (${e.client})` : e.client">
              {{ e.client_name || e.client }}
            </td>
            <td class="mono domain" :title="e.question">
              <strong>{{ e.question }}</strong>
              <span v-if="e.cached" class="badge offline" style="margin-left:6px">{{ t('cached') }}</span>
            </td>
            <td class="muted" :title="e.type">{{ e.type }}</td>
            <td style="white-space:nowrap">
              <span v-if="e.blocked" class="badge error">{{ t('blocked') }}</span>
              <span v-else-if="e.reason && e.reason.startsWith('Rewrite')" class="badge global">{{ t('rewritten') }}</span>
              <span v-else class="badge synced">{{ t('ok') }}</span>
            </td>
            <td class="mono muted clip" :title="e.answer">{{ e.answer }}</td>
            <td class="mono muted clip" :title="e.upstream">{{ e.upstream }}</td>
            <td class="muted" style="text-align:right">{{ e.elapsed_ms ? Number(e.elapsed_ms).toFixed(1) : '' }}</td>
          </tr>
          <tr v-if="!entries.length"><td colspan="9" class="empty">{{ loading ? t('Loading…') : t('No queries match.') }}</td></tr>
        </tbody>
      </table>
    </div>
    <p class="hint ql-hint">
      {{ t('Combined view shows the most recent {n} queries from each selected server, merged by time.', { n: limit }) }}
      {{ t('Drag a column edge to resize; hover a truncated cell to see its full value.') }}
    </p>
  </div>
</template>

<style scoped>
.ql-actions { display: inline-flex; align-items: center; gap: 12px; }
.ql-actions .live-toggle { margin-right: 0; }
.ql-content { padding-top: 6px; }
.ql-toolbar { margin-bottom: 10px; }
.ql-check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; color: var(--text-muted); white-space: nowrap; cursor: pointer; }
.ql-check input { width: auto; margin: 0; }
.ql-meta { white-space: nowrap; }
.ql-hint { margin-top: 6px; }
/* The card scrolls horizontally on its own (never the page); min-width:0 lets it shrink inside the flex/grid main area. */
.qlog-scroll { overflow-x: auto; max-width: 100%; min-width: 0; }
/* Fixed layout + explicit col widths: long answers/upstreams clip instead of
   blowing out the table, and column widths are driven by the <colgroup>. The width itself is set from the card
   (see colPx), not from the sum of saved pixels; max-content is never used. */
.qlog { table-layout: fixed; width: 100%; }
.qlog th, .qlog td { overflow: hidden; padding: 9px 12px; }
.qlog th { position: relative; white-space: nowrap; }
.qlog .clip {
  white-space: nowrap;
  text-overflow: ellipsis;
}
/* Domain is the column you most want to read — let it wrap rather than clip. */
.qlog .domain {
  white-space: normal;
  overflow-wrap: anywhere;
}
/* Drag handle on the right edge of each header. */
.col-resizer {
  position: absolute;
  top: 0;
  right: 0;
  width: 8px;
  height: 100%;
  cursor: col-resize;
  user-select: none;
}
.col-resizer:hover { background: var(--accent, #67b279); opacity: 0.4; }
.link-btn {
  background: none;
  border: none;
  color: var(--accent, #67b279);
  cursor: pointer;
  font: inherit;
  padding: 0;
  margin-left: 10px;
}
.link-btn:hover { text-decoration: underline; }
@media (max-width: 720px) {
  .ql-toolbar { flex-direction: column; align-items: stretch; }
  .ql-actions { gap: 8px; }
  .filters input { min-width: 0 !important; width: 100%; }
}
</style>
