<script setup>
// Insights → Lists: how the lists and their sources are doing, from the
// refresh history the app already keeps.
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import api from '../api'
import SeriesChart from '../components/SeriesChart.vue'
import TablePager from '../components/TablePager.vue'
import { usePaged } from '../utils/paged'
import { t, localeTag } from '../i18n'

const days = ref(7)
const listId = ref(null)
const data = ref(null)
const loading = ref(true)
const error = ref('')
let timer = null

async function load() {
  try {
    const params = { days: days.value }
    if (listId.value) params.list_id = listId.value
    data.value = (await api.get('/lists/insights', { params })).data
    if (!listId.value) listId.value = data.value.chosen
    error.value = ''
  } catch (e) { error.value = e.response?.data?.detail || t('Could not load list insights') } finally { loading.value = false }
}
watch([days, listId], load)
onMounted(() => { load(); timer = setInterval(() => { if (!document.hidden) load() }, 60000) })
onBeforeUnmount(() => clearInterval(timer))

const num = (n) => (n == null ? '—' : Number(n).toLocaleString(localeTag()))
const utcMs = (d) => new Date(d.endsWith('Z') || d.includes('+') ? d : d + 'Z').getTime()
function ago(d) {
  if (!d) return t('never')
  const s = Math.max(0, (Date.now() - utcMs(d)) / 1000)
  return s < 90 ? t('just now') : s < 5400 ? t('{n} min ago', { n: Math.round(s / 60) }) : s < 129600 ? t('{n} h ago', { n: Math.round(s / 3600) }) : t('{n} d ago', { n: Math.round(s / 86400) })
}
const SERIES = computed(() => [{ key: 'domains', label: t('Domains'), color: 'var(--chart-queries)' }])

// Added / removed per day, drawn as bars above and below a zero line (heights in %).
const bars = computed(() => {
  const rows = data.value?.daily || []
  const max = Math.max(1, ...rows.map((r) => Math.max(r.added, r.removed)))
  return rows.map((r) => ({ day: r.day, added: r.added, removed: r.removed, ah: (r.added / max) * 100, rh: (r.removed / max) * 100 }))
})
const dayLabel = (d) => new Date(utcMs(d)).toLocaleDateString(localeTag(), { day: 'numeric', month: 'short', timeZone: 'UTC' })
const tickEvery = computed(() => Math.max(1, Math.ceil((data.value?.daily.length || 1) / 7)))

const maxSource = computed(() => Math.max(1, ...(data.value?.top_sources || []).map((r) => r.domains)))
// Sizes span orders of magnitude, so bars use a log scale.
const sizeW = (n) => Math.max(3, (Math.log10(Math.max(1, n)) / Math.log10(Math.max(10, ...(data.value?.sizes || []).map((r) => r.domains)))) * 100)
const sizes = computed(() => [...(data.value?.sizes || [])].sort((a, b) => b.domains - a.domains))

const STATE = { ok: ['synced', 'OK'], failing: ['error', 'Failing'], stale: ['drift', 'Stale'], new: ['offline', 'Not refreshed yet'], off: ['offline', 'Switched off'] }
const stateFilter = ref('all')
const health = computed(() => (data.value?.health || []).filter((h) =>
  stateFilter.value === 'all' ? true : stateFilter.value === 'attention' ? (h.state === 'failing' || h.state === 'stale') : h.state === stateFilter.value))
const paged = usePaged(health, (h) => `${h.name} ${h.state} ${h.last_error || ''}`, 8)
const problems = computed(() => (data.value?.health || []).filter((h) => h.state === 'failing' || h.state === 'stale').length)
</script>

<template>
  <div class="topbar">
    <h1>{{ t('Lists') }}</h1>
    <div class="filters">
      <select v-model.number="days">
        <option :value="7">{{ t('7 days') }}</option>
        <option :value="14">{{ t('14 days') }}</option>
                <option :value="30">{{ t('30 days') }}</option>
        <option :value="90">{{ t('90 days') }}</option>
      </select>
    </div>
  </div>
  <div class="content">
    <div v-if="error" class="alert alert-error">{{ error }}</div>
    <div v-if="loading" class="card"><div class="empty">{{ t('Loading…') }}</div></div>
    <template v-else-if="data">
      <div class="stats-grid">
        <div class="stat"><div class="value">{{ num(data.totals.blocking) }}</div><div class="label">{{ t('Blocking rules') }}</div></div>
        <div class="stat"><div class="value">{{ num(data.totals.exceptions) }}</div><div class="label">{{ t('Exception rules') }}</div></div>
        <div class="stat"><div class="value delta-add">+{{ num(data.totals.added_7d) }}</div><div class="label">{{ t('Added, last 7 days') }}</div></div>
        <div class="stat"><div class="value delta-rem">−{{ num(data.totals.removed_7d) }}</div><div class="label">{{ t('Removed, last 7 days') }}</div></div>
      </div>

      <div class="card" style="margin-bottom:24px">
        <div class="card-header">
          <h2>{{ t('Domains over time') }}</h2>
          <select v-model.number="listId" style="max-width:260px">
            <option v-for="l in data.lists" :key="l.id" :value="l.id">{{ l.name }}</option>
          </select>
        </div>
        <div style="padding:8px 16px 14px">
          <SeriesChart :points="data.over_time" :series="SERIES" :range-seconds="days * 86400" :height="240" zoom />
        </div>
      </div>

      <div class="card" style="margin-bottom:24px">
        <div class="card-header">
          <h2>{{ t('Added and removed per day') }}</h2>
          <span class="muted">{{ t('All sources together') }}</span>
        </div>
        <div style="padding:8px 16px 14px">
          <div class="daybars" role="img" :aria-label="t('Domains added and removed per day')">
            <div v-for="(b, i) in bars" :key="b.day" class="daybar" :title="`${dayLabel(b.day)}: +${num(b.added)} / −${num(b.removed)}`">
              <div class="up"><span :style="{ height: b.ah + '%' }"></span></div>
              <div class="down"><span :style="{ height: b.rh + '%' }"></span></div>
              <small>{{ i % tickEvery === 0 ? dayLabel(b.day) : '' }}</small>
            </div>
          </div>
          <div class="muted" style="font-size:12px"><span class="delta-add">■</span> {{ t('Added') }} &nbsp; <span class="delta-rem">■</span> {{ t('Removed') }}</div>
        </div>
      </div>

      <div class="grid-2" style="margin-bottom:24px">
        <div class="card">
          <div class="card-header"><h2>{{ t('Biggest sources') }}</h2><span class="muted">{{ t('in the list above') }}</span></div>
          <div class="hbars">
            <div v-for="r in data.top_sources" :key="r.name" class="hbar">
              <span class="hbar-name" :title="r.name">{{ r.name }}</span>
              <span class="hbar-track"><span class="hbar-fill" :style="{ width: Math.max(2, (r.domains / maxSource) * 100) + '%' }"></span></span>
              <span class="hbar-n">{{ num(r.domains) }}</span>
            </div>
            <div v-if="!data.top_sources.length" class="empty">{{ t('No sources in this list.') }}</div>
          </div>
        </div>
        <div class="card">
          <div class="card-header"><h2>{{ t('Size by list') }}</h2><span class="muted">{{ t('log scale') }}</span></div>
          <div class="hbars">
            <div v-for="r in sizes" :key="r.id" class="hbar">
              <span class="hbar-name" :title="r.name">{{ r.name }}</span>
              <span class="hbar-track"><span class="hbar-fill" :class="{ allow: r.kind === 'allowlist' }" :style="{ width: sizeW(r.domains) + '%' }"></span></span>
              <span class="hbar-n">{{ num(r.domains) }}</span>
            </div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <h2>{{ t('Source health') }}</h2>
          <span :class="problems ? 'badge error' : 'badge synced'">{{ problems ? t('{n} need attention', { n: problems }) : t('All sources healthy') }}</span>
        </div>
        <div class="health-tools">
          <input v-model="paged.query.value" type="search" class="table-search" :placeholder="t('Search sources')" :aria-label="t('Search sources')" />
          <select v-model="stateFilter" :aria-label="t('Status')">
            <option value="all">{{ t('All statuses') }}</option>
            <option value="attention">{{ t('Needs attention') }}</option>
            <option value="ok">{{ t('OK') }}</option>
            <option value="new">{{ t('Not refreshed yet') }}</option>
            <option value="off">{{ t('Switched off') }}</option>
          </select>
        </div>
        <table class="stack">
          <thead><tr><th>{{ t('Source') }}</th><th>{{ t('Status') }}</th><th>{{ t('Domains') }}</th><th>{{ t('Last refresh') }}</th><th>{{ t('Failures, 7 days') }}</th></tr></thead>
          <tbody>
            <tr v-for="h in paged.shown.value" :key="h.id">
              <td :data-label="t('Source')"><strong>{{ h.name }}</strong></td>
              <td :data-label="t('Status')">
                <span class="badge" :class="STATE[h.state][0]">{{ t(STATE[h.state][1]) }}</span>
                <div v-if="h.last_error" class="muted" style="font-size:12px;margin-top:2px">{{ h.last_error }}</div>
              </td>
              <td :data-label="t('Domains')">{{ num(h.domains) }}</td>
              <td :data-label="t('Last refresh')">{{ ago(h.last_ok_at) }}</td>
              <td :data-label="t('Failures, 7 days')">{{ h.failures_7d || '—' }}</td>
            </tr>
            <tr v-if="!(data.health || []).length"><td colspan="5" class="empty">{{ t('No sources yet.') }}</td></tr>
            <tr v-else-if="!paged.filtered.value.length"><td colspan="5" class="empty">{{ t('Nothing matches “{query}”.', { query: paged.query.value }) }}</td></tr>
          </tbody>
        </table>
        <div class="health-pager"><TablePager v-model:page="paged.page.value" :pages="paged.pages.value" :total="paged.filtered.value.length" :size="paged.size" /></div>
      </div>
    </template>
  </div>
</template>
