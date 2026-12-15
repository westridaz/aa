<script setup>
// The Dashboard is a health view: what needs attention, how the fleet and
// each zone are doing, and the traffic curve. Everything here is read from
// the control plane's own store (one sample per reconcile cycle), so the page
// loads instantly and never waits on a slow server. Per-server detail and the
// top lists live on the Traffic page.
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { fmtDateTime } from '../format'
import api from '../api'
import { useAuth } from '../stores/auth'
import { syncActivity, onSyncSettled } from '../syncActivity'
import Icon from '../components/Icon.vue'
import ZoneBadge from '../components/ZoneBadge.vue'
import SeriesChart from '../components/SeriesChart.vue'
import ActiveOperations from '../components/ActiveOperations.vue'
import { t, tn, localeTag } from '../i18n'

const auth = useAuth()
const stats = ref(null)
const zones = ref([])
const servers = ref([])
const agents = ref([])
const lbs = ref([])
const listSources = ref([])
const overview = ref(null)
const attention = ref([])
const series = ref(null)
const range = ref('24h')
const chartZone = ref('')
const starting = ref(false)
// Busy while the drift check we asked for (or any push) is in flight.
const syncing = computed(() => starting.value || syncActivity.busy)
const msg = ref('')
const loading = ref(true)
let timer = null

const SERIES = computed(() => [
  { key: 'qps', label: t('Queries/s'), color: 'var(--chart-queries)' },
  { key: 'bps', label: t('Blocked/s'), color: 'var(--chart-blocked)' },
])
const RANGES = computed(() => [['1h', t('1 hour')], ['6h', t('6 hours')], ['24h', t('24 hours')], ['7d', t('7 days')], ['30d', t('30 days')]])
const RANGE_SECONDS = { '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800, '30d': 2592000 }

async function loadBase() {
  const [s, z, sv] = await Promise.all([api.get('/stats'), api.get('/zones'), api.get('/servers')])
  stats.value = s.data
  zones.value = z.data
  servers.value = sv.data
  const [a, l, o, att, ls] = await Promise.allSettled([
    api.get('/agents'), api.get('/load-balancers'), api.get('/metrics/overview'), api.get('/metrics/attention'),
    api.get('/lists/sources'),
  ])
  listSources.value = ls.status === 'fulfilled' ? ls.value.data : []
  agents.value = a.status === 'fulfilled' ? a.value.data : []
  lbs.value = l.status === 'fulfilled' ? l.value.data : []
  overview.value = o.status === 'fulfilled' ? o.value.data : null
  attention.value = att.status === 'fulfilled' ? att.value.data : []
}

async function loadSeries() {
  const params = { range: range.value }
  if (chartZone.value) params.zone_id = Number(chartZone.value)
  try { series.value = (await api.get('/metrics/series', { params })).data } catch { series.value = null }
}

async function refresh() {
  try { await Promise.all([loadBase(), loadSeries()]) } finally { loading.value = false }
}

watch([range, chartZone], loadSeries)

// Starts a full drift check in the background; the page refreshes when it settles.
async function syncNow() {
  starting.value = true
  msg.value = ''
  try {
    await api.post('/sync/run')
    msg.value = t('Sync started: every server is being checked and repaired.')
    syncMsg = msg.value
  } catch (e) {
    msg.value = e.response?.data?.detail || t('Sync failed to start')
  } finally {
    starting.value = false
  }
}

let unsubscribe = null
let syncMsg = ''
onMounted(async () => {
  unsubscribe = onSyncSettled(() => {
    if (syncMsg && msg.value === syncMsg) msg.value = t('Sync complete')
    refresh()
  })
  await refresh()
  // Numbers only change when the server samples (every sync pass), so polling
  // faster than that is wasted; 15 s keeps up with a short SYNC_INTERVAL_SECONDS.
  timer = setInterval(() => { if (!document.hidden) refresh() }, 15000)
})
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
  if (unsubscribe) unsubscribe()
})

// ---- derived ---------------------------------------------------------------
const agentName = (id) => agents.value.find((a) => a.id === id)?.name || null
const zoneTraffic = (zoneId) => overview.value?.zones?.find((z) => z.zone_id === zoneId) || null
// lb-1.example.net -> lb-1 (IP addresses and single-label names stay as they are; the full name is the tooltip)
const shortHost = (name) => (/^[\d.]+$/.test(name) || name.includes(':') ? name : name.split('.')[0])

function zoneCard(z) {
  const zoneLbs = lbs.value.filter((l) => l.zone_id === z.id)
  // An offline balancer's last report still says owner; ignore that stale claim.
  const owner = zoneLbs.find((l) => l.status === 'online' && l.keepalived_state?.vip_owner) || null
  const src = owner || zoneLbs[0] || null
  // The balancers that do not hold the VIP: ready to take over (online) or not (offline).
  const members = [...zoneLbs].sort((a, b) => (b === owner) - (a === owner)).map((l) => ({
    name: agentName(l.agent_id) || l.name,
    role: l === owner ? 'active' : l.status === 'online' ? 'standby' : 'offline',
  }))
  const backends = src?.backends || []
  const t = zoneTraffic(z.id)
  const zoneServers = servers.value.filter((s) => s.zone_id === z.id && s.enabled !== false)
  return {
    traffic: t,
    owner: owner ? (agentName(owner.agent_id) || owner.name) : null,
    balancers: zoneLbs.length,
    members,
    mode: zoneLbs[0]?.mode || null,
    backendsUp: backends.filter((b) => b.live?.state === 'up' && !b.live?.drained).length,
    backendsTotal: backends.length,
    servers: zoneServers.length,
    serversOnline: zoneServers.filter((s) => s.status === 'online').length,
  }
}
const num = (n) => (n == null ? '—' : Number(n).toLocaleString(localeTag()))
const fixed = (n, d = 1) => (n == null ? '—' : Number(n).toFixed(d))
function fmt(d) { return d ? fmtDateTime(d) : '—' }
function ago(d) {
  if (!d) return '—'
  const s = Math.max(0, (Date.now() - new Date(d).getTime()) / 1000)
  return s < 90 ? t('{n} s ago', { n: Math.round(s) }) : s < 5400 ? t('{n} min ago', { n: Math.round(s / 60) }) : t('{n} h ago', { n: Math.round(s / 3600) })
}
const critical = computed(() => attention.value.filter((i) => i.severity === 'critical').length)
const warnings = computed(() => attention.value.filter((i) => i.severity === 'warning').length)
const tileTone = (t) => (t.of == null ? '' : !t.of ? 'idle' : t.value === t.of ? '' : 'bad')
const tiles = computed(() => {
  const s = stats.value || {}
  const f = overview.value?.fleet
  const list = [
    { label: t('Servers online'), value: s.servers_online ?? 0, of: s.servers ?? 0, link: '/servers', icon: 'servers' },
    { label: t('Servers in sync'), value: s.servers_in_sync ?? 0, of: s.servers ?? 0, link: '/servers', icon: 'check' },
  ]
  if (s.agents != null) list.push({ label: t('Hosts online'), value: s.agents_online ?? 0, of: s.agents, link: '/hosts', icon: 'hosts' })
  if (s.load_balancers != null) list.push({ label: t('Balancers in sync'), value: s.load_balancers_in_sync ?? 0, of: s.load_balancers, link: '/load-balancers', icon: 'balancers' })
  const on = listSources.value.filter((x) => x.enabled)
  if (on.length) list.push({ label: t('Sources'), value: on.filter((x) => x.last_ok_at && !x.last_error).length, of: on.length, link: '/lists/sources', icon: 'lists' })
  list.push({ label: t('Queries/s now'), value: f?.qps == null ? '—' : fixed(f.qps), link: '/traffic', icon: 'traffic' })
  list.push({ label: t('Blocked, last 24 h'), value: f ? f.blocked_pct + '%' : '—', link: '/traffic', icon: 'filtering' })
  return list
})
const updatedAt = computed(() => (stats.value ? fmtDateTime(new Date(), { seconds: false }) : ''))
</script>

<template>
  <div class="topbar">
    <div>
      <h1>{{ t('Overview') }}</h1>
      <div class="subtitle">
        <template v-if="updatedAt">{{ t('Updated {when}', { when: updatedAt }) }}</template>
        <template v-if="stats?.last_sync"> · {{ t('last sync') }} <span :title="fmt(stats.last_sync)">{{ ago(stats.last_sync) }}</span></template>
      </div>
    </div>
    <div class="flex" style="gap:10px;align-items:center">
      <button v-if="auth.can('sync')" class="btn btn-primary" :disabled="syncing" @click="syncNow">
        <span v-if="syncing" class="spinner"></span>
        <span>{{ t('Sync now') }}</span>
      </button>
    </div>
  </div>
  <div class="content dash" v-if="stats">
    <div v-if="msg" class="alert alert-success">{{ msg }}</div>

    <section class="stat-grid" :aria-label="t('Fleet at a glance')">
      <component :is="t.link ? 'router-link' : 'div'" v-for="t in tiles" :key="t.label" :to="t.link" class="stat-tile">
        <Icon :name="t.icon" :size="22" class="stat-icon" />
        <span class="stat-label">{{ t.label }}</span>
        <span class="stat-value" :class="tileTone(t)">{{ t.value }}<span v-if="t.of != null" class="of">&nbsp;/&nbsp;{{ t.of }}</span></span>
      </component>
    </section>

    <!-- Encrypted DNS provisioning and withdrawal, and agent upgrades in flight; hidden when idle -->
    <ActiveOperations />

    <!-- Needs attention: only when there is something to act on -->
    <section v-if="attention.length" class="card attention" :class="critical ? 'has-critical' : 'has-warning'" :aria-label="t('Needs attention')">
      <div class="card-header">
        <h2>{{ t('Needs attention') }}</h2>
        <span class="muted">{{ t('{n} critical', { n: critical }) }}, {{ tn('{n} warning', '{n} warnings', warnings) }}</span>
      </div>
      <div class="attention-list">
        <router-link v-for="(i, idx) in attention" :key="idx" :to="i.link" class="attention-item">
          <span class="sev-dot" :class="i.severity"></span>
          <span class="attention-kind">{{ t(i.kind.replace('_', ' ')) }}</span>
          <strong>{{ i.name }}</strong>
          <span class="attention-msg">{{ i.message }}</span>
        </router-link>
      </div>
    </section>

    <!-- Zones as rows -->
    <section v-if="zones.length" class="card">
      <div class="card-header">
        <h2>{{ t('Zones') }}</h2>
        <router-link class="muted" to="/zones">{{ t('Manage zones') }}</router-link>
      </div>
      <table class="zone-table">
        <thead>
          <tr>
            <th>{{ t('Zone') }}</th><th>{{ t('Virtual IPs') }}</th><th>{{ t('Balancers') }}</th><th>{{ t('Servers') }}</th><th>{{ t('Backends') }}</th>
            <th class="num">{{ t('Queries/s') }}</th><th class="num">{{ t('Blocked, 24 h') }}</th><th></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="z in zones" :key="z.id">
            <td>
              <div class="zone-name">
                <ZoneBadge :id="z.id" :label="z.name" />
                <span v-if="zoneCard(z).mode" class="badge" :class="'mode-' + zoneCard(z).mode">{{ zoneCard(z).mode }}</span>
              </div>
            </td>
            <td>
              <div v-if="z.vip" class="mono vip-line"><span class="fam">v4</span>{{ z.vip }}</div>
              <div v-if="z.vip6" class="mono vip-line"><span class="fam">v6</span>{{ z.vip6 }}</div>
              <span v-if="!z.vip && !z.vip6" class="muted">{{ t('None') }}</span>
            </td>
            <td>
              <div v-if="(z.vip || z.vip6) && zoneCard(z).members.length" class="lb-members">
                <div v-for="m in zoneCard(z).members" :key="m.name" class="lb-member">
                  <strong :title="m.name">{{ shortHost(m.name) }}</strong>
                  <span class="badge" :class="m.role === 'active' ? 'synced' : m.role === 'offline' ? 'error' : 'offline'">{{ t(m.role === 'active' ? 'Active' : m.role === 'offline' ? 'Offline' : 'Standby') }}</span>
                </div>
                <div v-if="!zoneCard(z).owner" class="tone-red lb-noowner">{{ t('No owner') }}</div>
              </div>
              <span v-else-if="!zoneCard(z).balancers" class="muted" :title="t('No balancer in this zone')">{{ t('N/A') }}</span>
              <span v-else class="muted">—</span>
            </td>
            <td :class="zoneCard(z).servers && zoneCard(z).serversOnline < zoneCard(z).servers ? 'tone-amber' : ''">
              {{ zoneCard(z).serversOnline }} / {{ zoneCard(z).servers }}
            </td>
            <td>
              <span v-if="zoneCard(z).balancers" :class="zoneCard(z).backendsTotal && zoneCard(z).backendsUp < zoneCard(z).backendsTotal ? 'tone-amber' : ''">{{ zoneCard(z).backendsUp }} / {{ zoneCard(z).backendsTotal }}</span>
              <span v-else class="muted">—</span>
            </td>
            <td class="num">{{ zoneCard(z).traffic?.qps == null ? '—' : fixed(zoneCard(z).traffic.qps) }}</td>
            <td class="num">{{ zoneCard(z).traffic ? zoneCard(z).traffic.blocked_pct + '%' : '—' }}</td>
            <td>
              <div class="row-actions">
                <router-link class="btn btn-sm" :to="{ path: '/traffic', query: { zone: z.id } }">{{ t('Traffic') }}</router-link>
                <router-link v-if="z.vip || z.vip6" class="btn btn-sm" to="/load-balancers">{{ t('Balancers') }}</router-link>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </section>
    <section v-else class="card">
      <div class="empty">
        {{ t('No zones yet.') }} <router-link to="/zones">{{ t('Create a zone') }}</router-link> {{ t('to group servers, records and a shared virtual IP.') }}
      </div>
    </section>

    <!-- Traffic -->
    <section class="card">
      <div class="card-header">
        <h2>{{ t('Traffic') }}</h2>
        <div class="filters">
          <select v-model="chartZone" :aria-label="t('Zone')">
            <option value="">{{ t('All zones') }}</option>
            <option v-for="z in zones" :key="z.id" :value="String(z.id)">{{ z.name }}</option>
          </select>
          <select v-model="range" :aria-label="t('Time range')">
            <option v-for="[v, l] in RANGES" :key="v" :value="v">{{ l }}</option>
          </select>
          <router-link class="muted" to="/traffic">{{ t('Top domains and clients') }}</router-link>
        </div>
      </div>
      <div class="chart-wrap">
        <SeriesChart :points="series?.points || []" :series="SERIES" :range-seconds="RANGE_SECONDS[range]" :height="320" />
        <div class="hint" style="margin-top:8px">
          {{ tn('Fleet-wide, summed over {n} server, one point per {step}.', 'Fleet-wide, summed over {n} servers, one point per {step}.', series?.entities ?? 0).replace('{step}', series ? (series.step_s >= 3600 ? series.step_s / 3600 + ' h' : series.step_s / 60 + ' min') : '…') }}
          <span v-if="overview?.as_of">{{ t('Latest sample {when}.', { when: ago(overview.as_of) }) }}</span>
        </div>
      </div>
    </section>
  </div>
  <div v-else-if="!loading" class="content"><div class="empty">{{ t('Could not load the dashboard.') }}</div></div>
</template>
