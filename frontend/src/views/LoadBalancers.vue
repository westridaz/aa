<script setup>
import { ref, computed, watch, onMounted, onUnmounted } from 'vue'
import { fmtDateTime, fmtTime } from '../format'
import api from '../api'
import { useAuth } from '../stores/auth'
import Modal from '../components/Modal.vue'
import ActionMenu from '../components/ActionMenu.vue'
import ZoneBadge from '../components/ZoneBadge.vue'
import { t, localeTag } from '../i18n'

const auth = useAuth()
const lbs = ref([])
const zones = ref([])
const agents = ref([])
const msg = ref('')
const error = ref('')
const busyId = ref(null)

// Selected balancer (detail panel) and its live data
const selectedId = ref(null)
const live = ref(null)          // { dnsdist, keepalived } fresh from the agent
const liveError = ref('')
const liveAt = ref(null)
let pollTimer = null

// Create / edit modal
const showModal = ref(false)
const editing = ref(null)
const form = ref({})
const saving = ref(false)
const formError = ref('')

// Backend edit modal
const backendTarget = ref(null)   // { lb, backend }
const backendForm = ref({})
const backendError = ref('')

// Logs modal (dnsdist / keepalived on the balancer's host)
const logsTarget = ref(null)
const logsService = ref('dnsdist')
const logs = ref(null)
const logsError = ref('')
const logsLoading = ref(false)

const POLICIES = [
  { value: 'leastOutstanding', label: 'Least outstanding (recommended)' },
  { value: 'roundrobin', label: 'Round robin' },
  { value: 'wrandom', label: 'Weighted random' },
  { value: 'whashed', label: 'Weighted hash (same name → same backend)' },
  { value: 'firstAvailable', label: 'First available (ordered failover)' },
]
const DEFAULT_ACL = ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10']
const MODES = [
  { value: 'dnsdist', label: 'dnsdist proxy', hint: 'per-query stats, works across VLANs; backends see the balancer\'s address' },
  { value: 'ipvs', label: 'IPVS direct routing', hint: 'kernel L4, backends see the real client; needs a zone VIP and one L2 segment' },
]
const ALGOS = [
  { value: 'wlc', label: 'Weighted least-connection (recommended)' },
  { value: 'rr', label: 'Round robin' },
  { value: 'wrr', label: 'Weighted round robin' },
  { value: 'lc', label: 'Least-connection' },
  { value: 'sh', label: 'Source hash (same client → same backend)' },
]
const isIpvs = (lb) => lb?.mode === 'ipvs'
const algoName = (v) => { const a = ALGOS.find((x) => x.value === v); return a ? t(a.label).split(' (')[0] : v }
const policyName = (v) => { const p = POLICIES.find((x) => x.value === v); return p ? t(p.label).split(' (')[0] : v }

const zoneName = (id) => zones.value.find((z) => z.id === id)?.name || t('Unzoned')
const zoneOf = (lb) => zones.value.find((z) => z.id === lb.zone_id)
const agentOf = (id) => agents.value.find((a) => a.id === id)
const agentName = (id) => agentOf(id)?.name || (id ? t('host #{id}', { id }) : '—')

const selected = computed(() => lbs.value.find((l) => l.id === selectedId.value) || null)

async function load() {
  const [l, z] = await Promise.all([api.get('/load-balancers'), api.get('/zones')])
  lbs.value = l.data
  zones.value = z.data
  try { agents.value = (await api.get('/agents')).data } catch { agents.value = [] }
}

// ---- derived per-row numbers (from the stored snapshot in the list) -------
function backendsOf(lb) { return lb.backends || [] }
function upCount(lb) { return backendsOf(lb).filter((b) => b.live?.state === 'up' && !b.live?.drained).length }
function downCount(lb) { return backendsOf(lb).filter((b) => b.live?.state === 'down').length }
function drainedCount(lb) { return backendsOf(lb).filter((b) => b.live?.drained).length }
function qpsOf(lb) {
  const bs = backendsOf(lb).filter((b) => b.live && b.live.qps != null)
  if (!bs.length) return null
  return bs.reduce((n, b) => n + Number(b.live.qps || 0), 0)
}
// An offline host's last report still says owner; that claim is stale, so only a
// balancer that is reachable counts as holding the VIP.
function vipOwner(lb) { return lb.status === 'online' && !!lb.keepalived_state?.vip_owner }
// In ipvs mode only the VIP owner schedules queries; a standby's counters are
// history from its last spell as owner. Agents report `director` since the
// sync-daemon fix; older ones fall back to the VIP ownership flag.
function ipvsStandby(lb) {
  if (!isIpvs(lb) || !lb.keepalived_state) return false
  const d = lb.keepalived_state?.ipvs?.director
  return d == null ? !vipOwner(lb) : !d
}
function ownerOf(zone) {
  const lb = lbs.value.find((l) => l.zone_id === zone.id && vipOwner(l))
  return lb ? agentName(lb.agent_id) : null
}
function num(n) { return n == null ? '—' : Number(n).toLocaleString(localeTag()) }
function fixed(n, d = 1) { return n == null ? '—' : Number(n).toFixed(d) }
function fmt(d) { return d ? fmtDateTime(d) : '—' }

// ---- detail panel: merge the stored snapshot with the fresh agent state ----
function addrKey(address, port) {
  if (!address) return ''
  const a = address.includes(':') && !address.startsWith('[') ? `[${address}]` : address
  return port != null ? `${a}:${port}` : a
}

const detailIpvs = computed(() => live.value?.keepalived?.ipvs || selected.value?.keepalived_state?.ipvs || null)

const detailBackends = computed(() => {
  const lb = selected.value
  if (!lb) return []
  if (isIpvs(lb)) return ipvsBackends(lb)
  const fresh = live.value?.dnsdist?.backends || []
  const byAddr = new Map(fresh.map((f) => [f.address, f]))
  const byName = new Map(fresh.map((f) => [f.name, f]))
  const rows = backendsOf(lb).map((b) => {
    // The control plane names dnsdist backends "<server-name>-<server id>"; match on
    // that first, then on address, then on the bare server name.
    const f = fresh.find((x) => typeof x.name === 'string' && x.name.endsWith(`-${b.server_id}`))
      || byAddr.get(addrKey(b.address, b.port)) || byName.get(b.server_name) || null
    const l = f
      ? { state: f.state, drained: f.drained, qps: f.qps, queries: f.queries, responses: f.responses,
          latency_ms: f.latency_ms, outstanding: f.outstanding, drop_rate: f.drop_rate,
          send_errors: f.send_errors, health_failures: f.health_failures }
      : (b.live || null)
    return { ...b, live: l }
  })
  const total = rows.reduce((n, r) => n + Number(r.live?.queries || 0), 0)
  return rows.map((r) => ({ ...r, share: total ? (Number(r.live?.queries || 0) / total) * 100 : 0 }))
})

// IPVS mode: live numbers come from keepalived's view of the kernel table.
function ipvsBackends(lb) {
  const fresh = detailIpvs.value?.backends || []
  const byAddr = new Map(fresh.map((f) => [addrKey(f.address, f.port), f]))
  const rows = backendsOf(lb).map((b) => {
    const f = fresh.find((x) => typeof x.name === 'string' && x.name.endsWith(`-${b.server_id}`))
      || byAddr.get(addrKey(b.address, b.port)) || null
    const l = f
      ? { state: f.state, drained: f.drained, qps: f.in_pps, queries: f.in_pkts, conns: f.conns,
          active_conns: f.active_conns, inactive_conns: f.inactive_conns, in_bytes: f.in_bytes, cps: f.cps,
          weight: f.weight }
      : (b.live || null)
    return { ...b, live: l }
  })
  // Packet counters are null when the agent read the table from /proc (no
  // ipvsadm); a null share keeps the bar empty rather than claiming 0%.
  const total = rows.reduce((n, r) => n + Number(r.live?.queries || 0), 0)
  return rows.map((r) => ({
    ...r,
    share: r.live?.queries == null ? null : (total ? (Number(r.live.queries) / total) * 100 : 0),
  }))
}

// Diagnostics the agent attaches to the keepalived ipvs block (older agents send none).
const ipvsDiag = computed(() => detailIpvs.value?.diagnostics || null)
const DIAG_ITEMS = [
  { key: 'ipvsadm', label: 'ipvsadm installed' },
  { key: 'module_loaded', label: 'ip_vs kernel module loaded' },
  { key: 'config_has_virtual_servers', label: 'virtual_server in keepalived config' },
  { key: 'keepalived_running', label: 'keepalived running' },
  // Reported by agents since the sync-daemon fix; hidden for older agents
  // rather than shown as a failure.
  { key: 'backup_only', label: 'standby does not re-schedule (net.ipv4.vs.backup_only)', optional: true },
]
const diagItems = computed(() => DIAG_ITEMS.filter((i) => !i.optional || (ipvsDiag.value && i.key in ipvsDiag.value)))
const syncDaemonText = computed(() => {
  const d = ipvsDiag.value?.sync_daemon
  if (!d) return null
  return { master: t('master sync daemon (this host directs)'), backup: t('backup sync daemon (this host is a standby)'),
    both: t('master and backup sync daemons'), none: t('no IPVS sync daemon: keepalived has not started it yet') }[d] || d
})
// One hint for "no virtual server programmed", in the contract's priority order.
const ipvsHint = computed(() => {
  const d = ipvsDiag.value
  if (!d) return t('keepalived has not applied the IPVS configuration on this host yet.')
  if (d.module_loaded === false) {
    if (d.container) {
      // A container cannot load kernel modules; the node that runs it must.
      return t('This host is a {container} container, so it cannot load kernel modules itself. On the node that runs it:', { container: d.container })
        + ' ' + t('`modprobe ip_vs ip_vs_wlc ip_vs_rr ip_vs_wrr ip_vs_lc ip_vs_sh` and persist them in /etc/modules-load.d/ipvs.conf, then restart keepalived here.')
    }
    return t('the ip_vs kernel module is not loaded{err}; check that the kernel ships it.', { err: d.modprobe_error ? ' ' + t('(modprobe error: {e})', { e: d.modprobe_error }) : '' })
  }
  if (d.ipvs_permission_denied) {
    // IPVS writes need CAP_NET_ADMIN in the host's own namespace, which an
    // unprivileged container's root never has. keepalived logs it per call.
    const where = d.container ? t('an unprivileged {container} container', { container: d.container }) : t('this host')
    return t('keepalived is refused by the kernel ("Permission denied") when programming IPVS: {where} cannot write the IPVS table.', { where }) + ' '
      + t('Make the balancer host privileged (or a VM), or switch this zone to dnsdist mode. Backends can stay unprivileged.')
  }
  if (d.ipvsadm === false) return t('ipvsadm is not installed; the agent installs it with keepalived, see the agent log.')
  if (d.config_has_virtual_servers === false) return t('the rendered keepalived config has no virtual_server block: the zone VIP or mode changed and the host has not converged yet.')
  if (d.keepalived_running === false) return t('keepalived is not running on this host; see its log.')
  return t('keepalived is running and the module is loaded but no service is programmed; check the keepalived log for the virtual_server section.')
})

const detailStats = computed(() => live.value?.dnsdist?.stats || selected.value?.state?.stats || null)
const detailFrontends = computed(() => live.value?.dnsdist?.frontends || selected.value?.state?.frontends || [])
const detailDnsdist = computed(() => live.value?.dnsdist || selected.value?.state || null)
const detailKeepalived = computed(() => live.value?.keepalived || selected.value?.keepalived_state || null)
const cacheHitRate = computed(() => {
  const s = detailStats.value
  if (!s) return null
  const hits = Number(s['cache-hits'] || 0), misses = Number(s['cache-misses'] || 0)
  return hits + misses ? Math.round((hits / (hits + misses)) * 100) : 0
})
function uptime(s) {
  if (s == null) return '—'
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60)
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`
}
function liveBadge(l) {
  if (!l || !l.state) return { cls: 'nodata', text: t('no data') }
  if (l.drained) return { cls: 'drained', text: t('drained') }
  return { cls: l.state === 'up' ? 'up' : 'down', text: t(l.state) }
}

async function pollLive() {
  if (!selectedId.value) return
  const id = selectedId.value
  try {
    const { data } = await api.get(`/load-balancers/${id}/state`)
    if (selectedId.value !== id) return
    live.value = data
    liveAt.value = new Date()
    liveError.value = ''
  } catch (e) {
    if (selectedId.value !== id) return
    liveError.value = e.response?.data?.detail || t('The host did not answer; showing the last snapshot.')
  }
}

function select(lb) {
  if (selectedId.value === lb.id) { selectedId.value = null; return }
  selectedId.value = lb.id
  live.value = null
  liveError.value = ''
}

watch(selectedId, (id) => {
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null }
  if (id != null) {
    pollLive()
    pollTimer = setInterval(pollLive, 5000)
  }
})
onUnmounted(() => { if (pollTimer) clearInterval(pollTimer) })

// ---- actions ---------------------------------------------------------------
async function syncNow(lb) {
  busyId.value = lb.id
  error.value = ''
  try {
    const { data } = await api.post(`/load-balancers/${lb.id}/sync`)
    lbs.value = lbs.value.map((x) => (x.id === lb.id ? data : x))
    msg.value = `${data.name}: ${data.in_sync ? t('in sync') : (data.last_error || t('reconcile started'))}.`
  } catch (e) {
    error.value = `${lb.name}: ${e.response?.data?.detail || t('sync failed')}`
  } finally { busyId.value = null }
}

async function restart(lb) {
  const svc = isIpvs(lb) ? 'keepalived' : 'dnsdist'
  if (!confirm(t('Restart {svc} on {host}? Queries to this balancer drop for a second or two.', { svc, host: agentName(lb.agent_id) }))) return
  busyId.value = lb.id
  error.value = ''
  try {
    await api.post(`/load-balancers/${lb.id}/restart`)
    msg.value = t('{name}: {svc} restarted.', { name: lb.name, svc })
  } catch (e) {
    error.value = `${lb.name}: ${e.response?.data?.detail || t('restart failed')}`
  } finally { busyId.value = null }
}

async function drain(lb, b, undrain = false) {
  error.value = ''
  try {
    await api.post(`/load-balancers/${lb.id}/backends/${b.server_id}/${undrain ? 'undrain' : 'drain'}`)
    msg.value = `${b.server_name}: ${undrain ? t('back in rotation') : t('drained (no new queries until undrained)')}.`
    await pollLive()
    await load()
  } catch (e) {
    error.value = `${b.server_name}: ${e.response?.data?.detail || t('request failed')}`
  }
}

function openBackend(lb, b) {
  backendTarget.value = { lb, backend: b }
  backendForm.value = { enabled: b.enabled, weight: b.weight, order: b.order }
  backendError.value = ''
}

async function saveBackend() {
  backendError.value = ''
  const { lb, backend } = backendTarget.value
  try {
    const { data } = await api.put(`/load-balancers/${lb.id}/backends/${backend.server_id}`, backendForm.value)
    lbs.value = lbs.value.map((x) => (x.id === lb.id ? data : x))
    backendTarget.value = null
    msg.value = t('{name}: backend settings saved; applied on the next sync.', { name: backend.server_name })
  } catch (e) {
    backendError.value = e.response?.data?.detail || t('Save failed')
  }
}

async function remove(lb) {
  if (!confirm(t('Delete load balancer "{name}"? {svc} on the host is stopped on the next sync; the host itself stays.', { name: lb.name, svc: isIpvs(lb) ? 'keepalived' : 'dnsdist' }))) return
  try {
    await api.delete(`/load-balancers/${lb.id}`)
    if (selectedId.value === lb.id) selectedId.value = null
    await load()
  } catch (e) { error.value = e.response?.data?.detail || t('Delete failed') }
}

function openLogs(lb, service = 'dnsdist') {
  logsTarget.value = lb
  logsService.value = isIpvs(lb) && service === 'dnsdist' ? 'keepalived' : service
  logs.value = null
  logsError.value = ''
  fetchLogs()
}
async function fetchLogs() {
  if (!logsTarget.value) return
  logsLoading.value = true
  logsError.value = ''
  try {
    const { data } = await api.get(`/agents/${logsTarget.value.agent_id}/logs`, { params: { service: logsService.value, lines: 200 } })
    logs.value = data.lines || []
  } catch (e) {
    logsError.value = e.response?.data?.detail || t('Could not read logs')
  } finally { logsLoading.value = false }
}

// ---- create / edit -----------------------------------------------------------
function blankForm() {
  return {
    name: '', zone_id: null, agent_id: null, enabled: true, mode: 'dnsdist', ipvs_algo: 'wlc',
    install_method: 'docker', image: 'powerdns/dnsdist-20:2.0.8',
    listen_text: '0.0.0.0:53', policy: 'leastOutstanding', ecs: true,
    cache_enabled: false, cache_max_entries: 100000,
    hc_name: 'a.root-servers.net.', hc_interval_s: 1, hc_max_failures: 3, hc_rise: 2, hc_mode: 'auto',
    acl_text: DEFAULT_ACL.join('\n'), vrrp_priority: 100, vip_interface: '',
  }
}
function openCreate() {
  editing.value = null
  form.value = blankForm()
  formError.value = ''
  showModal.value = true
}
function openEdit(lb) {
  editing.value = lb
  form.value = {
    name: lb.name, zone_id: lb.zone_id, agent_id: lb.agent_id, enabled: lb.enabled,
    mode: lb.mode || 'dnsdist', ipvs_algo: lb.ipvs_algo || 'wlc',
    install_method: lb.install_method || 'docker', image: lb.image || '',
    listen_text: (lb.listen_addresses || []).join('\n'), policy: lb.policy || 'leastOutstanding', ecs: !!lb.ecs,
    cache_enabled: !!lb.cache_enabled, cache_max_entries: lb.cache_max_entries ?? 100000,
    hc_name: lb.hc_name || 'a.root-servers.net.', hc_interval_s: lb.hc_interval_s ?? 1,
    hc_max_failures: lb.hc_max_failures ?? 3, hc_rise: lb.hc_rise ?? 2, hc_mode: lb.hc_mode || 'auto',
    acl_text: (lb.acl || []).join('\n'), vrrp_priority: lb.vrrp_priority ?? 100, vip_interface: lb.vip_interface || '',
  }
  formError.value = ''
  showModal.value = true
}
const lines = (text) => (text || '').split(/[\n,]+/).map((s) => s.trim()).filter(Boolean)
const formZone = computed(() => zones.value.find((z) => z.id === form.value.zone_id))
const formIpvs = computed(() => form.value.mode === 'ipvs')
// IPVS mode has no address of its own: the VIP *is* the service, so it is required.
const formMissingVip = computed(() => formIpvs.value && !!form.value.zone_id && !formZone.value?.vip && !formZone.value?.vip6)
const agentChoices = computed(() => {
  // Hosts in the chosen zone first, then the rest, so a mismatch is a visible choice.
  const z = form.value.zone_id
  return [...agents.value].sort((a, b) => (a.zone_id === z ? 0 : 1) - (b.zone_id === z ? 0 : 1) || a.name.localeCompare(b.name))
})

async function save() {
  formError.value = ''
  saving.value = true
  const f = form.value
  const payload = f.mode === 'ipvs'
    ? {
        name: f.name, zone_id: f.zone_id, agent_id: f.agent_id, enabled: f.enabled,
        mode: 'ipvs', ipvs_algo: f.ipvs_algo,
        hc_interval_s: Number(f.hc_interval_s) || 2, hc_max_failures: Number(f.hc_max_failures) || 2,
        vrrp_priority: Number(f.vrrp_priority) || 100, vip_interface: f.vip_interface || '',
      }
    : {
        name: f.name, zone_id: f.zone_id, agent_id: f.agent_id, enabled: f.enabled,
        mode: 'dnsdist', ipvs_algo: f.ipvs_algo,
        install_method: f.install_method, image: f.image || undefined,
        listen_addresses: lines(f.listen_text), policy: f.policy, ecs: f.ecs,
        cache_enabled: f.cache_enabled, cache_max_entries: Number(f.cache_max_entries) || 100000,
        hc_name: f.hc_name, hc_interval_s: Number(f.hc_interval_s) || 1,
        hc_max_failures: Number(f.hc_max_failures) || 3, hc_rise: Number(f.hc_rise) || 2, hc_mode: f.hc_mode,
        acl: lines(f.acl_text), vrrp_priority: Number(f.vrrp_priority) || 100, vip_interface: f.vip_interface || '',
      }
  try {
    if (editing.value) {
      const { data } = await api.patch(`/load-balancers/${editing.value.id}`, payload)
      lbs.value = lbs.value.map((x) => (x.id === data.id ? data : x))
    } else {
      await api.post('/load-balancers', payload)
    }
    showModal.value = false
    await load()
  } catch (e) {
    formError.value = e.response?.data?.detail || t('Save failed')
  } finally { saving.value = false }
}

onMounted(load)
</script>

<template>
  <div class="topbar">
    <h1>{{ t('Load Balancers') }}</h1>
    <button v-if="auth.can('load_balancers')" class="btn btn-primary" @click="openCreate">{{ t('+ Add load balancer') }}</button>
  </div>
  <div class="content">
    <div v-if="msg" class="alert alert-success" @click="msg = ''">{{ msg }}</div>
    <div v-if="error" class="alert alert-error" @click="error = ''">{{ error }}</div>

    <div class="card">
      <table>
        <thead><tr>
          <th>{{ t('Status') }}</th><th>{{ t('Balancer') }}</th><th>{{ t('Zone') }}</th><th>{{ t('VIP') }}</th><th>{{ t('Backends') }}</th><th>{{ t('QPS') }}</th><th>{{ t('Sync') }}</th><th>{{ t('Last synced') }}</th><th></th>
        </tr></thead>
        <tbody>
          <tr v-for="lb in lbs" :key="lb.id" :class="{ selected: selectedId === lb.id }" style="cursor:pointer" @click="select(lb)">
            <td><span class="badge" :class="lb.status"><span class="dot"></span>{{ t(lb.status) }}</span></td>
            <td>
              <strong>{{ lb.name }}</strong>
              <span class="badge" :class="isIpvs(lb) ? 'mode-ipvs' : 'mode-dnsdist'" style="margin-left:6px" :title="isIpvs(lb) ? t('IPVS direct routing (keepalived)') : t('dnsdist proxy')">{{ isIpvs(lb) ? 'ipvs' : 'dnsdist' }}</span>
              <span v-if="!lb.enabled" class="badge offline" style="margin-left:6px">{{ t('disabled') }}</span>
              <div class="muted">{{ t('on') }} {{ agentName(lb.agent_id) }}<span v-if="!isIpvs(lb) && lb.state?.version"> · dnsdist {{ lb.state.version }}</span><span v-if="isIpvs(lb) && lb.keepalived_state?.version"> · keepalived {{ lb.keepalived_state.version }}</span></div>
              <div v-if="!isIpvs(lb) && lb.state && lb.state.state !== 'ready'" class="hint" :style="lb.state.state === 'error' ? 'color:var(--red)' : ''">
                {{ lb.state.state }}<span v-if="lb.state.message">: {{ lb.state.message }}</span>
              </div>
              <div v-if="isIpvs(lb) && lb.keepalived_state && lb.keepalived_state.state !== 'ready'" class="hint" :style="lb.keepalived_state.state === 'error' ? 'color:var(--red)' : ''">
                {{ lb.keepalived_state.state }}<span v-if="lb.keepalived_state.message">: {{ lb.keepalived_state.message }}</span>
              </div>
              <div v-if="lb.last_error" class="hint" style="color:var(--red)">{{ lb.last_error }}</div>
            </td>
            <td><ZoneBadge :id="lb.zone_id" :label="zoneName(lb.zone_id)" /></td>
            <td>
              <template v-if="zoneOf(lb)?.vip || zoneOf(lb)?.vip6">
                <span class="mono">{{ zoneOf(lb).vip }}</span>
                <span v-if="zoneOf(lb).vip && zoneOf(lb).vip6" class="muted"> + </span>
                <span v-if="zoneOf(lb).vip6" class="mono">{{ zoneOf(lb).vip6 }}</span>
                <span v-if="vipOwner(lb)" class="badge synced" style="margin-left:6px" :title="t('This host currently holds the virtual IP')">{{ t('owner') }}</span>
                <span v-else-if="lb.keepalived_state" class="badge offline" style="margin-left:6px">{{ t('standby') }}</span>
              </template>
              <span v-else class="muted">—</span>
            </td>
            <td>
              <template v-if="backendsOf(lb).length">
                <span style="color:var(--green-dark);font-weight:600">{{ t('{n} up', { n: upCount(lb) }) }}</span>
                <span v-if="downCount(lb)" style="color:var(--red);font-weight:600"> · {{ t('{n} down', { n: downCount(lb) }) }}</span>
                <span v-if="drainedCount(lb)" class="muted"> · {{ t('{n} drained', { n: drainedCount(lb) }) }}</span>
                <div class="hint">{{ t('of {n}', { n: backendsOf(lb).length }) }}</div>
              </template>
              <span v-else class="muted">{{ t('no backends in zone') }}</span>
            </td>
            <td>
              <span v-if="ipvsStandby(lb)" class="muted" :title="t('A standby director schedules nothing; the VIP owner\'s row carries the zone\'s traffic')">{{ t('standby') }}</span>
              <template v-else>{{ qpsOf(lb) == null ? '—' : fixed(qpsOf(lb)) }}</template>
            </td>
            <td>
              <span v-if="lb.in_sync" class="badge synced">{{ t('In sync') }}</span>
              <span v-else class="badge drift">{{ t('Drift') }}</span>
            </td>
            <td class="muted">{{ fmt(lb.last_synced) }}</td>
            <td class="row-actions" @click.stop>
              <button class="btn btn-sm" @click="select(lb)">{{ selectedId === lb.id ? t('Hide') : t('Details') }}</button>
              <ActionMenu>
                <button v-if="!isIpvs(lb)" class="menu-item" @click="openLogs(lb, 'dnsdist')">{{ t('dnsdist logs') }}</button>
                <button class="menu-item" @click="openLogs(lb, 'keepalived')">{{ t('keepalived logs') }}</button>
                <template v-if="auth.can('load_balancers')">
                  <div class="menu-divider"></div>
                  <button class="menu-item" :disabled="busyId === lb.id" @click="syncNow(lb)">{{ t('Sync now') }}</button>
                  <button class="menu-item" :disabled="busyId === lb.id" @click="restart(lb)">{{ t('Restart {svc}', { svc: isIpvs(lb) ? 'keepalived' : 'dnsdist' }) }}</button>
                  <div class="menu-divider"></div>
                  <button class="menu-item" @click="openEdit(lb)">{{ t('Edit') }}</button>
                  <button class="menu-item danger" @click="remove(lb)">{{ t('Delete') }}</button>
                </template>
              </ActionMenu>
            </td>
          </tr>
          <tr v-if="!lbs.length">
            <td colspan="9" class="empty">
              {{ t('No load balancers yet. Provision a host with the') }} <strong>{{ t('load balancer') }}</strong> {{ t('role, or add one here for a host that is already enrolled (dnsdist proxy or IPVS direct routing). Give the zone a VIP under') }} <router-link to="/zones">{{ t('Zones') }}</router-link> {{ t('so clients get one address.') }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Detail panel -->
    <template v-if="selected">
      <div class="card" style="margin-top:24px">
        <div class="card-header">
          <h2>{{ t('{name} — backends', { name: selected.name }) }}</h2>
          <span class="muted" style="font-size:12px">
            <template v-if="liveAt">{{ t('live') }} · {{ fmtTime(liveAt) }}</template>
            <template v-else-if="liveError">{{ t('stored state · live read failed') }}</template>
            <template v-else>{{ t('loading live data…') }}</template>
          </span>
        </div>
        <div v-if="liveError" class="alert alert-error" style="margin:12px 16px 0">{{ liveError }}</div>
        <div v-if="isIpvs(selected) && detailIpvs && detailIpvs.present === false" class="alert alert-error" style="margin:12px 16px 0">
          <div><strong>{{ t('No virtual server programmed.') }}</strong> {{ ipvsHint }}</div>
          <div v-if="detailIpvs.message" class="mono" style="margin-top:6px;font-size:12px;white-space:pre-wrap">{{ detailIpvs.message }}</div>
          <button class="btn btn-sm" style="margin-top:8px" @click="openLogs(selected, 'keepalived')">{{ t('View keepalived log') }}</button>
        </div>
        <table v-if="isIpvs(selected)">
          <thead><tr>
            <th>{{ t('State') }}</th><th>{{ t('Backend') }}</th><th>{{ t('Share') }}</th><th>{{ t('Packets/s') }}</th><th>{{ t('Packets in') }}</th><th>{{ t('Conns') }}</th>
            <th>{{ t('Active / inactive') }}</th><th>{{ t('Weight') }}</th><th></th>
          </tr></thead>
          <tbody>
            <tr v-for="b in detailBackends" :key="b.server_id">
              <td>
                <span class="badge" :class="liveBadge(b.live).cls">{{ liveBadge(b.live).text }}</span>
                <span v-if="!b.enabled" class="badge offline" style="margin-left:4px">{{ t('excluded') }}</span>
              </td>
              <td>
                <strong>{{ b.server_name }}</strong>
                <div class="muted mono">{{ b.address ? addrKey(b.address, b.port) : '' }}</div>
                <div v-if="b.address6" class="muted mono">{{ addrKey(b.address6, b.port) }}</div>
              </td>
              <td>
                <div class="share-cell">
                  <div class="share-bar" :class="liveBadge(b.live).cls"><span :style="{ width: (b.share == null ? 0 : Math.max(0, Math.min(100, b.share))).toFixed(1) + '%' }"></span></div>
                  <span class="pct">{{ b.share == null ? '—' : b.share.toFixed(0) + '%' }}</span>
                </div>
              </td>
              <td>{{ b.live && b.live.qps != null ? fixed(b.live.qps) : '—' }}</td>
              <td>{{ num(b.live?.queries) }}</td>
              <td>{{ num(b.live?.conns) }}</td>
              <td>{{ b.live && (b.live.active_conns != null || b.live.inactive_conns != null) ? num(b.live.active_conns) + ' / ' + num(b.live.inactive_conns) : '—' }}</td>
              <td>{{ b.live?.weight ?? b.weight }}<span v-if="b.live?.weight != null && b.live.weight !== b.weight" class="muted" :title="t('configured weight {w}', { w: b.weight })"> ({{ b.weight }})</span></td>
              <td class="row-actions" v-if="auth.can('load_balancers')">
                <button v-if="b.live?.drained" class="btn btn-sm" @click="drain(selected, b, true)">{{ t('Undrain') }}</button>
                <button v-else class="btn btn-sm" :disabled="!b.live" @click="drain(selected, b)">{{ t('Drain') }}</button>
                <button class="btn btn-sm" @click="openBackend(selected, b)">{{ t('Edit') }}</button>
              </td>
              <td v-else></td>
            </tr>
            <tr v-if="!detailBackends.length"><td colspan="9" class="empty">{{ t('No backends: add AdGuard servers to this zone.') }}</td></tr>
          </tbody>
        </table>
        <table v-else>
          <thead><tr>
            <th>{{ t('State') }}</th><th>{{ t('Backend') }}</th><th>{{ t('Share') }}</th><th>{{ t('QPS') }}</th><th>{{ t('Queries') }}</th><th>{{ t('Latency') }}</th>
            <th>{{ t('Outstanding') }}</th><th>{{ t('Drop rate') }}</th><th>{{ t('Weight') }}</th><th>{{ t('Order') }}</th><th></th>
          </tr></thead>
          <tbody>
            <tr v-for="b in detailBackends" :key="b.server_id">
              <td>
                <span class="badge" :class="liveBadge(b.live).cls">{{ liveBadge(b.live).text }}</span>
                <span v-if="!b.enabled" class="badge offline" style="margin-left:4px">{{ t('excluded') }}</span>
              </td>
              <td>
                <strong>{{ b.server_name }}</strong>
                <div class="muted mono">{{ b.address ? addrKey(b.address, b.port) : '' }}</div>
                <div v-if="b.address6" class="muted mono">{{ addrKey(b.address6, b.port) }}</div>
                <div v-if="b.live?.health_failures" class="hint" style="color:var(--amber)">{{ t('{n} health check failure(s)', { n: b.live.health_failures }) }}</div>
              </td>
              <td>
                <div class="share-cell">
                  <div class="share-bar" :class="liveBadge(b.live).cls"><span :style="{ width: Math.max(0, Math.min(100, b.share)).toFixed(1) + '%' }"></span></div>
                  <span class="pct">{{ b.live ? b.share.toFixed(0) + '%' : '—' }}</span>
                </div>
              </td>
              <td>{{ b.live ? fixed(b.live.qps) : '—' }}</td>
              <td>{{ b.live ? num(b.live.queries) : '—' }}</td>
              <td>{{ b.live && b.live.latency_ms != null ? fixed(b.live.latency_ms) + ' ms' : '—' }}</td>
              <td>{{ b.live ? num(b.live.outstanding) : '—' }}</td>
              <td>{{ b.live && b.live.drop_rate != null ? fixed(b.live.drop_rate, 2) : '—' }}</td>
              <td>{{ b.weight }}</td>
              <td>{{ b.order }}</td>
              <td class="row-actions" v-if="auth.can('load_balancers')">
                <button v-if="b.live?.drained" class="btn btn-sm" @click="drain(selected, b, true)">{{ t('Undrain') }}</button>
                <button v-else class="btn btn-sm" :disabled="!b.live" @click="drain(selected, b)">{{ t('Drain') }}</button>
                <button class="btn btn-sm" @click="openBackend(selected, b)">{{ t('Edit') }}</button>
              </td>
              <td v-else></td>
            </tr>
            <tr v-if="!detailBackends.length"><td colspan="11" class="empty">{{ t('No backends: add AdGuard servers to this zone.') }}</td></tr>
          </tbody>
        </table>
        <div v-if="isIpvs(selected)" class="hint" style="padding:10px 16px">
          {{ t("Share is each backend's part of the packets the kernel has forwarded since the virtual server was programmed. Replies go straight from the backend to the client, so there are no out-direction counters.") }}
          <strong v-if="detailIpvs?.director === false">{{ t('This host is a standby and schedules nothing; its numbers date from its last spell as VIP owner.') }}</strong>
          <strong>{{ t('Drain') }}</strong> {{ t("sets the backend's IPVS weight to 0; a keepalived check transition can restore it, and the agent re-applies the drain every 30 s.") }}
        </div>
        <div v-else class="hint" style="padding:10px 16px">
          {{ t("Share is each backend's part of all queries this balancer has forwarded since dnsdist started.") }}
          <strong>{{ t('Drain') }}</strong> {{ t('marks a backend down in dnsdist without removing it, so you can work on a server; it stays drained until undrained.') }}
        </div>
      </div>

      <div class="stats-grid" style="margin-top:24px;align-items:start">
        <div v-if="isIpvs(selected)" class="card">
          <div class="card-header"><h2>IPVS</h2>
            <span v-if="detailKeepalived" class="badge" :class="detailKeepalived.state === 'ready' ? 'synced' : detailKeepalived.state === 'error' ? 'error' : 'drift'">{{ t(detailKeepalived.state) }}</span>
          </div>
          <div v-if="detailKeepalived?.message" class="alert alert-error" style="margin:12px 16px 0">{{ detailKeepalived.message }}</div>
          <div class="kv-grid">
            <div><div class="k">{{ t('Virtual servers') }}</div><div class="v">{{ detailIpvs ? (detailIpvs.present === false ? t('none') : num(detailIpvs.services)) : '—' }}</div></div>
            <div><div class="k">{{ t('VIP owner') }}</div><div class="v">
              <span v-if="detailKeepalived?.vip_owner" class="badge synced">{{ t('this host') }}</span>
              <span v-else-if="detailKeepalived" class="badge offline">{{ t('standby') }}</span>
              <span v-else class="muted">{{ t('no data') }}</span>
            </div></div>
            <div><div class="k">{{ t('Director') }}</div><div class="v">
              <span v-if="detailIpvs?.director === true" class="badge synced">{{ t('active') }}</span>
              <span v-else-if="detailIpvs?.director === false" class="badge offline" :title="t('VIP packets reaching this host go to its own AdGuard, as on any backend')">{{ t('standby') }}</span>
              <span v-else class="muted">{{ t('no data') }}</span>
            </div></div>
            <div><div class="k">{{ t('Interface') }}</div><div class="v mono" style="font-weight:500">{{ detailKeepalived?.interface || selected.vip_interface || t('auto') }}</div></div>
            <div><div class="k">{{ t('Scheduler') }}</div><div class="v">{{ algoName(selected.ipvs_algo) }}</div></div>
            <div><div class="k">{{ t('Backends up') }}</div><div class="v">{{ t('{n} of {total}', { n: upCount(selected), total: backendsOf(selected).length }) }}</div></div>
            <div><div class="k">keepalived</div><div class="v mono" style="font-weight:500">{{ detailKeepalived?.version || '—' }}</div></div>
          </div>
          <div v-if="ipvsDiag" class="diag-list">
            <div v-for="item in diagItems" :key="item.key" class="diag-item" :class="ipvsDiag[item.key] ? 'ok' : 'bad'">
              <span class="diag-mark">{{ ipvsDiag[item.key] ? '✓' : '✗' }}</span>{{ t(item.label) }}
            </div>
            <div v-if="syncDaemonText" class="diag-item info"><span class="diag-mark">i</span>{{ syncDaemonText }}</div>
            <div v-if="ipvsDiag.sysctl_error" class="hint" style="color:var(--red);margin-top:4px">sysctl: {{ ipvsDiag.sysctl_error }}</div>
            <div v-if="ipvsDiag.container" class="diag-item info">
              <span class="diag-mark">i</span>{{ t('runs inside a {container} container (kernel modules come from the node)', { container: ipvsDiag.container }) }}
            </div>
            <div v-if="ipvsDiag.modprobe_error" class="hint" style="color:var(--red);margin-top:4px">modprobe: {{ ipvsDiag.modprobe_error }}</div>
            <div v-if="ipvsDiag.checked_at" class="muted" style="font-size:11px;margin-top:4px">{{ t('checked {date}', { date: fmt(ipvsDiag.checked_at) }) }}</div>
          </div>
          <div class="hint" style="padding:0 16px 14px">
            {{ t('Direct routing: the VIP owner rewrites the destination MAC and the backend answers the client itself, so AdGuard sees the real client address. Every backend carries the VIP on loopback; the agent sets that up on managed hosts.') }}
          </div>
        </div>
        <div v-else class="card">
          <div class="card-header"><h2>dnsdist</h2>
            <span v-if="detailDnsdist" class="badge" :class="detailDnsdist.state === 'ready' ? 'synced' : detailDnsdist.state === 'error' ? 'error' : 'drift'">{{ t(detailDnsdist.state) }}</span>
          </div>
          <div v-if="detailDnsdist?.message" class="alert alert-error" style="margin:12px 16px 0">{{ detailDnsdist.message }}</div>
          <div v-if="detailStats" class="kv-grid">
            <div><div class="k">{{ t('Queries') }}</div><div class="v">{{ num(detailStats.queries) }}</div></div>
            <div><div class="k">{{ t('Responses') }}</div><div class="v">{{ num(detailStats.responses) }}</div></div>
            <div><div class="k">SERVFAIL</div><div class="v" :style="Number(detailStats['servfail-responses']) ? 'color:var(--red)' : ''">{{ num(detailStats['servfail-responses']) }}</div></div>
            <div><div class="k">{{ t('Downstream timeouts') }}</div><div class="v" :style="Number(detailStats['downstream-timeouts']) ? 'color:var(--amber)' : ''">{{ num(detailStats['downstream-timeouts']) }}</div></div>
            <div><div class="k">{{ t('Send errors') }}</div><div class="v">{{ num(detailStats['downstream-send-errors']) }}</div></div>
            <div><div class="k">{{ t('Latency (last 100)') }}</div><div class="v">{{ detailStats['latency-avg100'] != null ? fixed(Number(detailStats['latency-avg100']) / 1000, 2) + ' ms' : '—' }}</div></div>
            <div><div class="k">{{ t('Latency (last 10k)') }}</div><div class="v">{{ detailStats['latency-avg10000'] != null ? fixed(Number(detailStats['latency-avg10000']) / 1000, 2) + ' ms' : '—' }}</div></div>
            <div v-if="selected.cache_enabled"><div class="k">{{ t('Cache hit rate') }}</div><div class="v">{{ cacheHitRate == null ? '—' : cacheHitRate + '%' }}</div></div>
            <div><div class="k">{{ t('Non-compliant') }}</div><div class="v">{{ num(detailStats['noncompliant-queries']) }}</div></div>
            <div><div class="k">{{ t('Memory') }}</div><div class="v">{{ detailStats['real-memory-usage'] != null ? (Number(detailStats['real-memory-usage']) / 1048576).toFixed(0) + ' MB' : '—' }}</div></div>
            <div><div class="k">{{ t('Uptime') }}</div><div class="v">{{ uptime(detailStats.uptime) }}</div></div>
            <div><div class="k">{{ t('Version') }}</div><div class="v mono" style="font-weight:500">{{ detailDnsdist?.version || '—' }}</div></div>
          </div>
          <div v-else class="empty" style="padding:24px">{{ t('No statistics yet — the host has not reported.') }}</div>
          <table v-if="!isIpvs(selected) && detailFrontends.length">
            <thead><tr><th>{{ t('Frontend') }}</th><th>{{ t('Protocol') }}</th><th>{{ t('Queries') }}</th><th>{{ t('Responses') }}</th></tr></thead>
            <tbody>
              <tr v-for="(f, i) in detailFrontends" :key="i">
                <td class="mono">{{ f.address }}</td>
                <td>{{ (f.protocol || '').toUpperCase() }}</td>
                <td>{{ num(f.queries) }}</td>
                <td>{{ num(f.responses) }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="card">
          <div class="card-header"><h2>{{ t('Virtual IP') }}</h2>
            <span v-if="detailKeepalived" class="badge" :class="detailKeepalived.state === 'ready' ? 'synced' : detailKeepalived.state === 'error' ? 'error' : 'drift'">{{ t(detailKeepalived.state) }}</span>
          </div>
          <div v-if="zoneOf(selected)?.vip || zoneOf(selected)?.vip6" class="kv-grid">
            <div><div class="k">{{ t('Address') }}</div><div class="v mono" style="font-weight:500">{{ zoneOf(selected).vip }}<template v-if="zoneOf(selected).vip && zoneOf(selected).vip6"><br /></template>{{ zoneOf(selected).vip6 }}</div></div>
            <div><div class="k">{{ t('This host') }}</div><div class="v">
              <span v-if="detailKeepalived?.vip_owner" class="badge synced">{{ t('owner') }}</span>
              <span v-else-if="detailKeepalived" class="badge offline">{{ t('standby') }}</span>
              <span v-else class="muted">{{ t('no data') }}</span>
            </div></div>
            <div><div class="k">{{ t('Current owner') }}</div><div class="v">{{ ownerOf(zoneOf(selected)) || '—' }}</div></div>
            <div><div class="k">{{ t('Priority') }}</div><div class="v">{{ selected.vrrp_priority }}</div></div>
            <div><div class="k">Interface</div><div class="v mono" style="font-weight:500">{{ detailKeepalived?.interface || selected.vip_interface || 'auto' }}</div></div>
            <div><div class="k">keepalived</div><div class="v mono" style="font-weight:500">{{ detailKeepalived?.version || '—' }}</div></div>
          </div>
          <div v-else class="empty" style="padding:24px">
            {{ t('This zone has no VIP. Set one under') }} <router-link to="/zones">{{ t('Zones') }}</router-link> {{ t('and clients can use a single address that fails over between balancers.') }}
          </div>
          <div v-if="detailKeepalived?.message" class="alert alert-error" style="margin:0 16px 16px">{{ detailKeepalived.message }}</div>
        </div>

        <div class="card">
          <div class="card-header"><h2>{{ t('Configuration') }}</h2></div>
          <div v-if="isIpvs(selected)" class="kv-grid">
            <div><div class="k">{{ t('Mode') }}</div><div class="v">{{ t('IPVS direct routing') }}</div></div>
            <div><div class="k">{{ t('Service') }}</div><div class="v mono" style="font-weight:500">{{ zoneOf(selected)?.vip ? zoneOf(selected).vip.split('/')[0] + ':53 udp+tcp' : t('no VIP on the zone') }}</div></div>
            <div><div class="k">{{ t('Scheduler') }}</div><div class="v">{{ algoName(selected.ipvs_algo) }}</div></div>
            <div><div class="k">{{ t('Health check') }}</div><div class="v" style="font-weight:500">{{ t('DNS probe every {s}s · down after {n} retries', { s: selected.hc_interval_s, n: selected.hc_max_failures }) }}</div></div>
            <div><div class="k">{{ t('Config hash') }}</div><div class="v mono" style="font-weight:500;font-size:12px">{{ (selected.applied_hash || '').slice(0, 12) || '—' }}<span v-if="selected.desired_hash && selected.desired_hash !== selected.applied_hash" class="badge drift" style="margin-left:6px">{{ t('pending') }}</span></div></div>
          </div>
          <div v-else class="kv-grid">
            <div><div class="k">{{ t('Mode') }}</div><div class="v">{{ t('dnsdist proxy') }}</div></div>
            <div><div class="k">{{ t('Listen') }}</div><div class="v mono" style="font-weight:500">{{ (selected.listen_addresses || []).join(', ') || '—' }}</div></div>
            <div><div class="k">{{ t('Policy') }}</div><div class="v">{{ policyName(selected.policy) }}</div></div>
            <div><div class="k">{{ t('Health check') }}</div><div class="v" style="font-weight:500">{{ t('{name} every {s}s · down after {down}, up after {up}', { name: selected.hc_name, s: selected.hc_interval_s, down: selected.hc_max_failures, up: selected.hc_rise }) }}</div></div>
            <div><div class="k">{{ t('EDNS client subnet') }}</div><div class="v">{{ selected.ecs ? t('on') : t('off') }}</div></div>
            <div><div class="k">{{ t('Cache') }}</div><div class="v">{{ selected.cache_enabled ? t('{n} entries', { n: num(selected.cache_max_entries) }) : t('off') }}</div></div>
            <div><div class="k">{{ t('ACL') }}</div><div class="v mono" style="font-weight:500;font-size:12px">{{ (selected.acl || []).join(', ') || t('none') }}</div></div>
            <div><div class="k">{{ t('Install') }}</div><div class="v">{{ selected.install_method }}<span v-if="selected.image" class="muted mono" style="font-size:12px"> · {{ selected.image }}</span></div></div>
            <div><div class="k">{{ t('Config hash') }}</div><div class="v mono" style="font-weight:500;font-size:12px">{{ (selected.applied_hash || '').slice(0, 12) || '—' }}<span v-if="selected.desired_hash && selected.desired_hash !== selected.applied_hash" class="badge drift" style="margin-left:6px">{{ t('pending') }}</span></div></div>
          </div>
        </div>
      </div>
    </template>
  </div>

  <!-- Create / edit -->
  <Modal v-if="showModal" :title="editing ? t('Edit load balancer') : t('Add load balancer')" @close="showModal = false">
    <div v-if="formError" class="alert alert-error">{{ formError }}</div>
    <div class="form-row">
      <label>{{ t('Name') }}</label>
      <input v-model="form.name" placeholder="lb-home-a" />
    </div>
    <div class="form-grid">
      <div class="form-row">
        <label>{{ t('Zone') }}</label>
        <select v-model="form.zone_id">
          <option :value="null">— {{ t('choose a zone') }} —</option>
          <option v-for="z in zones" :key="z.id" :value="z.id">{{ z.name }}<template v-if="z.vip"> · {{ t('VIP') }} {{ z.vip }}</template></option>
        </select>
      </div>
      <div class="form-row">
        <label>{{ t('Host') }}</label>
        <select v-model="form.agent_id" :disabled="!!editing">
          <option :value="null">— {{ t('choose a host') }} —</option>
          <option v-for="a in agentChoices" :key="a.id" :value="a.id">{{ a.name }} ({{ a.address }})<template v-if="a.zone_id !== form.zone_id"> · {{ zoneName(a.zone_id) }}</template></option>
        </select>
      </div>
    </div>
    <div class="form-row" style="margin-top:12px">
      <label>{{ t('Mode') }}</label>
      <select v-model="form.mode">
        <option v-for="m in MODES" :key="m.value" :value="m.value">{{ t(m.label) }} — {{ t(m.hint) }}</option>
      </select>
      <div v-if="editing && form.mode !== editing.mode" class="hint" style="color:var(--amber, #b7791f)">
        {{ t('Saving switches every balancer in this zone to {mode}. The hosts stop the old role and start the new one on their next sync.', { mode: form.mode === 'ipvs' ? 'IPVS' : 'dnsdist' }) }}
      </div>
      <div class="hint">
        <template v-if="formIpvs">
          {{ t("keepalived programs the kernel's IPVS table on the VIP owner and routes each query to a backend by MAC; the backend replies to the client directly, so AdGuard logs the real client. All balancers in a zone must use the same mode. Every AdGuard in the zone listens on port 53 on its own address.") }}
        </template>
        <template v-else>
          {{ t('The balancer forwards to every enabled AdGuard server in the zone. A host that also runs AdGuard keeps it as a backend on loopback.') }}
        </template>
      </div>
      <div v-if="formIpvs && formZone?.vip6" class="hint" style="margin-top:6px">
        {{ t('The IPv6 VIP gets its own IPVS service. Each AdGuard server needs a stable IPv6 address on the same network as the VIP; the agent reports it, or set it under Servers → Edit → IPv6 address. A server without one only serves IPv4.') }}
      </div>
      <div v-if="formMissingVip" class="alert alert-error" style="margin-top:10px">{{ t('IPVS mode needs a VIP (IPv4 or IPv6) on the zone. Set one under') }} <router-link to="/zones">{{ t('Zones') }}</router-link> {{ t('first.') }}</div>
    </div>
    <div class="form-row checkbox-row" style="margin-top:12px">
      <input type="checkbox" id="lb-enabled" v-model="form.enabled" />
      <label for="lb-enabled" style="margin:0">{{ t('Enabled (reconciled and running)') }}</label>
    </div>

    <template v-if="formIpvs">
      <h3 style="font-size:14px;margin:18px 0 10px">{{ t('Scheduling and health check') }}</h3>
      <div class="form-row">
        <label>{{ t('Scheduler') }}</label>
        <select v-model="form.ipvs_algo">
          <option v-for="a in ALGOS" :key="a.value" :value="a.value">{{ t(a.label) }}</option>
        </select>
        <div class="hint">{{ t("Source hash keeps a client on one backend, which keeps AdGuard's per-client statistics on a single server.") }}</div>
      </div>
      <div class="form-grid">
        <div class="form-row">
          <label>{{ t('Check interval (s)') }}</label>
          <input v-model.number="form.hc_interval_s" type="number" min="1" />
        </div>
        <div class="form-row">
          <label>{{ t('Retries before down') }}</label>
          <input v-model.number="form.hc_max_failures" type="number" min="1" />
        </div>
      </div>
      <div class="hint">{{ t('keepalived sends a DNS query to each backend on its own address; a failing backend stays in the table at weight 0 so it shows as down.') }}</div>
    </template>

    <h3 v-if="!formIpvs" style="font-size:14px;margin:18px 0 10px">{{ t('Listeners and policy') }}</h3>
    <div v-if="!formIpvs" class="form-grid">
      <div class="form-row">
        <label>{{ t('Listen addresses') }}</label>
        <textarea v-model="form.listen_text" rows="2" placeholder="0.0.0.0:53"></textarea>
        <div class="hint">{{ t('One per line. An IPv4 VIP is covered by 0.0.0.0; when the zone has an IPv6 VIP,') }} <span class="mono">[::]:53</span> {{ t('is added automatically unless you list an IPv6 listener yourself.') }}</div>
      </div>
      <div class="form-row">
        <label>{{ t('Policy') }}</label>
        <select v-model="form.policy">
          <option v-for="p in POLICIES" :key="p.value" :value="p.value">{{ t(p.label) }}</option>
        </select>
      </div>
    </div>
    <div v-if="!formIpvs" class="form-row checkbox-row">
      <input type="checkbox" id="lb-ecs" v-model="form.ecs" />
      <label for="lb-ecs" style="margin:0">{{ t("Add the client's subnet (EDNS Client Subnet) to forwarded queries") }}</label>
    </div>
    <div v-if="!formIpvs" class="hint">{{ t("AdGuard Home shows the subnet in query-log details, but it identifies clients by source address, which behind a balancer is the balancer's own. Per-client rules in AdGuard do not apply to balanced traffic.") }}</div>

    <h3 v-if="!formIpvs" style="font-size:14px;margin:18px 0 10px">{{ t('Health check') }}</h3>
    <div v-if="!formIpvs" class="form-grid">
      <div class="form-row">
        <label>{{ t('Query name') }}</label>
        <input v-model="form.hc_name" placeholder="a.root-servers.net." />
      </div>
      <div class="form-row">
        <label>Mode</label>
        <select v-model="form.hc_mode">
          <option value="auto">{{ t('Active (probe every interval)') }}</option>
          <option value="lazy">{{ t('Lazy (probe only after failures)') }}</option>
        </select>
      </div>
      <div class="form-row">
        <label>{{ t('Interval (s)') }}</label>
        <input v-model.number="form.hc_interval_s" type="number" min="1" />
      </div>
      <div class="form-row">
        <label>{{ t('Failures before down') }}</label>
        <input v-model.number="form.hc_max_failures" type="number" min="1" />
      </div>
      <div class="form-row">
        <label>{{ t('Successes before up') }}</label>
        <input v-model.number="form.hc_rise" type="number" min="1" />
      </div>
    </div>

    <h3 v-if="!formIpvs" style="font-size:14px;margin:18px 0 10px">{{ t('Cache') }}</h3>
    <div v-if="!formIpvs" class="form-row checkbox-row">
      <input type="checkbox" id="lb-cache" v-model="form.cache_enabled" />
      <label for="lb-cache" style="margin:0">{{ t('Cache answers in dnsdist') }}</label>
    </div>
    <div class="form-row" v-if="!formIpvs && form.cache_enabled">
      <label>{{ t('Max entries') }}</label>
      <input v-model.number="form.cache_max_entries" type="number" min="1000" />
    </div>
    <div v-if="!formIpvs" class="hint">{{ t("Off by default: AdGuard already caches, and a cache in front of it undercounts AdGuard's statistics and can serve an answer after a blocking rule changed.") }}</div>

    <h3 style="font-size:14px;margin:18px 0 10px">{{ formIpvs ? 'VRRP' : t('Access and VRRP') }}</h3>
    <div v-if="!formIpvs" class="form-row">
      <label>{{ t('Allowed client networks (ACL)') }}</label>
      <textarea v-model="form.acl_text" rows="3"></textarea>
      <div class="hint">{{ t('CIDRs, one per line. Queries from anywhere else are dropped.') }}</div>
    </div>
    <div class="form-grid">
      <div class="form-row">
        <label>{{ t('VRRP priority') }}</label>
        <input v-model.number="form.vrrp_priority" type="number" min="1" max="254" :disabled="!formZone?.vip && !formZone?.vip6" />
        <div class="hint">{{ (formZone?.vip || formZone?.vip6) ? t('Highest priority holds the VIP {vips}.', { vips: [formZone.vip, formZone.vip6].filter(Boolean).join(' ' + t('and') + ' ') }) : t('The zone has no VIP.') }}</div>
      </div>
      <div class="form-row">
        <label>{{ t('VIP interface') }}</label>
        <input v-model="form.vip_interface" :placeholder="t('auto')" :disabled="!formZone?.vip && !formZone?.vip6" />
      </div>
    </div>
    <div v-if="!formIpvs" class="form-grid">
      <div class="form-row">
        <label>{{ t('Install method') }}</label>
        <select v-model="form.install_method">
          <option value="docker">{{ t('Docker container') }}</option>
          <option value="bare_metal">{{ t('Distro package') }}</option>
        </select>
      </div>
      <div class="form-row">
        <label>{{ t('Image') }}</label>
        <input v-model="form.image" :disabled="form.install_method !== 'docker'" placeholder="powerdns/dnsdist-20:2.0.8" />
      </div>
    </div>
    <template #footer>
      <button class="btn" @click="showModal = false">{{ t('Cancel') }}</button>
      <button class="btn btn-primary" :disabled="saving || !form.name || !form.zone_id || !form.agent_id || formMissingVip" @click="save">
        <span v-if="saving" class="spinner"></span><span>{{ t('Save') }}</span>
      </button>
    </template>
  </Modal>

  <!-- Backend override -->
  <Modal v-if="backendTarget" :title="t('Backend — {name}', { name: backendTarget.backend.server_name })" @close="backendTarget = null">
    <div v-if="backendError" class="alert alert-error">{{ backendError }}</div>
    <div class="form-row checkbox-row">
      <input type="checkbox" id="be-enabled" v-model="backendForm.enabled" />
      <label for="be-enabled" style="margin:0">{{ t('Include this server as a backend') }}</label>
    </div>
    <div class="form-grid">
      <div class="form-row">
        <label>{{ t('Weight') }}</label>
        <input v-model.number="backendForm.weight" type="number" min="1" />
        <div class="hint">{{ t('Used by weighted policies. Higher gets more queries.') }}</div>
      </div>
      <div class="form-row">
        <label>{{ t('Order') }}</label>
        <input v-model.number="backendForm.order" type="number" min="1" />
        <div class="hint">{{ t('Lower is preferred by least-outstanding and first-available.') }}</div>
      </div>
    </div>
    <template #footer>
      <button class="btn" @click="backendTarget = null">{{ t('Cancel') }}</button>
      <button class="btn btn-primary" @click="saveBackend">{{ t('Save') }}</button>
    </template>
  </Modal>

  <Modal v-if="logsTarget" size="lg" :title="t('{service} logs — {host}', { service: logsService, host: agentName(logsTarget.agent_id) })" @close="logsTarget = null">
    <div class="flex" style="gap:10px;margin-bottom:12px">
      <select v-model="logsService" style="width:auto" @change="fetchLogs">
        <option v-if="!isIpvs(logsTarget)" value="dnsdist">dnsdist</option>
        <option value="keepalived">keepalived</option>
        <option value="agent">agent</option>
      </select>
      <button class="btn btn-sm" :disabled="logsLoading" @click="fetchLogs">{{ logsLoading ? t('Loading…') : t('Reload') }}</button>
    </div>
    <div v-if="logsError" class="alert alert-error">{{ logsError }}</div>
    <pre v-else-if="logs" class="log-box mono">{{ logs.length ? logs.join('\n') : t('(no output)') }}</pre>
    <div v-else class="muted">{{ t('Loading…') }}</div>
    <template #footer><button class="btn btn-primary" @click="logsTarget = null">{{ t('Close') }}</button></template>
  </Modal>
</template>
