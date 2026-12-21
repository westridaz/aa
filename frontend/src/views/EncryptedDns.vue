<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { useRoute } from 'vue-router'
import api from '../api'
import { useAuth } from '../stores/auth'
import { fmtDateTime, fmtTime } from '../format'
import { t } from '../i18n'
import { createPoller } from '../utils/poll'
import EncZone from '../components/EncZone.vue'
import { pageSummary, defaultOpen } from '../utils/zoneview'
import { anythingInProgress } from '../utils/operations'
import {
  PROTOCOLS, PROTOCOL_LABEL,
  validateForm, coverageNote, authBadge, withdrawalText, worstWithdrawal, ENVIRONMENTS,
} from '../utils/encrypted'

const auth = useAuth()
const data = ref(null)
const msg = ref('')
const error = ref('')
const busy = ref('')
const editing = ref(null)       // { zoneId, protocol, form }
const authForm = ref({ protocol: 'dot', scope: 'test', days: 7 })

const zones = computed(() => data.value?.zones || [])
const authorization = computed(() => data.value?.authorization || [])
const limits = computed(() => data.value?.limits || { test_days: 30, release_days: 365 })
// Where the withdrawal of each protocol stands across all zones (disabled, revoked, expired).
const withdrawals = computed(() => {
  const out = {}
  for (const p of PROTOCOLS) {
    const w = worstWithdrawal(zones.value.map((z) => z.protocols.find((x) => x.protocol === p)?.status?.withdrawal))
    if (w) out[p] = w
  }
  return out
})
const authOpen = ref(true)
const authSummary = computed(() => authorization.value.map((a) => `${PROTOCOL_LABEL[a.protocol]}: ${t(authBadge(a).label)}`).join(' · '))
const canConfigure = computed(() => auth.can('load_balancers'))

// Live status (R6.2.2). The page reads the manager's stored view every ~5 s while anything is in progress and
// every 30 s otherwise; it pauses while the tab is hidden and stops when you leave. Reading never reconciles,
// restarts or contacts an agent. Edits in the dialog and the open details are separate state: a refresh
// replaces `data` only.
const route = useRoute()
const loadError = ref('')
const refreshedAt = ref(null)      // when THIS PAGE last applied an answer (not when an agent was last heard)
const nowMs = ref(Date.now())
const pollNote = ref('')
let clockTimer = null
const poller = createPoller({
  makeState: reactive,
  read: async () => (await api.get('/encrypted-dns')).data,
  isActive: () => anythingInProgress(zones.value, null),
  onData: (d) => { ensureUi(d); applyLink(); data.value = d; refreshedAt.value = Date.now(); loadError.value = ''; pollNote.value = '' },
  onError: (e, info) => {
    if (info.kind === 'auth') {
      loadError.value = t('Your session has expired or you no longer have access. Sign in again to resume live updates.')
      pollNote.value = t('Live updates stopped')
    } else {
      loadError.value = e.response?.data?.detail || t('Could not load the encrypted DNS status')
      pollNote.value = t('Retrying in {n} s', { n: Math.round(info.retryInMs / 1000) })
    }
  },
})
// What the operator chose per zone survives every refresh: open/closed, tab, search, filter and which details are
// open live here, never in the data a refresh replaces. A zone's first-seen default opens it when it needs
// attention (or it is the only zone) and is fixed from then on, so nothing moves by itself.

// ---- R6.2.4: management access dialogs. The server validates everything; the dialog only collects and shows its reason.
const mgmt = ref(null)
const mgmtCa = ref(null)
async function loadMgmtCa() { try { mgmtCa.value = (await api.get('/management/ca')).data } catch { mgmtCa.value = null } }
const csv = (a) => (a || []).join('\n')
const nets = (text) => String(text || '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean)
function openMgmtServer(b) {
  const m = b.management || {}
  mgmt.value = { kind: 'server', id: b.server_id ?? m.server_id, name: b.name, error: '', legacy: !!m.legacy_web_ui_published,
    form: { enabled: !!m.enabled, port: m.port || null, scheme: m.scheme || 'http', trusted: csv(m.trusted), redirect_port: m.redirect_port || null },
    httpsLocked: !!m.enabled && m.scheme === 'https', httpsSupported: m.agent_supports_https !== false }
}
function openMgmtZone(z) {
  const m = z.management || {}
  mgmt.value = { kind: 'zone', id: z.zone.id, name: z.zone.name, error: '', backends: z.backends.map((x) => ({ id: x.management?.server_id, name: x.name })),
    form: { enabled: !!m.enabled, port: m.port || null, hop_port: m.hop_port || null, server_id: z.backends.some((x) => x.management?.server_id === m.selected_server_id) ? m.selected_server_id : (z.backends[0]?.management?.server_id ?? null), failover: !!m.failover, trusted: csv(m.trusted),
      scheme: m.scheme || 'http', hop_secure: !!m.hop_secure, redirect_port: m.redirect_port || null },
    httpsLocked: !!m.enabled && m.scheme === 'https', secureLocked: !!m.enabled && !!m.hop_secure }
}
async function saveMgmt() {
  const d = mgmt.value
  if (!d) return
  busy.value = 'mgmt'
  d.error = ''
  try {
    const f = d.form
    if (d.kind === 'server') await api.put(`/management/servers/${d.id}`, { enabled: f.enabled, port: f.port || null, scheme: f.scheme, trusted: nets(f.trusted), redirect_port: f.scheme === 'https' ? f.redirect_port || null : null })
    else await api.put(`/management/zones/${d.id}`, { enabled: f.enabled, port: f.port || null, hop_port: f.hop_port || null, server_id: f.server_id, failover: f.failover, trusted: nets(f.trusted),
      scheme: f.scheme, hop_secure: f.scheme === 'https' ? true : f.hop_secure, redirect_port: f.scheme === 'https' ? f.redirect_port || null : null })
    msg.value = t('Saved. This is the desired setting only: the page shows Ready when the agents report the listeners running.')
    mgmt.value = null
    await load()
  } catch (err) {
    const dd = err.response?.data?.detail
    d.error = (typeof dd === 'string' ? dd : '') || t('Save failed')
  } finally { busy.value = '' }
}

const uiState = reactive({})
function ensureUi(d) {
  const zs = d?.zones || []
  for (const z of zs) {
    if (!uiState[z.zone.id]) uiState[z.zone.id] = { open: defaultOpen(z, zs.length), tab: 'overview', bq: '', bf: 'all', dq: '', df: 'all', diag: {}, detail: {} }
  }
}
const uiFor = (z) => uiState[z.zone.id]
const setAll = (v) => { for (const z of zones.value) uiState[z.zone.id].open = v }
const summary = computed(() => pageSummary(zones.value))
const ctx = computed(() => ({ authorization: authorization.value, canConfigure: canConfigure.value, isAdmin: auth.isAdmin, busy: busy.value, refreshedAt: refreshedAt.value, nowMs: nowMs.value }))
const load = () => poller.refresh()
const paused = computed(() => poller.state.paused)
const pollMode = computed(() => (anythingInProgress(zones.value, null) ? t('every 5 s while something is in progress') : t('every 30 s when idle')))
const lastUpdated = computed(() => (refreshedAt.value ? fmtTime(refreshedAt.value) : null))


async function retry(z, p) {
  busy.value = 'retry'
  error.value = ''
  try {
    const r = (await api.post(`/encrypted-dns/zones/${z.zone.id}/${p.protocol}/retry`)).data
    msg.value = t('Retry requested on {servers}. The agent makes one attempt now; the result appears here.', { servers: r.requested.map((x) => x.server).join(', ') })
    await load()
  } catch (err) {
    const d = err.response?.data?.detail
    error.value = (typeof d === 'string' ? d : '') || t('Retry failed')
  } finally { busy.value = '' }
}

function edit(zone, p) {
  editing.value = {
    zoneId: zone.zone.id, protocol: p.protocol,
    form: { enabled: p.enabled, environment: p.environment || 'production', service_hostname: p.service_hostname, port: p.port, cert_warn_days: p.cert_warn_days, cert_critical_days: p.cert_critical_days },
  }
  error.value = ''
}

const formErrors = computed(() => (editing.value ? validateForm(editing.value.protocol, editing.value.form) : []))

async function save() {
  const e = editing.value
  if (formErrors.value.length) return
  busy.value = 'save'
  error.value = ''
  e.error = ''
  try {
    await api.put(`/encrypted-dns/zones/${e.zoneId}/${e.protocol}`, e.form)
    msg.value = t('Saved. This is the desired setting only: nothing is sent to the directors until the protocol is authorized and every earlier step is verified.')
    editing.value = null
    await load()
  } catch (err) {
    // shown inside the dialog, next to the Save button, where the operator is looking
    const d = err.response?.data?.detail
    e.error = typeof d === 'string' ? d : t('Save failed')
  } finally { busy.value = '' }
}

async function authorize() {
  const a = authForm.value
  if (!confirm(t('Authorize {p} for {n} day(s) ({scope})? Directors and backends may then configure it once they are ready.', { p: PROTOCOL_LABEL[a.protocol], n: a.days, scope: a.scope }))) return
  busy.value = 'auth'
  error.value = ''
  try {
    await api.post(`/encrypted-dns/authorization/${a.protocol}`, { scope: a.scope, days: Number(a.days) })
    msg.value = t('Authorized.')
    await load()
  } catch (err) {
    error.value = err.response?.data?.detail || t('Authorization failed')
  } finally { busy.value = '' }
}

async function revoke(p) {
  if (!confirm(t('Revoke the authorization for {p}? Its services are taken out of service, directors first.', { p: PROTOCOL_LABEL[p] }))) return
  busy.value = 'auth'
  error.value = ''
  msg.value = ''
  try {
    const r = (await api.delete(`/encrypted-dns/authorization/${p}`)).data
    // Revoking only withdraws the authorization. Whether the services are already gone is a separate
    // fact, reported by the withdrawal status after the reload, never assumed here.
    msg.value = t('Authorization revoked. Withdrawal of the services is tracked below; it is complete only once every director confirms it.')
    await load()
    if (r && (r.teardown || []).some((x) => x.state === 'blocked')) error.value = t('Withdrawal is blocked: a director that served this protocol cannot be reached.')
  } catch (err) {
    // The server's reason, or what the request itself failed with, never a bare "failed".
    const d = err.response?.data?.detail
    const status = err.response?.status
    error.value = (typeof d === 'string' ? d : '') || (status === 403 ? t('Only an administrator can revoke an authorization.') : status ? `${t('Revoke failed')} (HTTP ${status})` : t('Revoke failed: the server could not be reached.'))
  } finally { busy.value = '' }
}

let pendingLink = null
function applyLink() {
  if (!pendingLink || !uiState[pendingLink.zone]) return
  const u = uiState[pendingLink.zone]
  u.open = true
  u.tab = 'overview'
  if (pendingLink.protocol) u.detail[pendingLink.protocol] = true
  pendingLink = null
}
onMounted(() => {
  loadMgmtCa()
  // A link from the Overview (?zone=&protocol=) opens that provisioning detail.
  const zq = Number(route.query.zone)
  const pq = String(route.query.protocol || '')
  if (zq) { pendingLink = { zone: zq, protocol: PROTOCOLS.includes(pq) ? pq : null } }
  poller.start()
  clockTimer = setInterval(() => { nowMs.value = Date.now() }, 1000)
})
onBeforeUnmount(() => { poller.stop(); if (clockTimer) clearInterval(clockTimer) })
</script>

<template>
  <div class="topbar">
    <h1>{{ t('Encrypted DNS') }}</h1>
    <div class="live" role="status" data-testid="live-status">
      <span v-if="lastUpdated" data-testid="last-updated">{{ t('Last updated {time}', { time: lastUpdated }) }}</span>
      <span class="muted">{{ paused ? t('Paused while this tab is hidden') : pollNote || pollMode }}</span>
      <button class="btn" :disabled="!!busy" data-testid="refresh" @click="load">{{ t('Refresh') }}</button>
    </div>
  </div>
  <div class="content enc">
    <div v-if="msg" class="alert alert-success" data-testid="msg" @click="msg = ''">{{ msg }}</div>
    <div v-if="error" class="alert alert-error" data-testid="error" @click="error = ''">{{ error }}</div>
    <div v-if="loadError" class="alert alert-error" data-testid="load-error">{{ loadError }}<span v-if="data"> {{ t('Showing the last answer received.') }}</span></div>

    <div v-if="data" class="summary" data-testid="page-summary" role="group" :aria-label="t('Summary')">
      <span class="chip"><strong>{{ summary.zones }}</strong> {{ t('zones') }}</span>
      <span class="chip"><strong>{{ summary.enabledProtocols }}</strong> {{ t('protocols enabled') }}</span>
      <span class="chip" :class="summary.active ? 'warning' : ''" data-testid="sum-active"><strong>{{ summary.active }}</strong> {{ t('provisioning') }}</span>
      <span class="chip" :class="summary.blocked ? 'critical' : ''" data-testid="sum-blocked"><strong>{{ summary.blocked }}</strong> {{ t('blocked or failed') }}</span>
      <span class="chip" :class="summary.certWarn ? 'warning' : ''" data-testid="sum-certs"><strong>{{ summary.certWarn }}</strong> {{ t('certificate warnings') }}</span>
      <span class="spacer"></span>
      <button v-if="zones.length > 1" class="btn btn-sm" data-testid="expand-all" @click="setAll(true)">{{ t('Expand all') }}</button>
      <button v-if="zones.length > 1" class="btn btn-sm" data-testid="collapse-all" @click="setAll(false)">{{ t('Collapse all') }}</button>
    </div>

    <div class="card" style="margin-bottom:12px">
      <div class="card-header"><button class="zone-toggle" :aria-expanded="authOpen" data-testid="auth-toggle" @click="authOpen = !authOpen"><span aria-hidden="true">{{ authOpen ? '▾' : '▸' }}</span><h2>{{ t('Operator authorization') }}</h2></button><span class="muted">{{ authSummary }}</span></div>
      <div v-if="authOpen" class="card-body">
        <p class="hint">{{ t('Each protocol is off until an administrator authorizes it, separately, for a limited time. A build that contains a protocol does not turn it on.') }}</p>
        <div v-if="data?.release_lock?.locked" class="alert alert-error" data-testid="release-lock" role="status">{{ t('Encrypted DNS is locked in this release. DoT, DoH and DoQ are deferred to a later release, so no authorization can be issued. Existing authorizations are not changed; an administrator can still revoke them.') }}</div>
        <div class="table-wrap"><table>
          <thead><tr><th>{{ t('Protocol') }}</th><th>{{ t('Status') }}</th><th>{{ t('Scope') }}</th><th>{{ t('Expires') }}</th><th>{{ t('By') }}</th><th></th></tr></thead>
          <tbody>
            <tr v-for="a in authorization" :key="a.protocol" :data-testid="`auth-${a.protocol}`">
              <td><strong>{{ PROTOCOL_LABEL[a.protocol] }}</strong> <span class="muted mono">{{ a.capability }}</span></td>
              <td>
                <span class="badge" :class="authBadge(a).cls">{{ t(authBadge(a).label) }}</span>
                <div v-if="authBadge(a).hint" class="hint">{{ t(authBadge(a).hint) }}</div>
                <div v-if="withdrawals[a.protocol]" class="hint" :data-testid="`withdrawal-${a.protocol}`" :style="withdrawals[a.protocol].state === 'blocked' ? 'color:var(--red)' : ''">{{ t(withdrawalText(withdrawals[a.protocol]).label) }}<span v-if="withdrawals[a.protocol].detail"> — {{ withdrawals[a.protocol].detail }}</span></div>
              </td>
              <td>{{ a.scope || '—' }}</td>
              <td>{{ a.expires_at ? fmtDateTime(a.expires_at) : '—' }}</td>
              <td>{{ a.authorized_by || '—' }}</td>
              <td class="row-actions"><button v-if="auth.isAdmin && a.authorized" class="btn btn-sm btn-danger" :disabled="!!busy" :data-testid="`revoke-${a.protocol}`" @click="revoke(a.protocol)">{{ t('Revoke') }}</button></td>
            </tr>
          </tbody>
        </table></div>
        <div v-if="auth.isAdmin" style="display:flex;gap:8px;align-items:center;margin-top:12px;flex-wrap:wrap">
          <select v-model="authForm.protocol" data-testid="auth-protocol"><option v-for="p in PROTOCOLS" :key="p" :value="p">{{ PROTOCOL_LABEL[p] }}</option></select>
          <select v-model="authForm.scope" data-testid="auth-scope"><option value="test">{{ t('test') }}</option><option value="release">{{ t('release') }}</option></select>
          <input v-model.number="authForm.days" type="number" min="1" :max="authForm.scope === 'test' ? limits.test_days : limits.release_days" style="width:80px" />
          <span class="muted">{{ t('days') }}</span>
          <button class="btn btn-primary" data-testid="authorize" :disabled="!!busy || !!data?.release_lock?.locked" @click="authorize">{{ t('Authorize') }}</button>
        </div>
      </div>
    </div>


    <div v-if="data && !zones.length" class="card"><div class="card-body muted">{{ t('No zones yet.') }}</div></div>

    <EncZone v-for="z in zones" :key="z.zone.id" :z="z" :ui="uiFor(z)" :ctx="ctx" :mgmt-ca="mgmtCa" @load-ca="loadMgmtCa" @edit="edit" @retry="retry" @revoke="revoke" @edit-mgmt-server="openMgmtServer" @edit-mgmt-zone="openMgmtZone" />

    <div v-if="editing" class="modal-overlay" data-testid="settings-dialog" @click.self="editing = null">
      <div class="modal" role="dialog" aria-modal="true" :aria-label="PROTOCOL_LABEL[editing.protocol]" style="max-width:560px;width:calc(100% - 24px)"><div class="modal-body" style="max-height:85vh;overflow:auto">
        <h3>{{ PROTOCOL_LABEL[editing.protocol] }}</h3>
        <label class="check"><input type="checkbox" data-testid="enabled" v-model="editing.form.enabled" /> {{ t('Enabled (desired setting)') }}</label>
        <div class="hint">{{ t('Saving records what you want. It never activates the protocol: that needs an administrator\'s authorization, a scope that covers the environment below, and every earlier step verified.') }}</div>
        <div v-if="coverageNote(authorization, editing.protocol, editing.form.environment)" class="hint" data-testid="coverage" style="color:var(--amber-text)">{{ t(coverageNote(authorization, editing.protocol, editing.form.environment)) }}</div>
        <div class="form-row"><label>{{ t('Environment') }}</label>
          <select v-model="editing.form.environment" data-testid="environment"><option v-for="e in ENVIRONMENTS" :key="e" :value="e">{{ t(e) }}</option></select>
        </div>
        <div class="hint">{{ t('A TEST authorization only covers a zone marked test. A production zone needs a release authorization.') }}</div>
        <div class="form-row"><label>{{ t('Service hostname') }}</label><input v-model="editing.form.service_hostname" data-testid="hostname" placeholder="dns.example.net" /></div>
        <div class="form-row"><label>{{ t('Port') }}</label><input v-model.number="editing.form.port" data-testid="port" type="number" :disabled="editing.protocol === 'doq'" /></div>
        <div class="form-row"><label>{{ t('Warn when a certificate has this many days left') }}</label><input v-model.number="editing.form.cert_warn_days" type="number" min="1" max="365" /></div>
        <div class="form-row"><label>{{ t('Critical at this many days') }}</label><input v-model.number="editing.form.cert_critical_days" type="number" min="1" max="365" /></div>
        <div style="display:flex;gap:8px;margin-top:12px">
          <button class="btn btn-primary" data-testid="save" :disabled="!!busy || formErrors.length > 0" @click="save">{{ t('Save') }}</button>
          <button class="btn" data-testid="cancel" @click="editing = null">{{ t('Cancel') }}</button>
        </div>
        <ul v-if="formErrors.length" data-testid="form-errors" class="hint" style="color:var(--red-text);margin:8px 0 0 16px">
          <li v-for="m in formErrors" :key="m">{{ t(m) }}</li>
        </ul>
        <div v-if="editing.error" class="alert alert-error" data-testid="dialog-error" style="margin-top:8px">{{ editing.error }}</div>
      </div></div>
    </div>

    <div v-if="mgmt" class="modal-overlay" data-testid="mgmt-dialog" @click.self="mgmt = null">
      <div class="modal" role="dialog" aria-modal="true" :aria-label="t('Management access')" style="max-width:560px;width:calc(100% - 24px)"><div class="modal-body" style="max-height:85vh;overflow:auto">
        <h3>{{ mgmt.kind === 'server' ? t('LAN management: {name}', { name: mgmt.name }) : t('VIP management: {name}', { name: mgmt.name }) }}</h3>
        <label class="check"><input v-model="mgmt.form.enabled" type="checkbox" data-testid="mgmt-enabled" /> {{ mgmt.kind === 'server' ? t('Expose AdGuard Home on LAN') : t('Expose AdGuard Home through VIP') }}</label>
        <div v-if="mgmt.legacy" class="hint">{{ t('The existing “publish the web UI” setting is on and stays as it is. This is a separate, access-controlled listener.') }}</div>
        <div class="form-row"><label>{{ mgmt.kind === 'server' ? t('Port on the backend\'s LAN addresses') : t('Port on the VIP addresses') }}</label><input v-model.number="mgmt.form.port" type="number" data-testid="mgmt-port" /></div>
        <template v-if="mgmt.kind === 'zone'">
          <div class="form-row"><label>{{ t('Internal backend port (director to backend only)') }}</label><input v-model.number="mgmt.form.hop_port" type="number" data-testid="mgmt-hop-port" /></div>
          <div class="form-row"><label>{{ t('Backend that VIP management targets') }}</label>
            <select v-model="mgmt.form.server_id" data-testid="mgmt-backend"><option v-for="b in mgmt.backends" :key="b.id" :value="b.id">{{ b.name }}</option></select></div>
          <label class="check"><input v-model="mgmt.form.failover" type="checkbox" data-testid="mgmt-failover" /> {{ t('Move to the next available backend if the target is down (you sign in again after a move)') }}</label>
        </template>
        <div class="form-row"><label>{{ t('Scheme') }}</label>
          <select v-model="mgmt.form.scheme" data-testid="mgmt-scheme">
            <option value="http" :disabled="mgmt.httpsLocked">HTTP</option>
            <option value="https">HTTPS</option>
          </select></div>
        <div v-if="mgmt.httpsLocked" class="hint" data-testid="mgmt-no-downgrade">{{ t('HTTPS cannot be switched back to plain HTTP while this is on. Turn the exposure off first if you really want to withdraw it.') }}</div>
        <template v-if="mgmt.form.scheme === 'https'">
          <div class="hint" data-testid="mgmt-https-hint">{{ t('HTTPS uses a certificate from the management CA that names the exact IPv4 and IPv6 addresses you open, so no host name is needed. Browsers show no warning once you have chosen to trust the management CA on that computer (see the CA box on this tab). Certificate checks are never turned off.') }}</div>
          <div v-if="mgmt.kind === 'server' && mgmt.httpsSupported === false" class="hint bad">{{ t('The agent on this host is too old for managed HTTPS: update it first. Nothing is sent to it meanwhile.') }}</div>
          <div class="form-row"><label>{{ t('Redirect plain HTTP on this port to HTTPS (optional, empty = off)') }}</label><input v-model.number="mgmt.form.redirect_port" type="number" data-testid="mgmt-redirect-port" /></div>
          <div class="hint">{{ t('The redirect only ever points at the HTTPS address configured here, answers the same trusted networks, and forwards nothing: no page, password or cookie is handled over HTTP.') }}</div>
        </template>
        <div v-else class="hint">{{ t('HTTP is not encrypted: use it only on a trusted management network.') }}</div>
        <template v-if="mgmt.kind === 'zone'">
          <label class="check"><input v-model="mgmt.form.hop_secure" type="checkbox" data-testid="mgmt-hop-secure" :disabled="mgmt.form.scheme === 'https' || mgmt.secureLocked" /> {{ t('Authenticate and encrypt the director-to-backend connection (mutual TLS)') }}</label>
          <div class="hint">{{ mgmt.form.scheme === 'https' || mgmt.secureLocked ? t('Required with HTTPS, and it cannot be turned off while this is on: the hop is never left in plaintext behind HTTPS.') : t('Only directors of this zone are accepted by the backend, by certificate, not just by address.') }}</div>
        </template>
        <div class="form-row"><label>{{ t('Trusted networks (one per line, IPv4 or IPv6 CIDR)') }}</label><textarea v-model="mgmt.form.trusted" rows="3" data-testid="mgmt-trusted" placeholder="10.0.1.0/24&#10;2a02:a469:614a:1001::/64"></textarea></div>
        <div class="hint">{{ t('Nothing outside these networks gets an answer. “Everyone” (0.0.0.0/0 or ::/0) is refused.') }}</div>
        <div style="display:flex;gap:8px;margin-top:12px">
          <button class="btn btn-primary" data-testid="mgmt-save" :disabled="!!busy" @click="saveMgmt">{{ t('Save') }}</button>
          <button class="btn" data-testid="mgmt-cancel" @click="mgmt = null">{{ t('Cancel') }}</button>
        </div>
        <div v-if="mgmt.error" class="alert alert-error" data-testid="mgmt-error" style="margin-top:8px">{{ mgmt.error }}</div>
      </div></div>
    </div>

  </div>
</template>

<style scoped>
.live { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; justify-content: flex-end; }
.summary { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 12px; }
.summary .spacer { flex: 1 1 auto; }
.zone-toggle { display: inline-flex; align-items: center; gap: 8px; background: none; border: 0; color: var(--text); cursor: pointer; padding: 2px 4px; font: inherit; }
.zone-toggle h2 { margin: 0; font-size: 16px; }
</style>
