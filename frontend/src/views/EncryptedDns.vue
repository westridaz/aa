<script setup>
import { ref, reactive, computed, onMounted, onBeforeUnmount } from 'vue'
import { useRoute } from 'vue-router'
import api from '../api'
import { useAuth } from '../stores/auth'
import { fmtDateTime, fmtTime } from '../format'
import { t } from '../i18n'
import { createPoller } from '../utils/poll'
import { STAGE_LABEL, opState, progressText, stageView, ageSeconds, ageText, clocks, anythingInProgress, failureHeading } from '../utils/operations'
import {
  PROTOCOLS, PROTOCOL_LABEL, STAGES, stateBadge, effectiveState, roleBadge, vipText, availabilityBadge, familyBadge, certBadge, daysLeft, convergence,
  validateForm, coverageNote, authBadge, withdrawalText, worstWithdrawal, ENVIRONMENTS, planeRisk, compatibility, upgradeText,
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
  onData: (d) => { data.value = d; refreshedAt.value = Date.now(); loadError.value = ''; pollNote.value = '' },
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
const load = () => poller.refresh()
const paused = computed(() => poller.state.paused)
const pollMode = computed(() => (anythingInProgress(zones.value, null) ? t('every 5 s while something is in progress') : t('every 30 s when idle')))
const lastUpdated = computed(() => (refreshedAt.value ? fmtTime(refreshedAt.value) : null))
const ageOf = (sec) => { const a = ageText(sec); return a ? t(a.key, { n: a.n }) : null }
const zoneClocks = (z) => clocks(z.observation, refreshedAt.value, nowMs.value)

const open = reactive({})           // which provisioning details are expanded, by `${zone}-${protocol}`
const keyOf = (z, p) => `${z.zone.id}-${p.protocol}`
const toggle = (z, p) => { open[keyOf(z, p)] = !open[keyOf(z, p)] }
const dohOn = (z) => !!(z.protocols || []).find((p) => p.protocol === 'doh')?.enabled
const detailActive = (p) => !!(p.status?.desired || (p.status?.failures || []).length)
const heldFailures = (p) => (p.status?.failures || []).filter((f) => f.held && f.retryable !== false)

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

const stageLabel = (s) => ({
  activation: t('Authorization applied'), certificates: t('Certificates valid'), backends: t('Backend listeners applied'),
  readiness: t('Backends ready'), directors: t('Directors serving'),
}[s])
const stageState = (status, name) => status.stages.find((s) => s.name === name)?.state || 'pending'
const stageClass = (s) => ({ done: 'synced', pending: 'provisioning', blocked: 'offline', failed: 'error' }[s] || 'unknown')

onMounted(() => {
  // A link from the Overview (?zone=&protocol=) opens that provisioning detail.
  const zq = Number(route.query.zone)
  const pq = String(route.query.protocol || '')
  if (zq && PROTOCOLS.includes(pq)) open[`${zq}-${pq}`] = true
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
  <div class="content">
    <div v-if="msg" class="alert alert-success" data-testid="msg" @click="msg = ''">{{ msg }}</div>
    <div v-if="error" class="alert alert-error" data-testid="error" @click="error = ''">{{ error }}</div>
    <div v-if="loadError" class="alert alert-error" data-testid="load-error">{{ loadError }}<span v-if="data"> {{ t('Showing the last answer received.') }}</span></div>

    <div class="card" style="margin-bottom:16px">
      <div class="card-header"><h2>{{ t('Operator authorization') }}</h2></div>
      <div class="card-body">
        <p class="hint">{{ t('Each protocol is off until an administrator authorizes it, separately, for a limited time. A build that contains a protocol does not turn it on.') }}</p>
        <table>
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
        </table>
        <div v-if="auth.isAdmin" style="display:flex;gap:8px;align-items:center;margin-top:12px;flex-wrap:wrap">
          <select v-model="authForm.protocol" data-testid="auth-protocol"><option v-for="p in PROTOCOLS" :key="p" :value="p">{{ PROTOCOL_LABEL[p] }}</option></select>
          <select v-model="authForm.scope" data-testid="auth-scope"><option value="test">{{ t('test') }}</option><option value="release">{{ t('release') }}</option></select>
          <input v-model.number="authForm.days" type="number" min="1" :max="authForm.scope === 'test' ? limits.test_days : limits.release_days" style="width:80px" />
          <span class="muted">{{ t('days') }}</span>
          <button class="btn btn-primary" data-testid="authorize" :disabled="!!busy" @click="authorize">{{ t('Authorize') }}</button>
        </div>
      </div>
    </div>

    <div v-if="data && !zones.length" class="card"><div class="card-body muted">{{ t('No zones yet.') }}</div></div>

    <div v-for="z in zones" :key="z.zone.id" class="card" style="margin-bottom:16px">
      <div class="card-header">
        <h2>{{ z.zone.name }}</h2>
        <span class="muted">
          <span class="badge" :class="z.zone.ipv4_ready ? 'synced' : 'offline'">IPv4 {{ z.zone.vip || t('no VIP') }}</span>
          <span class="badge" :class="z.zone.ipv6_ready ? 'synced' : 'offline'" style="margin-left:6px">IPv6 {{ z.zone.vip6 || t('no VIP') }}</span>
        </span>
      </div>
      <div class="card-body">
        <div v-if="planeRisk(z.plain_dns) === 'critical'" class="alert alert-error" data-testid="plain-dns-outage">
          <template v-if="z.plain_dns.plain_dns_outage">{{ t('Plain DNS is down for this zone: no director is a confirmed eligible owner of the VIPs. To restore it, turn off the encrypted protocol (uncheck Enabled and save); that removes the encrypted services from the directors without any manual change.') }}</template>
          <template v-else>{{ t('Plain DNS is down for this zone: every director is ineligible. The eligibility check is fail-closed on purpose, so it stays down until a check passes.') }}</template>
        </div>
        <div v-else-if="planeRisk(z.plain_dns) === 'unknown'" class="alert" style="background:#fdf4e3;color:var(--amber)" data-testid="plain-dns-unknown">
          {{ t('The VIP owner cannot be confirmed from fresh observations, so plain DNS may be unavailable. Directors that have not reported recently are shown as unknown, never as healthy.') }}
        </div>
        <div v-else-if="planeRisk(z.plain_dns) === 'warning'" class="alert" style="background:#fdf4e3;color:var(--amber)">
          {{ t('Some directors are ineligible ({names}). Plain DNS is served by the others.', { names: z.plain_dns.ineligible.join(', ') }) }}
        </div>
        <div v-for="c in z.conflicts" :key="c" class="alert alert-error">{{ c }}</div>

        <div v-if="z.availability" class="hint" style="margin-bottom:12px" :data-testid="`availability-${z.zone.id}`">
          <strong>{{ t('Client reachability (runtime evidence)') }}</strong>:
          <span class="badge" :class="availabilityBadge(z.availability).cls">{{ t(availabilityBadge(z.availability).label) }}</span>
          <span class="badge" :class="familyBadge(z.availability, 'ipv4').cls" style="margin-left:6px">IPv4 {{ t(familyBadge(z.availability, 'ipv4').label) }}</span>
          <span class="badge" :class="familyBadge(z.availability, 'ipv6').cls" style="margin-left:6px">IPv6 {{ t(familyBadge(z.availability, 'ipv6').label) }}</span>
          <div v-for="n in z.availability.notes" :key="n" style="color:var(--red)">{{ n }}</div>
          <div class="muted">{{ t('No end-to-end client query has been performed. This is what the directors report: eligibility from a separate verification process, VRRP state and VIP ownership.') }}</div>
        </div>

        <div class="hint clocks" :data-testid="`clocks-${z.zone.id}`">
          <span>{{ t('Page refreshed') }}: <strong>{{ ageOf(zoneClocks(z).page) ?? '—' }}</strong></span>
          <span>{{ t('Manager collected from the agents') }}: <strong>{{ ageOf(zoneClocks(z).collected) ?? '—' }}</strong></span>
          <span>{{ t('Agent runtime observed (oldest director)') }}: <strong :class="zoneClocks(z).observed == null || zoneClocks(z).staleHosts.length ? 'tone-amber' : ''">{{ ageOf(zoneClocks(z).observed) ?? t('not reported') }}</strong></span>
          <span v-if="zoneClocks(z).staleHosts.length" class="tone-amber">{{ t('Stale, treated as unknown: {names}', { names: zoneClocks(z).staleHosts.join(', ') }) }}</span>
        </div>

        <table>
          <thead><tr><th>{{ t('Protocol') }}</th><th>{{ t('State') }}</th><th>{{ t('Environment') }}</th><th>{{ t('Hostname') }}</th><th>{{ t('Port') }}</th><th>{{ t('Certificate alerts') }}</th><th>{{ t('Progress') }}</th><th></th></tr></thead>
          <tbody>
            <tr v-for="p in z.protocols" :key="p.protocol" :data-testid="`row-${z.zone.id}-${p.protocol}`">
              <td><strong>{{ PROTOCOL_LABEL[p.protocol] }}</strong></td>
              <td>
                <span class="badge" :class="stateBadge(effectiveState(p.status)).cls" :data-testid="`state-${z.zone.id}-${p.protocol}`"><span class="dot"></span>{{ t(stateBadge(effectiveState(p.status)).label) }}</span>
                <div class="hint">{{ t(convergence(p.status)) }}</div>
                <div v-for="b in (p.status.blockers || []).slice(0, 4)" :key="b" class="hint" style="color:var(--red)">{{ b }}</div>
              </td>
              <td>{{ t(p.environment || 'production') }}</td>
              <td class="mono">{{ p.service_hostname || '—' }}</td>
              <td class="mono">{{ p.port }}</td>
              <td>{{ t('{w} / {c} days', { w: p.cert_warn_days, c: p.cert_critical_days }) }}</td>
              <td>
                <span v-for="s in STAGES" :key="s" class="badge" :class="stageClass(stageState(p.status, s))" style="margin:0 4px 4px 0" :title="stageState(p.status, s)">{{ stageLabel(s) }}</span>
              </td>
              <td class="row-actions"><button v-if="canConfigure" class="btn btn-sm" data-testid="settings" @click="edit(z, p)">{{ t('Settings') }}</button></td>
            </tr>
          </tbody>
        </table>

        <div v-for="p in z.protocols.filter(detailActive)" :key="'d' + p.protocol" class="op-detail" :data-testid="`detail-${z.zone.id}-${p.protocol}`">
          <button class="btn btn-sm" :aria-expanded="!!open[keyOf(z, p)]" :data-testid="`detail-toggle-${z.zone.id}-${p.protocol}`" @click="toggle(z, p)">
            {{ open[keyOf(z, p)] ? '▾' : '▸' }} {{ t('Provisioning detail') }}: {{ PROTOCOL_LABEL[p.protocol] }}
          </button>
          <span class="muted" style="margin-left:8px" :data-testid="`progress-${z.zone.id}-${p.protocol}`">{{ t('{done} of {total} stages complete — {percent}%', progressText(p.status.progress)) }}</span>
          <div v-if="open[keyOf(z, p)]" class="detail-body">
            <ol class="stages">
              <li v-for="s in stageView(p.status.stages, p.status.progress)" :key="s.name" :class="s.role" :data-testid="`stage-${z.zone.id}-${p.protocol}-${s.name}`">
                <span class="badge" :class="{ completed: 'synced', current: 'provisioning', blocked: 'offline', waiting: 'unknown' }[s.role]">{{ t({ completed: 'Completed', current: 'In progress', blocked: 'Blocked', waiting: 'Waiting' }[s.role]) }}</span>
                <strong>{{ t(STAGE_LABEL[s.name]) }}</strong>
                <div v-for="d in s.detail" :key="d" class="hint">{{ d }}</div>
              </li>
            </ol>
            <div v-for="f in p.status.failures || []" :key="f.server + f.component" class="failure" :data-testid="`failure-${f.server}-${f.component}`">
              <strong>{{ failureHeading({ server: f.server, title: t(f.title) }) }}</strong>
              <span v-if="f.restored" class="badge synced" style="margin-left:8px">{{ t('Previous configuration restored') }}</span>
              <div class="reason">{{ f.reason }}</div>
              <div v-if="f.waiting_for" class="hint">{{ t('Waiting for {what} on this server.', { what: f.waiting_for }) }}</div>
              <div v-if="f.component === 'director_spec'" class="hint">{{ t('Nothing was sent to this director; it keeps running its current configuration and is still observed.') }}</div>
              <div v-else-if="f.held" class="hint">{{ f.attempts === 1 ? t('Held after 1 attempt: the agent does not retry an unchanged failure.') : t('Held after {n} attempts: the agent does not retry an unchanged failure.', { n: f.attempts }) }}
                <template v-if="f.manual_retries"> {{ t('{n} manual retry', { n: f.manual_retries }) }}.</template>
                <template v-if="f.next_auto_retry"> {{ t('Next automatic attempt: {time}', { time: fmtDateTime(f.next_auto_retry) }) }}.</template>
              </div>
              <div v-else class="hint">{{ t('Not held: the agent tries again every 30 seconds.') }}</div>
              <div v-if="f.instructions" class="hint"><strong>{{ t('What to do') }}:</strong> {{ t(f.instructions) }}</div>
            </div>
            <div v-if="heldFailures(p).length && canConfigure" style="margin:8px 0">
              <button class="btn btn-sm btn-primary" :disabled="!!busy" :data-testid="`retry-${z.zone.id}-${p.protocol}`" @click="retry(z, p)">{{ t('Retry now') }}</button>
              <span class="hint" style="margin-left:8px">{{ t('Makes one attempt on the servers that hold a failure. It changes no setting.') }}</span>
            </div>
            <div class="hint">
              {{ t('Desired') }}: <strong>{{ p.status.desired ? t('on') : t('off') }}</strong> ·
              {{ t('Authorization') }}: <strong>{{ t((authorization.find((a) => a.protocol === p.protocol) || {}).state === 'active' ? 'active' : 'not active') }}</strong> ·
              {{ t('Deployed on directors') }}: <strong>{{ (p.status.directors_serving || []).length ? p.status.directors_serving.join(', ') : t('none') }}</strong> ·
              {{ t('End-to-end availability') }}: <strong>{{ p.status.verified ? t('verified by the evidence above') : t('not verified') }}</strong>
            </div>
            <div class="hint" v-for="d in z.directors" :key="'dd' + d.name">
              {{ d.name }}: {{ d.eligible === true ? t('eligible') : d.eligible === false ? t('not eligible') : t('unknown') }} ·
              {{ t('VRRP state') }} {{ roleBadge(d.runtime).label }} · IPv4 {{ t(vipText(d.runtime, 'ipv4').label) }} · IPv6 {{ t(vipText(d.runtime, 'ipv6').label) }} ·
              {{ t('Kernel services') }} {{ d.kernel_services_verified == null ? '—' : d.kernel_services_verified ? t('programmed') : t('not programmed') }}
            </div>
            <div class="hint" v-for="b in z.backends" :key="'bb' + b.name">
              {{ b.name }}: {{ b.online ? t('online') : t('offline') }} · {{ t('Listeners') }} {{ b.tls_listeners ? t('applied') : t('not applied') }}<template v-if="p.protocol === 'doh'"> · {{ t('DoH gateway') }} {{ b.gateway ? (b.gateway.ready ? t('ready') : (b.gateway.state || t('not ready'))) : '—' }}</template>
            </div>
          </div>
        </div>

        <div v-if="editing && editing.zoneId === z.zone.id" class="card" style="margin-top:12px">
          <div class="card-body">
            <h3>{{ PROTOCOL_LABEL[editing.protocol] }}</h3>
            <label class="check"><input type="checkbox" data-testid="enabled" v-model="editing.form.enabled" /> {{ t('Enabled (desired setting)') }}</label>
            <div class="hint">{{ t('Saving records what you want. It never activates the protocol: that needs an administrator\'s authorization, a scope that covers the environment below, and every earlier step verified.') }}</div>
            <div v-if="coverageNote(authorization, editing.protocol, editing.form.environment)" class="hint" data-testid="coverage" style="color:var(--amber)">{{ t(coverageNote(authorization, editing.protocol, editing.form.environment)) }}</div>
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
            <ul v-if="formErrors.length" data-testid="form-errors" class="hint" style="color:var(--red);margin:8px 0 0 16px">
              <li v-for="m in formErrors" :key="m">{{ t(m) }}</li>
            </ul>
            <div v-if="editing.error" class="alert alert-error" data-testid="dialog-error" style="margin-top:8px">{{ editing.error }}</div>
          </div>
        </div>

        <h3 style="margin-top:20px">{{ t('Certificates on backends') }}</h3>
        <table>
          <thead><tr><th>{{ t('Protocol') }}</th><th>{{ t('Backend') }}</th><th>{{ t('Status') }}</th><th>{{ t('Days left') }}</th><th>{{ t('Active fingerprint') }}</th><th>{{ t('Notes') }}</th></tr></thead>
          <tbody>
            <template v-for="p in z.protocols" :key="p.protocol">
              <tr v-for="r in p.status.certificates" :key="p.protocol + r.backend">
                <td>{{ PROTOCOL_LABEL[p.protocol] }}</td>
                <td>{{ r.backend }}</td>
                <td><span class="badge" :class="certBadge(r.class).cls">{{ t(certBadge(r.class).label) }}</span></td>
                <td>{{ daysLeft(r) ?? '—' }}</td>
                <td class="mono">{{ r.fingerprint || '—' }}</td>
                <td>
                  <span v-if="r.lkg_retained" class="badge drift" :title="t('A renewal failed; the last known good certificate is still being served.')">{{ t('last known good kept') }}</span>
                  <span v-if="r.renewal_failure" class="hint" style="color:var(--red)">{{ r.renewal_failure.reason || t('renewal failed') }}</span>
                  <span v-for="x in r.problems" :key="x" class="hint" style="color:var(--red)">{{ x }}</span>
                </td>
              </tr>
            </template>
          </tbody>
        </table>

        <h3 style="margin-top:20px">{{ t('Directors') }}</h3>
        <table>
          <thead><tr><th>{{ t('Director') }}</th><th>{{ t('Reachable') }}</th><th>DoT</th><th>DoH</th><th>DoQ</th><th>{{ t('Eligible (standalone check)') }}</th><th>{{ t('VRRP state') }}</th><th>IPv4 VIP</th><th>IPv6 VIP</th><th>{{ t('Kernel services') }}</th><th>{{ t('Agent') }}</th></tr></thead>
          <tbody>
            <tr v-for="d in z.directors" :key="d.name" :data-testid="`director-${d.name}`">
              <td><strong>{{ d.name }}</strong><div class="muted">{{ d.agent }}</div></td>
              <td><span class="badge" :class="d.online ? 'online' : 'offline'">{{ d.online ? t('online') : t('offline') }}</span></td>
              <td v-for="p in PROTOCOLS" :key="p"><span class="badge" :class="d.supports_encrypted[p] ? 'synced' : 'offline'">{{ d.supports_encrypted[p] ? t('capable') : t('no') }}</span></td>
              <td><span v-if="d.eligible === null || d.eligible === undefined" class="badge unknown">{{ t('unknown') }}</span><span v-else class="badge" :class="d.eligible ? 'synced' : 'error'">{{ d.eligible ? t('eligible') : t('not eligible') }}</span>
                <div v-if="d.runtime && d.runtime.eligibility_reason" class="hint" style="color:var(--red)">{{ d.runtime.eligibility_reason }}</div></td>
              <td><span class="badge" :class="roleBadge(d.runtime).cls">{{ roleBadge(d.runtime).label }}</span>
                <div v-if="d.runtime && d.runtime.vrrp_state_source" class="hint">{{ t('derived, not read from keepalived') }}</div></td>
              <td><span class="badge" :class="vipText(d.runtime, 'ipv4').cls">{{ t(vipText(d.runtime, 'ipv4').label) }}</span></td>
              <td><span class="badge" :class="vipText(d.runtime, 'ipv6').cls">{{ t(vipText(d.runtime, 'ipv6').label) }}</span></td>
              <td><span v-if="d.kernel_services_verified === null || d.kernel_services_verified === undefined" class="muted">—</span><span v-else class="badge" :class="d.kernel_services_verified ? 'synced' : 'error'">{{ d.kernel_services_verified ? t('programmed') : t('not programmed') }}</span></td>
              <td>
                <span class="badge" :class="compatibility(d).cls">{{ t(compatibility(d).label) }}</span>
                <div class="muted mono">{{ d.version || '—' }}<span v-if="d.build_commit"> · {{ d.build_commit.slice(0, 8) }}</span></div>
                <div v-if="upgradeText(d.upgrade)" class="hint">{{ t(upgradeText(d.upgrade)) }}</div>
              </td>
            </tr>
          </tbody>
        </table>

        <h3 style="margin-top:20px">{{ t('Backends') }}</h3>
        <table>
          <thead><tr><th>{{ t('Backend') }}</th><th>{{ t('Health') }}</th><th>IPv4</th><th>IPv6</th><th>{{ t('Listeners') }}</th><th>{{ t('DoH gateway') }}</th><th>{{ t('Agent') }}</th></tr></thead>
          <tbody>
            <tr v-for="b in z.backends" :key="b.name">
              <td><strong>{{ b.name }}</strong><span v-if="!b.enabled" class="badge offline" style="margin-left:6px">{{ t('disabled') }}</span></td>
              <td><span class="badge" :class="b.online ? 'online' : 'offline'">{{ b.state || (b.online ? t('online') : t('offline')) }}</span></td>
              <td><span class="badge" :class="b.ipv4 ? 'synced' : 'offline'">{{ b.ipv4 ? t('yes') : t('no') }}</span></td>
              <td><span class="badge" :class="b.ipv6 ? 'synced' : 'offline'">{{ b.ipv6 ? t('yes') : t('no') }}</span></td>
              <td><span class="badge" :class="b.tls_listeners ? 'synced' : 'offline'">{{ b.tls_listeners ? t('applied') : t('not applied') }}</span></td>
              <td>
                <template v-if="!dohOn(z)">
                  <span class="badge offline">{{ t('Off') }}</span>
                  <div class="hint">{{ t('DoH is not enabled for this zone.') }}</div>
                </template>
                <template v-else-if="b.gateway">
                  <span class="badge" :class="b.gateway.ready ? 'synced' : 'error'">{{ b.gateway.ready ? t('ready') : (b.gateway.state || t('not ready')) }}</span>
                  <div v-for="r in b.gateway.reasons || []" :key="r" class="hint" style="color:var(--red)">{{ r }}</div>
                </template>
                <span v-else class="muted">—</span>
              </td>
              <td>
                <span class="badge" :class="compatibility(b).cls">{{ t(compatibility(b).label) }}</span>
                <div class="muted mono">{{ b.version || '—' }}</div>
                <div v-if="upgradeText(b.upgrade)" class="hint">{{ t(upgradeText(b.upgrade)) }}</div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.live { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; justify-content: flex-end; }
.clocks { display: flex; flex-wrap: wrap; gap: 4px 18px; margin: 4px 0 12px; }
.op-detail { margin-top: 10px; }
.detail-body { margin-top: 8px; padding: 12px 14px; border: 1px solid var(--border); border-radius: var(--radius); }
.stages { list-style: none; margin: 0 0 10px; padding: 0; display: grid; gap: 8px; }
.stages li { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.stages li .hint { flex-basis: 100%; margin-left: 4px; overflow-wrap: anywhere; }
.failure { border-left: 3px solid var(--red); padding: 6px 10px; margin: 8px 0; }
.failure .reason { overflow-wrap: anywhere; }
</style>
