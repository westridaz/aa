<script setup>
// One DNS zone on the Encrypted DNS page (R6.2.4): a compact summary header that stays visible when the zone is
// folded, and tabs for the detail. The state the operator chose (open/closed, tab, search, filter, which
// details are open) lives in `ui`, owned by the page, so a live refresh replacing `z` never moves it.
import { computed } from 'vue'
import HealthIdentity from './HealthIdentity.vue'
import { fmtDateTime } from '../format'
import { t } from '../i18n'
import { STAGE_LABEL, progressText, stageView, ageText, clocks, failureHeading } from '../utils/operations'
import {
  PROTOCOLS, PROTOCOL_LABEL, STAGES, stateBadge, effectiveState, roleBadge, vipText, availabilityBadge, familyBadge, certBadge,
  convergence, authBadge, planeRisk, compatibility, upgradeText,
} from '../utils/encrypted'
import { zoneAttention, zoneHealth, zoneActivity, protocolChip, groupCertificates, filterRows } from '../utils/zoneview'

const props = defineProps({ z: { type: Object, required: true }, ui: { type: Object, required: true }, ctx: { type: Object, required: true }, mgmtCa: { type: Object, default: null } })
const emit = defineEmits(['edit', 'retry', 'revoke', 'edit-mgmt-server', 'edit-mgmt-zone', 'load-ca'])

const id = computed(() => props.z.zone.id)
const attention = computed(() => zoneAttention(props.z))
const health = computed(() => zoneHealth(props.z))
const activity = computed(() => zoneActivity(props.z))
const chips = computed(() => (props.z.protocols || []).map(protocolChip))
const certGroups = computed(() => groupCertificates(props.z))
const TABS = [['overview', 'Overview'], ['backends', 'DNS backends'], ['directors', 'Directors'], ['certificates', 'Certificates'], ['operations', 'Provisioning'], ['management', 'Management']]
const GLYPH = { critical: '■', warning: '▲', unknown: '?', info: 'i', ok: '✓' }
const chipText = (c) => ({ off: 'off', verified: 'verified', outage: 'no VIP owner', degraded: 'degraded', provisioning: 'provisioning', configuring: 'provisioning', pending: 'waiting', blocked: 'blocked', failed: 'failed', error: 'failed' }[c.state] || c.state)
const attnText = (a) => (a.raw ? a.raw : a.failure ? `${PROTOCOL_LABEL[a.protocol]}: ${t(a.failure.title)}` : a.protocol ? `${PROTOCOL_LABEL[a.protocol]}: ${t(a.short)}` : t(a.short))
const zClocks = computed(() => clocks(props.z.observation, props.ctx.refreshedAt, props.ctx.nowMs))
const ageOf = (sec) => { const a = ageText(sec); return a ? t(a.key, { n: a.n }) : null }
const hostObs = (name) => (props.z.observation?.hosts || []).find((h) => h.name === name)

const stageLabel = (s) => ({ activation: t('Authorization applied'), certificates: t('Certificates valid'), backends: t('Backend listeners applied'), readiness: t('Backends ready'), directors: t('Directors serving') }[s])
const stageState = (status, name) => status.stages.find((s) => s.name === name)?.state || 'pending'
const stageClass = (s) => ({ done: 'synced', pending: 'provisioning', blocked: 'offline', failed: 'error' }[s] || 'unknown')
const GLYPH_STAGE = { done: '✓', pending: '…', blocked: '■', failed: '✕' }
const detailActive = (p) => !!(p.status?.desired || (p.status?.failures || []).length)
const heldFailures = (p) => (p.status?.failures || []).filter((f) => f.held && f.retryable !== false)
const keyOf = (p) => p.protocol
const authFor = (p) => (props.ctx.authorization || []).find((a) => a.protocol === p.protocol)
const currentStage = (p) => {
  const v = stageView(p.status.stages, p.status.progress).find((s) => s.role === 'current' || s.role === 'blocked')
  return v ? t(STAGE_LABEL[v.name]) : null
}
const dohOn = computed(() => !!(props.z.protocols || []).find((p) => p.protocol === 'doh')?.enabled)

const attnOf = (row, kind) => {
  if (row.online === false) return true
  if (kind === 'backend') return !row.tls_listeners && (props.z.protocols || []).some((p) => p.enabled && p.protocol !== 'doh') || !!row.adguard_message || !!(row.gateway && row.gateway.ready === false && dohOn.value)
  return row.eligible === false || row.eligible == null || !!(hostObs(row.name)?.stale)
}
const backendRows = computed(() => filterRows(props.z.backends.map((b) => ({ ...b, _attention: attnOf(b, 'backend'), addresses: [b.ipv4_address, b.ipv6_address] })), { query: props.ui.bq, filter: props.ui.bf }))
const directorRows = computed(() => filterRows(props.z.directors.map((d) => ({ ...d, _attention: attnOf(d, 'director') })), { query: props.ui.dq, filter: props.ui.df }))
const toggleKey = (obj, k) => { obj[k] = !obj[k] }
const mgmtBadge = (st) => ({ ready: 'synced', failed: 'error', blocked: 'offline', pending: 'provisioning', unknown: 'unknown', off: 'unknown' }[st] || 'unknown')
const mgmtLabel = (st) => ({ ready: 'Ready', failed: 'Failed', blocked: 'Blocked', pending: 'Waiting for the agent', unknown: 'Not confirmed', off: 'Off' }[st] || st)
const identityLine = (i) => !i ? '' : i.state === 'none' ? t('No certificate installed') : `${t('Certificate')} ${i.state}${i.days_left != null ? ` · ${i.days_left} ${t('days left')}` : ''}${i.last_known_good ? ` · ${t('previous certificate kept')}` : ''}`
const coverage = (i) => (i && i.coverage) || []
const mg = computed(() => props.z.management || { enabled: false, state: 'off', endpoints: [], directors: [], trusted: [], notes: [] })
</script>

<template>
  <section class="card zone" :data-testid="`zone-${id}`" :aria-label="z.zone.name">
    <div class="zone-head">
      <button class="zone-toggle" :aria-expanded="ui.open" :aria-controls="`zone-body-${id}`" :data-testid="`zone-toggle-${id}`" @click="ui.open = !ui.open">
        <span aria-hidden="true">{{ ui.open ? '▾' : '▸' }}</span>
        <h2>{{ z.zone.name }}</h2>
      </button>
      <span class="badge" :class="z.zone.ipv4_ready ? 'synced' : 'offline'">IPv4 {{ z.zone.vip || t('no VIP') }}</span>
      <span class="badge" :class="z.zone.ipv6_ready ? 'synced' : 'offline'">IPv6 {{ z.zone.vip6 || t('no VIP') }}</span>
      <span class="chips" :data-testid="`chips-${id}`">
        <span v-for="c in chips" :key="c.protocol" class="chip" :class="c.state === 'off' ? 'off' : c.state === 'verified' ? 'on' : ['outage', 'failed', 'error', 'blocked'].includes(c.state) ? 'critical' : 'warning'" :data-testid="`chip-${id}-${c.protocol}`">{{ PROTOCOL_LABEL[c.protocol] }} {{ t(chipText(c)) }}</span>
      </span>
      <span class="muted counts">{{ t('{d} director(s) · {b} backend(s)', { d: z.directors.length, b: z.backends.length }) }}</span>
      <span class="chip" :class="health.level === 'ok' ? 'on' : health.level === 'info' ? 'unknown' : health.level" :data-testid="`health-${id}`"><span aria-hidden="true">{{ GLYPH[health.level] }}</span> {{ t(health.label) }}</span>
      <span v-if="activity.withdrawing" class="chip warning">{{ t('Withdrawal in progress') }}</span>
      <span v-else-if="activity.provisioning" class="chip warning" :data-testid="`activity-${id}`">{{ t('Provisioning') }}</span>
    </div>
    <ul v-if="attention.length" class="attn" :data-testid="`attn-${id}`" :aria-label="t('Needs attention')">
      <li v-for="a in attention" :key="a.key" class="chip" :class="a.level"><span aria-hidden="true">{{ GLYPH[a.level] }}</span><span class="sr-only">{{ a.level }}:</span> {{ attnText(a) }}</li>
    </ul>

    <div v-if="ui.open" :id="`zone-body-${id}`" class="zone-body">
      <div class="tabs" role="tablist" :aria-label="t('Zone sections')">
        <button v-for="[k, label] in TABS" :id="`tab-${id}-${k}`" :key="k" class="tab" :class="{ active: ui.tab === k }" role="tab" :aria-selected="ui.tab === k" :aria-controls="`panel-${id}-${k}`" :tabindex="ui.tab === k ? 0 : -1" :data-testid="`tab-${id}-${k}`" @click="ui.tab = k">
          {{ t(label) }}<span v-if="k === 'backends'" class="tab-n">{{ z.backends.length }}</span><span v-if="k === 'directors'" class="tab-n">{{ z.directors.length }}</span>
        </button>
      </div>

      <!-- Overview -->
      <div v-if="ui.tab === 'overview'" :id="`panel-${id}-overview`" role="tabpanel" :aria-labelledby="`tab-${id}-overview`" class="panel">
        <div v-if="planeRisk(z.plain_dns) === 'critical'" class="alert alert-error" data-testid="plain-dns-outage">
          <template v-if="z.plain_dns.plain_dns_outage">{{ t('Plain DNS is down for this zone: no director is a confirmed eligible owner of the VIPs. To restore it, turn off the encrypted protocol (uncheck Enabled and save); that removes the encrypted services from the directors without any manual change.') }}</template>
          <template v-else>{{ t('Plain DNS is down for this zone: every director is ineligible. The eligibility check is fail-closed on purpose, so it stays down until a check passes.') }}</template>
        </div>
        <div v-else-if="planeRisk(z.plain_dns) === 'unknown'" class="alert alert-warning" data-testid="plain-dns-unknown">
          {{ t('The VIP owner cannot be confirmed from fresh observations, so plain DNS may be unavailable. Directors that have not reported recently are shown as unknown, never as healthy.') }}
        </div>
        <div v-else-if="planeRisk(z.plain_dns) === 'warning'" class="alert alert-warning">
          {{ t('Some directors are ineligible ({names}). Plain DNS is served by the others.', { names: z.plain_dns.ineligible.join(', ') }) }}
        </div>
        <div v-for="c in z.conflicts" :key="c" class="alert alert-error">{{ c }}</div>

        <div v-if="z.availability" class="hint avail" :data-testid="`availability-${id}`">
          <strong>{{ t('Client reachability (runtime evidence)') }}</strong>:
          <span class="badge" :class="availabilityBadge(z.availability).cls">{{ t(availabilityBadge(z.availability).label) }}</span>
          <span class="badge" :class="familyBadge(z.availability, 'ipv4').cls">IPv4 {{ t(familyBadge(z.availability, 'ipv4').label) }}</span>
          <span class="badge" :class="familyBadge(z.availability, 'ipv6').cls">IPv6 {{ t(familyBadge(z.availability, 'ipv6').label) }}</span>
          <div v-for="n in z.availability.notes" :key="n" class="bad hint">{{ n }}</div>
          <div class="muted">{{ t('No end-to-end client query has been performed. This is what the directors report: eligibility from a separate verification process, VRRP state and VIP ownership.') }}</div>
        </div>

        <div class="hint clocks" :data-testid="`clocks-${id}`">
          <span>{{ t('Page refreshed') }}: <strong>{{ ageOf(zClocks.page) ?? '—' }}</strong></span>
          <span>{{ t('Manager collected from the agents') }}: <strong>{{ ageOf(zClocks.collected) ?? '—' }}</strong></span>
          <span>{{ t('Agent runtime observed (oldest director)') }}: <strong :class="zClocks.observed == null || zClocks.staleHosts.length ? 'tone-amber' : ''">{{ ageOf(zClocks.observed) ?? t('not reported') }}</strong></span>
          <span v-if="zClocks.staleHosts.length" class="tone-amber">{{ t('Stale, treated as unknown: {names}', { names: zClocks.staleHosts.join(', ') }) }}</span>
        </div>

        <div class="table-wrap">
          <table>
            <thead><tr><th>{{ t('Protocol') }}</th><th>{{ t('State') }}</th><th>{{ t('Environment') }}</th><th>{{ t('Hostname') }}</th><th>{{ t('Port') }}</th><th>{{ t('Authorization') }}</th><th>{{ t('Certificate alerts') }}</th><th>{{ t('Progress') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="p in z.protocols" :key="p.protocol" :data-testid="`row-${id}-${p.protocol}`">
                <td><strong>{{ PROTOCOL_LABEL[p.protocol] }}</strong></td>
                <td class="statecell">
                  <span class="badge" :class="stateBadge(effectiveState(p.status)).cls" :data-testid="`state-${id}-${p.protocol}`"><span class="dot"></span>{{ t(stateBadge(effectiveState(p.status)).label) }}</span>
                  <div v-if="p.enabled && !p.status.verified" class="hint">{{ t(convergence(p.status)) }}</div>
                  <div v-for="b in (p.status.blockers || []).slice(0, 1)" :key="b" class="hint bad clamp" :title="b">{{ b }}</div>
                  <div v-if="(p.status.blockers || []).length > 1" class="hint">{{ t('+{n} more in the provisioning detail', { n: p.status.blockers.length - 1 }) }}</div>
                </td>
                <td>{{ t(p.environment || 'production') }}</td>
                <td class="mono">{{ p.service_hostname || '—' }}</td>
                <td class="mono">{{ p.port }}</td>
                <td>
                  <template v-if="authFor(p)"><span class="badge" :class="authBadge(authFor(p)).cls" :data-testid="`rowauth-${id}-${p.protocol}`">{{ t(authBadge(authFor(p)).label) }}</span></template>
                </td>
                <td>{{ t('{w} / {c} days', { w: p.cert_warn_days, c: p.cert_critical_days }) }}</td>
                <td>
                  <template v-if="p.enabled && p.status.verified && !(p.status.failures || []).length"><span class="badge synced" :data-testid="`complete-${id}-${p.protocol}`">{{ t('Complete') }}</span> <span class="muted">{{ t('{done} of {total} stages complete — {percent}%', progressText(p.status.progress)) }}</span></template>
                  <template v-else-if="p.enabled">
                    <span class="muted" :data-testid="`now-${id}-${p.protocol}`">{{ currentStage(p) ? t('Now: {stage}', { stage: currentStage(p) }) : '' }}</span>
                    <div class="stagepips" :aria-label="t('Stages')"><span v-for="s in STAGES" :key="s" class="pip" :class="stageClass(stageState(p.status, s))" :title="`${stageLabel(s)}: ${stageState(p.status, s)}`"><span aria-hidden="true">{{ GLYPH_STAGE[stageState(p.status, s)] || '…' }}</span><span class="sr-only">{{ stageLabel(s) }}: {{ stageState(p.status, s) }}</span></span></div>
                  </template>
                  <span v-else class="muted">—</span>
                </td>
                <td class="row-actions">
                  <button v-if="ctx.canConfigure" class="btn btn-sm" data-testid="settings" @click="emit('edit', z, p)">{{ t('Settings') }}</button>
                  <button v-if="ctx.isAdmin && authFor(p) && authFor(p).authorized" class="btn btn-sm btn-danger" :disabled="!!ctx.busy" :data-testid="`rowrevoke-${id}-${p.protocol}`" @click="emit('revoke', p.protocol)">{{ t('Revoke') }}</button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div v-for="p in z.protocols.filter(detailActive)" :key="'d' + p.protocol" class="op-detail" :data-testid="`detail-${id}-${p.protocol}`">
          <button class="btn btn-sm" :aria-expanded="!!ui.detail[keyOf(p)]" :data-testid="`detail-toggle-${id}-${p.protocol}`" @click="toggleKey(ui.detail, keyOf(p))">
            {{ ui.detail[keyOf(p)] ? '▾' : '▸' }} {{ t('Provisioning detail') }}: {{ PROTOCOL_LABEL[p.protocol] }}
          </button>
          <span class="muted" style="margin-left:8px" :data-testid="`progress-${id}-${p.protocol}`">{{ t('{done} of {total} stages complete — {percent}%', progressText(p.status.progress)) }}</span>
          <div v-if="ui.detail[keyOf(p)]" class="detail-body">
            <ol class="stages">
              <li v-for="s in stageView(p.status.stages, p.status.progress)" :key="s.name" :class="s.role" :data-testid="`stage-${id}-${p.protocol}-${s.name}`">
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
            <div v-if="heldFailures(p).length && ctx.canConfigure" style="margin:8px 0">
              <button class="btn btn-sm btn-primary" :disabled="!!ctx.busy" :data-testid="`retry-${id}-${p.protocol}`" @click="emit('retry', z, p)">{{ t('Retry now') }}</button>
              <span class="hint" style="margin-left:8px">{{ t('Makes one attempt on the servers that hold a failure. It changes no setting.') }}</span>
            </div>
            <div class="hint">
              {{ t('Desired') }}: <strong>{{ p.status.desired ? t('on') : t('off') }}</strong> ·
              {{ t('Authorization') }}: <strong>{{ t((authFor(p) || {}).state === 'active' ? 'active' : 'not active') }}</strong> ·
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
      </div>

      <!-- DNS backends -->
      <div v-else-if="ui.tab === 'backends'" :id="`panel-${id}-backends`" role="tabpanel" :aria-labelledby="`tab-${id}-backends`" class="panel">
        <HealthIdentity v-if="(z.protocols || []).some((p) => p.protocol === 'doh' && p.enabled)" :backends="z.backends" :can-configure="ctx.canConfigure" :zone-id="id" />
        <div class="toolbar">
          <input v-model="ui.bq" type="search" class="search" :placeholder="t('Search backends')" :aria-label="t('Search backends')" :data-testid="`bsearch-${id}`" />
          <select v-model="ui.bf" :aria-label="t('Filter backends')" :data-testid="`bfilter-${id}`"><option value="all">{{ t('All') }}</option><option value="attention">{{ t('Needs attention') }}</option><option value="offline">{{ t('Offline') }}</option></select>
          <span class="muted" :data-testid="`bcount-${id}`">{{ t('{n} of {m}', { n: backendRows.length, m: z.backends.length }) }}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>{{ t('Backend') }}</th><th>{{ t('Addresses') }}</th><th>{{ t('Health') }}</th><th>{{ t('Listeners') }}</th><th>{{ t('DoH gateway') }}</th><th>{{ t('Agent') }}</th><th>{{ t('Management') }}</th><th></th></tr></thead>
            <tbody>
              <template v-for="b in backendRows" :key="b.name">
                <tr :data-testid="`backend-${b.name}`">
                  <td><strong>{{ b.name }}</strong><span v-if="!b.enabled" class="badge offline" style="margin-left:6px">{{ t('disabled') }}</span></td>
                  <td class="mono addr"><div>{{ b.ipv4_address || '—' }}</div><div>{{ b.ipv6_address || '—' }}</div></td>
                  <td><span class="badge" :class="b.online ? 'online' : 'offline'">{{ b.state || (b.online ? t('online') : t('offline')) }}</span></td>
                  <td><span class="badge" :class="b.tls_listeners ? 'synced' : 'offline'">{{ b.tls_listeners ? t('applied') : t('not applied') }}</span></td>
                  <td>
                    <template v-if="!dohOn"><span class="badge offline">{{ t('Off') }}</span><div class="hint">{{ t('DoH is not enabled for this zone.') }}</div></template>
                    <template v-else-if="b.gateway"><span class="badge" :class="b.gateway.ready ? 'synced' : 'error'">{{ b.gateway.ready ? t('ready') : (b.gateway.state || t('not ready')) }}</span><div v-for="r in b.gateway.reasons || []" :key="r" class="hint bad">{{ r }}</div></template>
                    <span v-else class="muted">—</span>
                  </td>
                  <td>
                    <span class="badge" :class="compatibility(b).cls">{{ t(compatibility(b).label) }}</span>
                    <div class="muted mono">{{ b.version || '—' }}</div>
                    <div v-if="upgradeText(b.upgrade)" class="hint">{{ t(upgradeText(b.upgrade)) }}</div>
                  </td>
                  <td :data-testid="`bmgmt-${b.name}`">
                    <template v-if="b.management && b.management.enabled">
                      <span class="badge" :class="mgmtBadge(b.management.state)">{{ t(mgmtLabel(b.management.state)) }}</span>
                      <div v-for="e in b.management.endpoints" :key="e.url" class="hint mono">
                        <a v-if="e.listening" :href="e.url" target="_blank" rel="noopener noreferrer" :data-testid="`open-${b.name}-${e.family}`">{{ t('Open AdGuard Home') }}</a>
                        <span v-else class="muted" :title="b.management.reason || ''">{{ t('Open AdGuard Home') }}</span>
                        · IPv{{ e.family }} <span>{{ e.url }}</span>
                      </div>
                      <div v-if="b.management.reason" class="hint bad">{{ b.management.reason }}</div>
                    </template>
                    <span v-else class="muted">{{ t('Not exposed') }}</span>
                  </td>
                  <td class="row-actions"><button class="btn btn-sm" :aria-expanded="!!ui.diag['b:' + b.name]" :data-testid="`bdiag-${b.name}`" @click="toggleKey(ui.diag, 'b:' + b.name)">{{ t('Diagnostics') }}</button></td>
                </tr>
                <tr v-if="ui.diag['b:' + b.name]" class="diag" :data-testid="`bdiag-body-${b.name}`">
                  <td colspan="8">
                    <div class="hint">{{ t('Protocol readiness') }}: DoT/DoQ {{ t('listeners') }} <strong>{{ b.tls_listeners ? t('applied') : t('not applied') }}</strong> · DoH {{ t('backend policy') }} <strong>{{ b.doh_backend ? t('applied') : t('not applied') }}</strong></div>
                    <div class="hint">{{ t('AdGuard Home state') }}: <strong>{{ b.state || '—' }}</strong> · {{ t('Agent') }} {{ b.agent || '—' }} · {{ t('Manager collected from the agents') }}: {{ ageOf(hostObs(b.name) && hostObs(b.name).collected_at ? Math.max(0, Math.round((ctx.nowMs - Date.parse(hostObs(b.name).collected_at)) / 1000)) : null) ?? '—' }}</div>
                    <div v-if="b.adguard_message" class="hint bad">{{ b.adguard_message }}</div>
                    <div v-if="b.gateway_message" class="hint bad">{{ b.gateway_message }}</div>
                  </td>
                </tr>
              </template>
              <tr v-if="!backendRows.length"><td colspan="8" class="muted">{{ t('No backends match.') }}</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Directors -->
      <div v-else-if="ui.tab === 'directors'" :id="`panel-${id}-directors`" role="tabpanel" :aria-labelledby="`tab-${id}-directors`" class="panel">
        <div class="toolbar">
          <input v-model="ui.dq" type="search" class="search" :placeholder="t('Search directors')" :aria-label="t('Search directors')" :data-testid="`dsearch-${id}`" />
          <select v-model="ui.df" :aria-label="t('Filter directors')" :data-testid="`dfilter-${id}`"><option value="all">{{ t('All') }}</option><option value="attention">{{ t('Needs attention') }}</option><option value="offline">{{ t('Offline') }}</option></select>
          <span class="muted" :data-testid="`dcount-${id}`">{{ t('{n} of {m}', { n: directorRows.length, m: z.directors.length }) }}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>{{ t('Director') }}</th><th>{{ t('Reachable') }}</th><th>{{ t('Capable') }}</th><th>{{ t('Eligible (standalone check)') }}</th><th>{{ t('VRRP state') }}</th><th>IPv4 VIP</th><th>IPv6 VIP</th><th>{{ t('Kernel services') }}</th><th>{{ t('Runtime evidence') }}</th><th>{{ t('Agent') }}</th></tr></thead>
            <tbody>
              <tr v-for="d in directorRows" :key="d.name" :data-testid="`director-${d.name}`">
                <td><strong>{{ d.name }}</strong><div class="muted">{{ d.agent }}</div></td>
                <td><span class="badge" :class="d.online ? 'online' : 'offline'">{{ d.online ? t('online') : t('offline') }}</span></td>
                <td><span v-for="p in PROTOCOLS" :key="p" class="badge" :class="d.supports_encrypted[p] ? 'synced' : 'offline'" style="margin-right:4px">{{ PROTOCOL_LABEL[p] }} {{ d.supports_encrypted[p] ? t('capable') : t('no') }}</span></td>
                <td><span v-if="d.eligible === null || d.eligible === undefined" class="badge unknown">{{ t('unknown') }}</span><span v-else class="badge" :class="d.eligible ? 'synced' : 'error'">{{ d.eligible ? t('eligible') : t('not eligible') }}</span>
                  <div v-if="d.runtime && d.runtime.eligibility_reason" class="hint bad">{{ d.runtime.eligibility_reason }}</div></td>
                <td><span class="badge" :class="roleBadge(d.runtime).cls">{{ roleBadge(d.runtime).label }}</span>
                  <div v-if="d.runtime && d.runtime.vrrp_state_source" class="hint">{{ t('derived, not read from keepalived') }}</div></td>
                <td><span class="badge" :class="vipText(d.runtime, 'ipv4').cls">{{ t(vipText(d.runtime, 'ipv4').label) }}</span></td>
                <td><span class="badge" :class="vipText(d.runtime, 'ipv6').cls">{{ t(vipText(d.runtime, 'ipv6').label) }}</span></td>
                <td><span v-if="d.kernel_services_verified === null || d.kernel_services_verified === undefined" class="muted">—</span><span v-else class="badge" :class="d.kernel_services_verified ? 'synced' : 'error'">{{ d.kernel_services_verified ? t('programmed') : t('not programmed') }}</span></td>
                <td :data-testid="`fresh-${d.name}`">
                  <span v-if="hostObs(d.name) && hostObs(d.name).observation_age_seconds != null && !hostObs(d.name).stale" class="badge synced">{{ ageOf(hostObs(d.name).observation_age_seconds) }}</span>
                  <span v-else-if="hostObs(d.name) && hostObs(d.name).observation_age_seconds != null" class="badge drift">{{ t('stale') }}: {{ ageOf(hostObs(d.name).observation_age_seconds) }}</span>
                  <span v-else class="badge unknown">{{ t('not reported') }}</span>
                </td>
                <td>
                  <span class="badge" :class="compatibility(d).cls">{{ t(compatibility(d).label) }}</span>
                  <div class="muted mono">{{ d.version || '—' }}<span v-if="d.build_commit"> · {{ d.build_commit.slice(0, 8) }}</span></div>
                  <div v-if="upgradeText(d.upgrade)" class="hint">{{ t(upgradeText(d.upgrade)) }}</div>
                </td>
              </tr>
              <tr v-if="!directorRows.length"><td colspan="10" class="muted">{{ t('No directors match.') }}</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Certificates, grouped -->
      <div v-else-if="ui.tab === 'certificates'" :id="`panel-${id}-certificates`" role="tabpanel" :aria-labelledby="`tab-${id}-certificates`" class="panel">
        <p class="hint">{{ t('A certificate shared by several protocols is one row. The row shows the worst result of its protocols, and each protocol keeps its own result below it.') }}</p>
        <div class="table-wrap">
          <table>
            <thead><tr><th>{{ t('Backend') }}</th><th>{{ t('Protocols') }}</th><th>{{ t('Certificate status') }}</th><th>{{ t('Remaining validity') }}</th><th>{{ t('Active fingerprint') }}</th><th></th></tr></thead>
            <tbody>
              <template v-for="g in certGroups" :key="g.key">
                <tr :data-testid="`cert-${id}-${g.backend}`">
                  <td><strong>{{ g.backend }}</strong><div v-if="g.mismatch" class="hint bad" :data-testid="`cert-mismatch-${g.backend}`">{{ t('Different certificates are in use for different protocols on this backend.') }}</div></td>
                  <td>{{ g.protocols.map((x) => PROTOCOL_LABEL[x.protocol]).join(', ') }}</td>
                  <td><span class="badge" :class="certBadge(g.worst).cls">{{ t(certBadge(g.worst).label) }}</span><span v-if="g.mixed" class="hint bad"> {{ t('protocols differ — see details') }}</span></td>
                  <td>{{ g.days ?? '—' }}<span v-if="g.days != null"> {{ t('days') }}</span></td>
                  <td class="mono">{{ g.fingerprint || '—' }}</td>
                  <td class="row-actions"><button class="btn btn-sm" :aria-expanded="!!ui.diag['c:' + g.key]" :data-testid="`cdiag-${id}-${g.backend}`" @click="toggleKey(ui.diag, 'c:' + g.key)">{{ t('Details') }}</button></td>
                </tr>
                <tr v-if="ui.diag['c:' + g.key] || g.mixed || g.worst !== 'ok'" class="diag">
                  <td colspan="6">
                    <div v-for="x in g.protocols" :key="x.protocol" class="cert-proto" :data-testid="`cert-${id}-${g.backend}-${x.protocol}`">
                      <strong>{{ PROTOCOL_LABEL[x.protocol] }}</strong>
                      <span class="badge" :class="certBadge(x.class).cls">{{ t(certBadge(x.class).label) }}</span>
                      <span class="muted">{{ x.days != null ? t('{n} days left', { n: x.days }) : '—' }}</span>
                      <span v-if="x.lkg_retained" class="badge drift" :title="t('A renewal failed; the last known good certificate is still being served.')">{{ t('last known good kept') }}</span>
                      <div v-if="x.renewal_failure" class="hint bad">{{ x.renewal_failure.reason || t('renewal failed') }}</div>
                      <div v-for="pr in x.problems" :key="pr" class="hint bad">{{ pr }}</div>
                    </div>
                  </td>
                </tr>
              </template>
              <tr v-if="!certGroups.length"><td colspan="6" class="muted">{{ t('No certificate has been reported for an enabled protocol yet.') }}</td></tr>
            </tbody>
          </table>
        </div>
      </div>


      <!-- Management access -->
      <div v-else-if="ui.tab === 'management'" :id="`panel-${id}-management`" role="tabpanel" :aria-labelledby="`tab-${id}-management`" class="panel" :data-testid="`mgmt-${id}`">
        <p class="hint">{{ t('AdGuard Home stays on the backend\'s loopback address. These settings add an access-controlled forwarder: it only answers the trusted networks you list, never uses a DNS port or the DoH listener, and is off until you turn it on.') }}</p>
        <h3 class="mh">{{ t('Through the VIP') }}</h3>
        <div class="mbox" :data-testid="`mgmt-vip-${id}`">
          <div class="mrow">
            <span class="badge" :class="mgmtBadge(mg.state)" :data-testid="`mgmt-vip-state-${id}`">{{ t(mgmtLabel(mg.state)) }}</span>
            <span v-if="mg.enabled && mg.target" :data-testid="`mgmt-vip-target-${id}`">{{ t('Targets backend') }} <strong>{{ mg.target.name }}</strong> <span class="muted">({{ mg.target.why }})</span></span>
            <span v-else-if="!mg.enabled" class="muted">{{ t('Not exposed through the VIP') }}</span>
            <span class="spacer"></span>
            <button v-if="ctx.canConfigure" class="btn btn-sm" :data-testid="`mgmt-edit-vip-${id}`" @click="emit('edit-mgmt-zone', z)">{{ t('Settings') }}</button>
          </div>
          <div v-if="mg.reason" class="hint bad" :data-testid="`mgmt-vip-reason-${id}`">{{ mg.reason }}</div>
          <div v-if="mg.enabled">
            <div v-for="e in mg.endpoints" :key="e.url" class="mrow">
              <span class="mono" :data-testid="`mgmt-vip-url-${id}-${e.family}`">{{ e.url }}</span><span class="muted" :data-testid="`mgmt-vip-scheme-${id}-${e.family}`">IPv{{ e.family }} · {{ e.url.startsWith('https') ? 'HTTPS' : 'HTTP' }}</span>
              <a v-if="mg.state === 'ready'" class="btn btn-sm" :href="e.url" target="_blank" rel="noopener noreferrer" :data-testid="`mgmt-open-${id}-${e.family}`">{{ t('Open AdGuard Home') }}</a>
              <span v-else class="muted" :title="mg.reason || ''">{{ t('Open AdGuard Home') }} — {{ t('available once ready') }}</span>
            </div>
            <div class="hint">{{ t('Trusted networks') }}: <span class="mono">{{ mg.trusted.join(', ') || '—' }}</span> · {{ t('Port') }} {{ mg.port }} · {{ t('internal backend port') }} {{ mg.hop_port }}<template v-if="mg.redirect_port"> · {{ t('HTTP redirect port') }} {{ mg.redirect_port }}</template></div>
            <div v-for="d in mg.directors" :key="d.name" class="dline" :data-testid="`mgmt-director-${id}-${d.name}`">
              <div class="hint">{{ d.name }}: <span class="badge" :class="mgmtBadge(d.state)">{{ t(mgmtLabel(d.state)) }}</span> <span v-if="d.reason" class="bad">{{ d.reason }}</span></div>
              <div v-if="d.identity" class="hint" :data-testid="`mgmt-identity-${id}-${d.name}`">{{ identityLine(d.identity) }}
                <span v-for="c in coverage(d.identity)" :key="c.address" class="badge" :class="c.covered ? 'synced' : 'error'" :title="c.address">IPv{{ c.family || (c.address.includes(':') ? 6 : 4) }} {{ c.covered ? t('named in the certificate') : t('not named') }}</span>
              </div>
              <div v-if="d.redirect && d.redirect.enabled" class="hint">{{ t('HTTP redirect') }}: <span v-for="r in d.redirect.listeners" :key="r.name" class="badge" :class="r.listening ? 'synced' : 'provisioning'">{{ r.name }}:{{ r.port }} {{ r.listening ? t('listening') : t('not confirmed') }}</span></div>
              <div v-if="d.agent_supports_https === false && mg.scheme === 'https'" class="hint bad">{{ t('This director\'s agent does not support managed HTTPS yet: update it.') }}</div>
            </div>
            <div class="hint" :data-testid="`mgmt-transport-${id}`">
              <strong>{{ t('Director to backend') }}:</strong>
              <template v-if="mg.transport && mg.transport.mode === 'mutual-tls'">
                <span class="badge" :class="mgmtBadge(mg.transport.state)">{{ mg.transport.authenticated ? t('Authenticated and encrypted') : t(mgmtLabel(mg.transport.state)) }}</span>
                <span v-if="mg.transport.reason" class="bad"> {{ mg.transport.reason }}</span>
                <span v-if="mg.transport.backend"> · {{ mg.transport.backend.name }}: {{ mg.transport.backend.requires_client_certificate ? t('requires a director certificate') : t('does not yet require a director certificate') }}<template v-if="mg.transport.backend.allowed_directors != null"> ({{ mg.transport.backend.allowed_directors }} {{ t('allowed') }})</template></span>
                <span v-if="mg.transport.backend && mg.transport.backend.agent_supports_hop === false" class="bad"> · {{ t('this backend\'s agent must be updated') }}</span>
              </template>
              <template v-else><span class="badge unknown">{{ t('Plain HTTP') }}</span> {{ t('Limited to the directors\' addresses; not authenticated or encrypted.') }}</template>
            </div>
            <ul class="hint notes"><li v-for="n in mg.notes" :key="n">{{ t(n) }}</li></ul>
            <div v-if="mg.scheme !== 'https'" class="hint">{{ t('The VIP serves plain HTTP: it is for trusted management networks only. Switch to HTTPS in Settings for an encrypted, certificate-checked connection.') }}</div>
          </div>
        </div>
        <h3 class="mh">{{ t('Management CA') }}</h3>
        <div class="mbox" :data-testid="`mgmt-ca-${id}`">
          <template v-if="mgmtCa">
            <div class="hint">{{ t('Fingerprint (SHA-256)') }}: <span class="mono" :data-testid="`mgmt-ca-fp-${id}`">{{ mgmtCa.fingerprint }}</span></div>
            <div class="hint">{{ t('Valid until') }} {{ mgmtCa.not_after.slice(0, 10) }}. {{ t('Only this public certificate is ever offered; its key never leaves the manager.') }}</div>
            <a class="btn btn-sm" href="/api/management/ca.crt" download :data-testid="`mgmt-ca-download-${id}`">{{ t('Download the CA certificate') }}</a>
          </template>
          <button v-else class="btn btn-sm" :data-testid="`mgmt-ca-show-${id}`" @click="emit('load-ca')">{{ t('Show the management CA') }}</button>
          <div class="hint">{{ t('A browser shows no warning only on computers where you chose to trust this CA. Nothing installs it for you. Compare the fingerprint above with the one on the computer, then install it yourself: Windows: double-click the file, Install Certificate, Local Machine, “Trusted Root Certification Authorities”. macOS: Keychain Access, import, set Always Trust. Linux: copy to /usr/local/share/ca-certificates/ and run update-ca-certificates. Firefox: Settings, Certificates, Import. Trust it only on computers that administer this deployment.') }}</div>
        </div>
        <h3 class="mh">{{ t('Directly on each backend') }}</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>{{ t('Backend') }}</th><th>{{ t('State') }}</th><th>{{ t('Endpoints') }}</th><th>{{ t('Trusted networks') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="b in z.backends" :key="b.name" :data-testid="`mgmt-backend-${b.name}`">
                <td><strong>{{ b.name }}</strong><div v-if="b.management && b.management.legacy_web_ui_published" class="hint">{{ t('The existing “publish the web UI” setting is also on and unchanged.') }}</div></td>
                <td><span class="badge" :class="mgmtBadge(b.management && b.management.state)" :data-testid="`mgmt-state-${b.name}`">{{ t(mgmtLabel(b.management ? b.management.state : 'off')) }}</span><div v-if="b.management && b.management.reason" class="hint bad">{{ b.management.reason }}</div></td>
                <td>
                  <div v-for="e in (b.management && b.management.endpoints) || []" :key="e.url" class="mrow">
                    <span class="mono" :data-testid="`mgmt-url-${b.name}-${e.family}`">{{ e.url }}</span><span class="muted">IPv{{ e.family }} · {{ e.url.startsWith('https') ? 'HTTPS' : 'HTTP' }}</span>
                    <a v-if="e.listening" class="btn btn-sm" :href="e.url" target="_blank" rel="noopener noreferrer" :data-testid="`mgmt-open-${b.name}-${e.family}`">{{ t('Open AdGuard Home') }}</a>
                  </div>
                  <div v-if="b.management && b.management.enabled && b.management.identity" class="hint">{{ identityLine(b.management.identity) }}
                    <span v-for="c in coverage(b.management.identity)" :key="c.address" class="badge" :class="c.covered ? 'synced' : 'error'" :title="c.address">IPv{{ c.family || (c.address.includes(':') ? 6 : 4) }} {{ c.covered ? t('named in the certificate') : t('not named') }}</span></div>
                  <div v-if="b.management && b.management.redirect && b.management.redirect.enabled" class="hint">{{ t('HTTP redirect') }}: <span v-for="r in b.management.redirect.listeners" :key="r.name" class="badge" :class="r.listening ? 'synced' : 'provisioning'">{{ r.port }} {{ r.listening ? t('listening') : t('not confirmed') }}</span></div>
                  <span v-if="!b.management || !b.management.enabled" class="muted">{{ t('Not exposed') }}</span>
                </td>
                <td class="mono">{{ (b.management && b.management.trusted || []).join(', ') || '—' }}</td>
                <td class="row-actions"><button v-if="ctx.canConfigure" class="btn btn-sm" :data-testid="`mgmt-edit-server-${b.name}`" @click="emit('edit-mgmt-server', b)">{{ t('Settings') }}</button></td>
              </tr>
              <tr v-if="!z.backends.length"><td colspan="5" class="muted">{{ t('No backends in this zone.') }}</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Provisioning / operations -->
      <div v-else-if="ui.tab === 'operations'" :id="`panel-${id}-operations`" role="tabpanel" :aria-labelledby="`tab-${id}-operations`" class="panel">
        <div class="table-wrap">
          <table :data-testid="`matrix-${id}`">
            <caption class="sr-only">{{ t('Provisioning stages by protocol') }}</caption>
            <thead><tr><th>{{ t('Protocol') }}</th><th v-for="s in STAGES" :key="s">{{ stageLabel(s) }}</th><th>{{ t('Progress') }}</th></tr></thead>
            <tbody>
              <tr v-for="p in z.protocols.filter((x) => x.enabled)" :key="p.protocol">
                <td><strong>{{ PROTOCOL_LABEL[p.protocol] }}</strong></td>
                <td v-for="s in STAGES" :key="s"><span class="badge" :class="stageClass(stageState(p.status, s))">{{ GLYPH_STAGE[stageState(p.status, s)] || '…' }} {{ t({ done: 'done', pending: 'waiting', blocked: 'blocked', failed: 'failed' }[stageState(p.status, s)] || 'waiting') }}</span></td>
                <td>{{ t('{done} of {total} stages complete — {percent}%', progressText(p.status.progress)) }}</td>
              </tr>
              <tr v-if="!z.protocols.some((x) => x.enabled)"><td :colspan="STAGES.length + 2" class="muted">{{ t('No encrypted protocol is enabled for this zone.') }}</td></tr>
            </tbody>
          </table>
        </div>
        <div v-for="a in attention.filter((x) => x.failure)" :key="a.key" class="failure" :data-testid="`ops-failure-${id}-${a.protocol}`">
          <strong>{{ PROTOCOL_LABEL[a.protocol] }} — {{ failureHeading({ server: a.failure.server, title: t(a.failure.title) }) }}</strong>
          <div class="reason">{{ a.failure.reason }}</div>
        </div>
        <p class="hint">{{ t('Open a protocol\'s provisioning detail in the Overview tab for each stage, the servers involved and what to do.') }}</p>
      </div>
    </div>
  </section>
</template>

<style scoped>
.zone { margin-bottom: 12px; }
.zone-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; padding: 10px 14px; }
.zone-toggle { display: inline-flex; align-items: center; gap: 8px; background: none; border: 0; color: var(--text); cursor: pointer; padding: 2px 4px; font: inherit; }
.zone-toggle h2 { margin: 0; font-size: 16px; }
.zone-toggle:focus-visible, .tab:focus-visible { outline: 2px solid var(--blue); outline-offset: 2px; }
.chips { display: inline-flex; flex-wrap: wrap; gap: 6px; }
.counts { font-size: 13px; }
.attn { list-style: none; margin: 0; padding: 0 14px 10px; display: flex; flex-wrap: wrap; gap: 6px; }
.zone-body { border-top: 1px solid var(--border); }
.zone-body .tabs { margin: 0; padding: 8px 14px 0; }
.tab-n { margin-left: 6px; font-size: 11px; color: var(--text-muted); }
.panel { padding: 12px 14px 14px; }
.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 8px; }
.search { min-width: 200px; flex: 1 1 200px; max-width: 320px; }
.avail .badge { margin-left: 6px; }
.clocks { display: flex; flex-wrap: wrap; gap: 4px 18px; margin: 4px 0 12px; }
.op-detail { margin-top: 10px; }
.detail-body { margin-top: 8px; padding: 12px 14px; border: 1px solid var(--border); border-radius: var(--radius); }
.stages { list-style: none; margin: 0 0 10px; padding: 0; display: grid; gap: 8px; }
.stages li { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.stages li .hint { flex-basis: 100%; margin-left: 4px; overflow-wrap: anywhere; }
.failure { border-left: 3px solid var(--red); padding: 6px 10px; margin: 8px 0; }
.failure .reason { overflow-wrap: anywhere; }
.stagepips { display: flex; gap: 3px; margin-top: 3px; }
.pip { display: inline-flex; align-items: center; justify-content: center; width: 20px; height: 20px; border-radius: 5px; font-size: 11px; border: 1px solid var(--border); background: var(--hover); color: var(--text); }
.pip.synced { background: var(--green-light); color: var(--green-dark); }
.pip.error { background: var(--red-light); color: var(--red-text); }
.pip.offline { background: var(--amber-light); color: var(--amber-text); }
.addr div { white-space: nowrap; }
.diag td { background: var(--hover); }
.statecell { min-width: 190px; max-width: 280px; }
.clamp { display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; overflow-wrap: anywhere; }
.attn .chip { white-space: normal; text-align: left; max-width: 100%; }
.row-actions { white-space: nowrap; }
.mh { margin: 14px 0 6px; font-size: 14px; }
.dline { margin: 2px 0; }
.mbox { border: 1px solid var(--border); border-radius: var(--radius); padding: 10px 12px; }
.mrow { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 12px; margin: 3px 0; }
.mrow .spacer { flex: 1 1 auto; }
.notes { margin: 6px 0 6px 18px; padding: 0; }
.cert-proto { display: flex; flex-wrap: wrap; gap: 6px 10px; align-items: baseline; padding: 3px 0; }
@media (max-width: 720px) { .zone-head { padding: 8px 10px; } .panel { padding: 10px; } }
</style>
