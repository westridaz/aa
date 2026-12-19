<script setup>
// R6.3 C2: install a native Unbound on a FRESH, agent-managed DNS server. Everything here is optional and off by default.
// Nothing is sent to the host until an administrator approves a plan with concrete numbers; "Ready" is only ever the agent's
// own report, and the six facts (package, configuration, process, sockets, resolution, DNSSEC) are shown separately.
import { ref, computed, onMounted, onBeforeUnmount, watch } from 'vue'
import api from '../api'
import { fmtDateTime } from '../format'
import { useAuth } from '../stores/auth'
import { t } from '../i18n'
import { installPhase, installSteps, installFacts, INSTALL_HELP, shortHash, installGuidance } from '../utils/unbound'

const props = defineProps({
  serverId: { type: [Number, String], required: true },
  // the manager's reading of the latest discovery: an installation is offered only when nothing was found on the host
  discoveryState: { type: String, default: 'unknown' },
})
const emit = defineEmits(['changed', 'phase'])
const auth = useAuth()
const d = ref(null)
const error = ref('')
const busy = ref(false)
const form = ref({ threads: '', msg_cache_mib: '', rrset_cache_mib: '', ipv6: 'auto', port: '' })
let timer = null

async function load() {
  try { d.value = (await api.get(`/servers/${props.serverId}/unbound/install`)).data; error.value = '' } catch (e) { error.value = e?.response?.data?.detail || String(e.message || e) }
}
async function act(fn) {
  busy.value = true
  try { d.value = (await fn()).data; error.value = ''; emit('changed') } catch (e) { error.value = e?.response?.data?.detail || String(e.message || e) } finally { busy.value = false }
}
const num = (v) => (v === '' || v == null ? null : Number(v))
const request = () => act(() => api.put(`/servers/${props.serverId}/unbound/install`, {
  threads: num(form.value.threads), msg_cache_mib: num(form.value.msg_cache_mib), rrset_cache_mib: num(form.value.rrset_cache_mib),
  ipv6: form.value.ipv6, port: num(form.value.port),
}))
const approve = () => act(() => api.post(`/servers/${props.serverId}/unbound/install/approve`, { plan_hash: d.value.plan.plan_hash }))
const cancel = () => act(() => api.delete(`/servers/${props.serverId}/unbound/install`))
const retry = () => act(() => api.post(`/servers/${props.serverId}/unbound/install/retry`))

const working = computed(() => ['installing', 'retrying', 'not_verified'].includes(d.value?.phase) || (d.value?.phase === 'awaiting_approval' && !d.value?.plan))
function schedule() {
  clearTimeout(timer)
  timer = setTimeout(async () => { await load(); schedule() }, working.value ? 4000 : 30000)
}
onMounted(() => { load().then(schedule) })
onBeforeUnmount(() => clearTimeout(timer))
watch(() => props.serverId, load)

const isAdmin = computed(() => auth.isAdmin)
const phase = computed(() => d.value?.phase || 'off')
watch(phase, (p) => emit('phase', p), { immediate: true })
const pv = computed(() => { const p = installPhase(phase.value); return [t(p[0]), p[1]] })
const agentInstall = computed(() => d.value?.agent?.install || null)
const steps = computed(() => installSteps(agentInstall.value, phase.value))
const facts = computed(() => installFacts(d.value?.agent?.report))
const plan = computed(() => d.value?.plan || null)
const requested = computed(() => !!d.value?.enabled)
// A fresh-host install is offered only where discovery found nothing (or has not run yet); an existing Unbound is never touched.
const guidance = computed(() => installGuidance(props.discoveryState))
const offerable = computed(() => !requested.value && !d.value?.managed && !d.value?.refusal && guidance.value === 'offer')
const blockedByExisting = computed(() => !requested.value && !d.value?.managed && ['unavailable_adopted', 'unavailable_existing'].includes(guidance.value))
const started = computed(() => !!agentInstall.value && !['ready'].includes(phase.value))
const reason = computed(() => d.value?.reason || d.value?.agent?.message || '')
const STEP_TONE = { done: 'ok', current: 'neutral', failed: 'bad', waiting: 'neutral' }
const STEP_TEXT = { done: 'Done', current: 'In progress', failed: 'Stopped', waiting: 'Waiting' }
</script>

<template>
  <section v-if="d" class="ui-install" data-testid="ui-root" :aria-label="t('Install Unbound')">
    <div v-if="error" class="ui-alert bad" role="alert" data-testid="ui-error">{{ error }}</div>

    <!-- not requested: the default -->
    <div v-if="!requested && !d.managed" class="ui-card" data-testid="ui-offer">
      <h3>{{ t('Install Unbound on this host') }}</h3>
      <p class="hint" v-if="d.refusal" data-testid="ui-refusal">{{ t(d.refusal.text) }}</p>
      <p class="hint" v-else-if="guidance === 'unavailable_adopted'" data-testid="ui-existing">{{ t('Installation is not available: an Unbound is already installed on this host and you adopted it. Installing would replace your Unbound, so it is never offered here.') }}</p>
      <p class="hint" v-else-if="blockedByExisting" data-testid="ui-existing">{{ t('Installation is not available: an Unbound already exists on this host. It is never overwritten or adopted automatically.') }}</p>
      <template v-else-if="offerable">
        <p class="hint">{{ t('Installs the distribution packages and a loopback-only resolver on a fresh host. Off by default: nothing is changed until you approve a plan that shows the exact values.') }}</p>
        <ul class="ui-prereq" data-testid="ui-prereq">
          <li>{{ t('A fresh host: no Unbound package, binary, configuration or running process.') }}</li>
          <li>{{ t('Listens on 127.0.0.1 and ::1 only, port 5335. Never on port 53, never on another address.') }}</li>
          <li>{{ t('Packages come from the host\'s own authenticated repositories. Nothing else is upgraded, and AdGuard Home and the system resolver are left as they are.') }}</li>
          <li>{{ t('The agent must list the installation capability.') }}: <strong :class="d.capability.listed ? 'okc' : 'badc'" data-testid="ui-cap">{{ d.capability.listed ? t('Yes') : t('Not yet: update the agent') }}</strong></li>
        </ul>
        <fieldset class="ui-form" :disabled="busy || !isAdmin">
          <legend>{{ t('Initial settings (optional)') }}</legend>
          <label>{{ t('Worker threads') }}<input v-model="form.threads" type="number" min="1" max="16" placeholder="2" data-testid="ui-threads" /></label>
          <label>{{ t('Port') }}<input v-model="form.port" type="number" min="1024" max="65535" placeholder="5335" data-testid="ui-port" /></label>
          <label>{{ t('Message cache (MiB)') }}<input v-model="form.msg_cache_mib" type="number" min="8" :placeholder="t('from the host\'s memory')" data-testid="ui-msg" /></label>
          <label>{{ t('RRset cache (MiB)') }}<input v-model="form.rrset_cache_mib" type="number" min="8" :placeholder="t('from the host\'s memory')" data-testid="ui-rrset" /></label>
          <label>{{ t('IPv6 on ::1') }}
            <select v-model="form.ipv6" data-testid="ui-ipv6"><option value="auto">{{ t('Automatic') }}</option><option value="on">{{ t('On') }}</option><option value="off">{{ t('Off') }}</option></select>
          </label>
        </fieldset>
        <button v-if="isAdmin" class="btn btn-primary" :disabled="busy || !d.capability.listed" data-testid="ui-request" @click="request">{{ t('Review the plan') }}</button>
        <p v-else class="hint">{{ t('Only an administrator can request an installation.') }}</p>
      </template>
      <p class="hint" v-else data-testid="ui-unobserved">{{ t('Installation is available only after a successful discovery shows that this host has no Unbound. The last discovery did not give that answer.') }}</p>
    </div>

    <!-- requested or running or done -->
    <template v-else>
      <div class="ui-head">
        <h3>{{ t('Installation') }}</h3>
        <span :class="['pill', pv[1]]" data-testid="ui-phase">{{ pv[0] }}</span>
        <span class="muted" v-if="d.checked_at">{{ t('Checked {time}', { time: fmtDateTime(d.checked_at) }) }}</span>
      </div>
      <p class="hint" data-testid="ui-help">{{ t(INSTALL_HELP[phase] || '') }}</p>
      <div v-if="reason && phase !== 'ready'" :class="['ui-alert', phase === 'failed' ? 'bad' : 'warn']" data-testid="ui-reason">{{ reason }}</div>
      <div v-if="d.plan_error" class="ui-alert bad" data-testid="ui-plan-error">{{ d.plan_error }}</div>

      <!-- a finished installation is history: its plan, progress and verification stay available but collapsed -->
      <component :is="phase === 'ready' ? 'details' : 'div'" class="ui-hist" data-testid="ui-history" :data-collapsed="phase === 'ready' ? 'yes' : 'no'">
        <summary v-if="phase === 'ready'" class="ui-hist-sum" data-testid="ui-history-toggle">{{ t('Installation history: plan, progress and what was verified') }}</summary>
      <div v-if="plan" class="ui-card" data-testid="ui-plan">
        <h3>{{ t('Plan') }}</h3>
        <dl>
          <dt>{{ t('Listens on') }}</dt><dd class="mono">127.0.0.1{{ plan.settings.ipv6 === 'off' ? '' : ', ::1' }} · {{ t('port') }} {{ plan.settings.port }} · TCP + UDP</dd>
          <dt>{{ t('Worker threads') }}</dt><dd>{{ plan.settings.threads }}</dd>
          <dt>{{ t('Message cache') }}</dt><dd>{{ plan.settings.msg_cache_mib }} MiB</dd>
          <dt>{{ t('RRset cache') }}</dt><dd>{{ plan.settings.rrset_cache_mib }} MiB</dd>
          <dt>{{ t('IPv6 on ::1') }}</dt><dd>{{ plan.settings.ipv6 }}</dd>
          <dt v-if="d.platform">{{ t('Platform') }}</dt>
          <dd v-if="d.platform" data-testid="ui-platform">{{ d.platform.pretty || `${d.platform.id} ${d.platform.version}` }} · {{ d.platform.arch }}
            <span :class="['pill', d.platform.managed_install_supported ? 'ok' : 'bad']">{{ d.platform.managed_install_supported ? t('Qualified (real machine)') : t('Not qualified') }}</span></dd>
          <dt>{{ t('Host memory') }}</dt><dd>{{ plan.host.mem_mib }} MiB · {{ plan.host.cpus }} CPU</dd>
          <dt>{{ t('DNSSEC test names') }}</dt><dd class="mono">{{ plan.verify.signed }} ({{ t('must validate') }}) · {{ plan.verify.bogus }} ({{ t('must be rejected') }})</dd>
          <dt>{{ t('Plan fingerprint') }}</dt><dd class="mono" data-testid="ui-hash">{{ shortHash(plan.plan_hash) }}</dd>
        </dl>
        <p class="hint">{{ t('Always on: DNSSEC validation, prefetch, QNAME minimisation. Always off: query logging, DNS over TLS, automatic upstream changes, automatic updates. Your approval is bound to this exact plan.') }}</p>
        <div v-if="d.approval" class="hint" data-testid="ui-approved">{{ t('Approved by {who} on {time}', { who: d.approval.approved_by, time: fmtDateTime(d.approval.approved_at) }) }}</div>
      </div>

      <div v-if="d.approval || started" class="ui-card" data-testid="ui-progress">
        <h3>{{ t('Progress') }}</h3>
        <ol class="ui-steps">
          <li v-for="s in steps" :key="s.key" :data-testid="`ui-step-${s.key}`" :data-state="s.state">
            <span :class="['pill', STEP_TONE[s.state]]">{{ t(STEP_TEXT[s.state]) }}</span> {{ t(s.label) }}
          </li>
        </ol>
      </div>

      <div v-if="d.agent?.report" class="ui-card" data-testid="ui-facts-card">
        <h3>{{ t('What was verified') }}</h3>
        <p class="hint">{{ t('Each statement stands alone. Installing the package or starting the service does not make Unbound ready.') }}</p>
        <ul class="ui-checks" data-testid="ui-facts">
          <li v-for="f in facts" :key="f.key" :data-testid="`ui-fact-${f.key}`">
            <span :class="['pill', f.tone]">{{ t(f.text) }}</span>
            <div><strong>{{ t(f.label) }}</strong><div class="hint">{{ f.detail }}</div></div>
          </li>
        </ul>
        <p class="hint" v-if="d.agent.report.checked_at">{{ t('Last checked by the agent {time}', { time: fmtDateTime(d.agent.report.checked_at) }) }}</p>
      </div>

      </component>

      <div class="ui-actions" v-if="isAdmin">
        <button v-if="phase === 'awaiting_approval' && plan" class="btn btn-primary" :disabled="busy || d.platform?.managed_install_supported === false" data-testid="ui-approve" @click="approve">{{ t('Approve and install') }}</button>
        <button v-if="phase === 'approval_stale' && plan" class="btn btn-primary" :disabled="busy" data-testid="ui-approve" @click="approve">{{ t('Approve the new plan') }}</button>
        <button v-if="['failed', 'retrying', 'not_verified'].includes(phase)" class="btn" :disabled="busy" data-testid="ui-retry" @click="retry">{{ t('Retry now') }}</button>
        <button v-if="['awaiting_approval', 'approval_stale', 'awaiting_capability'].includes(phase) && !started" class="btn" :disabled="busy" data-testid="ui-cancel" @click="cancel">{{ t('Cancel the request') }}</button>
      </div>
    </template>
  </section>
</template>

<style scoped>
.ui-install { display: flex; flex-direction: column; gap: 12px; }
.ui-card { border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 16px; }
.ui-card h3, .ui-head h3 { font-size: 14px; margin: 0 0 6px; }
.ui-head { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.ui-head h3 { margin: 0; }
.ui-prereq { margin: 6px 0 10px; padding-left: 18px; font-size: 13.5px; }
.ui-prereq li { margin: 3px 0; }
.okc { color: var(--green-dark); }
.badc { color: var(--red); }
.ui-form { min-width: 0; border: 1px solid var(--border); border-radius: var(--radius); margin: 0 0 10px; padding: 8px 12px 12px; display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 190px), 1fr)); gap: 10px; }
.ui-form legend { font-size: 13px; padding: 0 6px; color: var(--text-muted); }
.ui-form label { display: flex; flex-direction: column; gap: 4px; font-size: 13px; }
.ui-steps { list-style: none; margin: 6px 0 0; padding: 0; display: grid; gap: 6px; font-size: 13.5px; }
.ui-checks { list-style: none; margin: 8px 0 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 280px), 1fr)); gap: 10px 16px; }
.ui-checks li { display: flex; gap: 10px; align-items: flex-start; }
.ui-checks .pill { flex: none; min-width: 86px; text-align: center; }
.ui-actions { display: flex; gap: 8px; flex-wrap: wrap; }
.ui-alert { border-radius: var(--radius); padding: 9px 13px; font-size: 13.5px; border: 1px solid var(--border); overflow-wrap: anywhere; }
.ui-alert.warn { background: var(--amber-bg, var(--hover)); color: var(--amber-text, inherit); }
.ui-alert.bad { background: var(--red-light); color: var(--red); }
dl { display: grid; grid-template-columns: minmax(130px, 34%) 1fr; gap: 5px 12px; margin: 6px 0; font-size: 13.5px; }
dt { color: var(--text-muted); }
dd { margin: 0; overflow-wrap: anywhere; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
.pill { display: inline-block; padding: 2px 9px; border-radius: 20px; font-size: 12px; font-weight: 600; background: var(--hover); color: var(--text-muted); white-space: nowrap; }
.pill.ok { background: var(--green-light); color: var(--green-dark); }
.pill.bad { background: var(--red-light); color: var(--red); }
.pill.warn { background: var(--amber-bg, var(--hover)); color: var(--amber-text, var(--text-muted)); }
.pill.neutral { background: var(--hover); color: var(--text); border: 1px solid var(--border); }
@media (max-width: 720px) { dl { grid-template-columns: 1fr; gap: 0; } dt { margin-top: 6px; } }
.ui-hist { display: flex; flex-direction: column; gap: 10px; }
.ui-hist-sum { cursor: pointer; font-size: 13.5px; padding: 4px 0; }
@media (max-width: 720px) { .ui-install { min-width: 0; overflow-wrap: anywhere; } .ui-install .pill { white-space: normal; } }
</style>
