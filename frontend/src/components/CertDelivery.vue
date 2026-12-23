<script setup>
// R6.4.3: how one certificate gets to its authorised hosts. First one host, then the others in groups; any failure pauses. The page reads
// the manager's record every few seconds and never talks to a host. No private key ever reaches it.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import api from '../api'
import { fmtDateTime } from '../format'
import { t } from '../i18n'
import {
  errorText, shortFp, expiryBadge, hostState, deliveryReason, rolloutState, rolloutReason, mirrorState, needsTakeover, checkLabel, checkResult,
} from '../utils/certificates'

const props = defineProps({ certId: { type: Number, required: true }, admin: Boolean })
const emit = defineEmits(['changed'])
const d = ref(null)
const error = ref('')
const busy = ref(false)
const form = ref({ canary: '', batch: 1 })
const open = ref(null)            // the host whose details are open
const takeover = ref('')
let timer = null

const rollout = computed(() => d.value?.rollout)
const active = computed(() => ['running', 'paused'].includes(rollout.value?.state))
const newer = computed(() => d.value && d.value.current_generation !== d.value.approved_generation)
const fmt = (v) => (v ? fmtDateTime(v, { seconds: false }) : '—')

async function load() {
  const { data } = await api.get(`/certificates/${props.certId}/delivery`)
  if (!d.value) {
    form.value.canary = data.canary_server_id || data.rollout?.canary_server_id || ''
    form.value.batch = data.batch_size
  }
  d.value = data
}
function schedule() {
  clearTimeout(timer)
  timer = setTimeout(async () => { try { await load() } catch { /* the next round tries again */ } schedule() }, active.value ? 3000 : 15000)
}
async function act(method, path, body) {
  error.value = ''
  busy.value = true
  try {
    d.value = (await api[method](`/certificates/${props.certId}${path}`, body || {})).data
    emit('changed')
    return true
  } catch (e) {
    const w = e?.response?.data?.detail
    error.value = (errorText(w) && t(errorText(w))) || t('That did not work. Nothing was changed.')
    return false
  } finally { busy.value = false; schedule() }
}
const start = () => act('post', '/rollout', { canary_server_id: Number(form.value.canary), batch_size: Number(form.value.batch) })
function cancel() {
  if (confirm(t('Cancel this distribution? Hosts that already have the new certificate go back to the approved one.'))) act('post', '/rollout/cancel')
}
const policy = (patch) => act('put', '/delivery-policy', patch)
const automatic = (on) => policy(on ? { canary_server_id: Number(form.value.canary) || null, batch_size: Number(form.value.batch), auto_rollout: true } : { auto_rollout: false })
function toggle(h) { open.value = open.value === h.assignment_id ? null : h.assignment_id; takeover.value = '' }
async function mirror(h, enabled) {
  if (await act('put', `/assignments/${h.assignment_id}/mirror`, { enabled, takeover_fingerprint: enabled ? takeover.value.trim().toLowerCase() : '' })) takeover.value = ''
}
onMounted(async () => { try { await load() } catch { error.value = t('Could not load the delivery status') } schedule() })
onBeforeUnmount(() => clearTimeout(timer))
</script>

<template>
  <section v-if="d" data-testid="delivery" style="margin-bottom:24px">
    <h3>{{ t('Distribution') }}</h3>
    <div v-if="error" class="alert alert-error" @click="error = ''">{{ error }}</div>
    <div v-if="d.paused" class="alert alert-error" data-testid="all-paused">
      {{ t('All deliveries of this certificate are stopped.') }}
      <button v-if="admin" class="btn btn-sm" :disabled="busy" @click="policy({ paused: false })">{{ t('Allow deliveries again') }}</button>
    </div>

    <p class="muted" data-testid="delivery-generations">
      {{ d.approved_generation ? t('Approved for all authorised hosts: generation {n}.', { n: d.approved_generation }) : t('No generation has been distributed yet.') }}
      <template v-if="newer && !active">{{ t('Generation {n} is waiting to be distributed.', { n: d.current_generation }) }}</template>
    </p>

    <div v-if="rollout" class="flex" style="gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px" data-testid="rollout">
      <span class="badge" :class="rolloutState(rollout.state)[0]" data-testid="rollout-state">{{ t(rolloutState(rollout.state)[1]) }}</span>
      <span>{{ rollout.kind === 'rollback' ? t('Return to generation {n}', { n: rollout.generation }) : t('Generation {n}', { n: rollout.generation }) }}:
        {{ t('{done} of {total} hosts', { done: rollout.hosts_done, total: rollout.hosts_total }) }}<template v-if="rollout.hosts_offline">, {{ t('{n} offline', { n: rollout.hosts_offline }) }}</template></span>
      <span v-if="rollout.state === 'running' && rollout.stage === 'canary'" class="muted">{{ t('Waiting for the first host: {name}', { name: rollout.canary }) }}</span>
      <template v-if="admin && active">
        <button v-if="rollout.state === 'running'" class="btn btn-sm" data-testid="rollout-pause" :disabled="busy" @click="act('post', '/rollout/pause')">{{ t('Pause') }}</button>
        <button v-else class="btn btn-sm btn-primary" data-testid="rollout-resume" :disabled="busy" @click="act('post', '/rollout/resume')">{{ t('Continue') }}</button>
        <button class="btn btn-sm btn-danger" data-testid="rollout-cancel" :disabled="busy" @click="cancel">{{ t('Cancel distribution') }}</button>
      </template>
      <div v-if="rollout.state === 'paused' && rolloutReason(rollout.reason)" style="flex-basis:100%" data-testid="rollout-reason">{{ t(rolloutReason(rollout.reason)) }}</div>
    </div>

    <div v-if="admin && d.hosts.length" class="flex" style="gap:12px;align-items:end;flex-wrap:wrap;margin-bottom:12px">
      <label>{{ t('First host') }}
        <select v-model="form.canary" data-testid="canary">
          <option value="">{{ t('Choose a host') }}</option>
          <option v-for="h in d.hosts" :key="h.server_id" :value="h.server_id">{{ h.server }}</option>
        </select>
      </label>
      <label>{{ t('Hosts at a time after that') }}<input v-model="form.batch" type="number" min="1" max="20" style="width:90px" data-testid="batch" /></label>
      <button class="btn btn-primary" data-testid="rollout-start" :disabled="busy || active || !form.canary" @click="start">{{ t('Distribute generation {n}', { n: d.current_generation }) }}</button>
      <label class="flex" style="gap:8px;align-items:center;flex-wrap:nowrap"><input type="checkbox" style="width:auto;flex:none" data-testid="auto" :checked="d.auto_rollout" :disabled="busy || (!d.auto_rollout && !form.canary)" @click.prevent="automatic(!d.auto_rollout)" /> {{ t('Distribute renewals automatically') }}</label>
      <button v-if="!d.paused" class="btn btn-sm" data-testid="stop-all" :disabled="busy" @click="policy({ paused: true })">{{ t('Stop all deliveries') }}</button>
    </div>

    <div v-if="d.hosts.length" style="overflow-x:auto"><table style="width:100%">
      <thead><tr><th>{{ t('Host') }}</th><th>{{ t('State') }}</th><th>{{ t('Generation') }}</th><th>{{ t('Expires on the host') }}</th><th></th></tr></thead>
      <tbody>
        <template v-for="h in d.hosts" :key="h.assignment_id">
          <tr data-testid="host-row">
            <td>{{ h.server }}</td>
            <td><span class="badge" :class="hostState(h.state)[0]" data-testid="host-state">{{ t(hostState(h.state)[1]) }}</span>
              <div v-if="h.reason" class="muted">{{ t(deliveryReason(h.reason)) }}</div>
              <div v-if="h.state === 'offline'" class="muted">{{ t('since {date}', { date: fmt(h.offline_since) }) }}</div></td>
            <td>{{ h.generation || '—' }}</td>
            <td>{{ fmt(h.held_not_after) }} <span v-if="h.held_expiry && h.held_expiry.state !== 'ok'" class="badge" :class="expiryBadge(h.held_expiry.state)[0]">{{ t(expiryBadge(h.held_expiry.state)[1]) }}</span></td>
            <td class="row-actions">
              <button v-if="admin && ['failed', 'host_newer', 'blocked', 'offline'].includes(h.state)" class="btn btn-sm" data-testid="host-retry" :disabled="busy" @click="act('post', `/assignments/${h.assignment_id}/retry`)">{{ t('Try again') }}</button>
              <button class="btn btn-sm" data-testid="host-details" :aria-expanded="open === h.assignment_id" @click="toggle(h)">{{ t('Details') }}</button>
            </td>
          </tr>
          <tr v-if="open === h.assignment_id"><td colspan="5" data-testid="host-detail" style="white-space:normal">
            <template v-if="h.report">
              <ul v-if="h.report.checks?.length"><li v-for="(c, i) in h.report.checks" :key="i">{{ checkLabel(c) }}: {{ t(checkResult(c.result)) }}</li></ul>
              <p v-else class="muted">{{ t('No encrypted service on this host uses the certificate, so there was nothing to verify.') }}</p>
              <p v-if="h.report.phase === 'rolled_back'">{{ h.report.rollback_proven ? t('The previous certificate is back, and this was checked.') : t('The previous certificate was put back, but this could not be confirmed. Check this host now.') }}</p>
            </template>
            <p v-else class="muted">{{ t('This host has not answered yet.') }}</p>

            <strong>{{ t('Copy in the AdGuard Home folder') }}</strong>
            <p class="muted">{{ t('Only needed when a program reads the certificate from /etc/adguardhome/certs. Turn it on after the existing certificate synchronisation no longer writes to this host.') }}</p>
            <p data-testid="mirror-state">{{ t(mirrorState(h.report?.mirror?.state)) }}<template v-if="h.report?.mirror?.existing_leaf_fingerprint">; {{ t('files there now') }}: <span class="mono" style="word-break:break-all">{{ h.report.mirror.existing_leaf_fingerprint }}</span></template></p>
            <div v-if="admin" class="flex" style="gap:8px;flex-wrap:wrap;align-items:center">
              <template v-if="needsTakeover(h.report?.mirror) && h.mirror_enabled">
                <input v-model="takeover" data-testid="takeover" autocomplete="off" style="flex:1;min-width:220px" :aria-label="t('Type the fingerprint of the files there now to replace them')" :placeholder="t('Type the fingerprint of the files there now to replace them')" />
                <button class="btn btn-sm btn-danger" data-testid="takeover-submit" :disabled="busy || takeover.trim().toLowerCase() !== h.report.mirror.existing_leaf_fingerprint" @click="mirror(h, true)">{{ t('Replace these files') }}</button>
              </template>
              <button v-if="!h.mirror_enabled" class="btn btn-sm" data-testid="mirror-on" :disabled="busy" @click="mirror(h, true)">{{ t('Turn the copy on') }}</button>
              <button v-else class="btn btn-sm" data-testid="mirror-off" :disabled="busy" @click="mirror(h, false)">{{ t('Turn the copy off') }}</button>
            </div>
            <p class="muted">{{ t('Last contact') }}: {{ fmt(h.last_contact_at) }}<br />{{ t('Fingerprint on this host') }}: <span class="mono" :title="h.report?.live?.leaf_fingerprint">{{ shortFp(h.report?.live?.leaf_fingerprint) }}</span></p>
          </td></tr>
        </template>
      </tbody>
    </table></div>
    <p v-else class="muted">{{ t('No host is authorised. A host receives nothing until you authorise it here.') }}</p>
  </section>
</template>
