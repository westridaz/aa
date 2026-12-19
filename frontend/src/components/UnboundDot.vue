<script setup>
// R6.3 C6: the local DNS-over-TLS listener of this server's Unbound. Off by default. Turning it on needs the operator's DoT authorization; the
// page shows what is true right now (certificate, authorization, listener, plain DNS) and never switches AdGuard Home's upstreams. Turning
// DoT off is refused while AdGuard Home uses it: withdraw that upstream first.
import { ref, computed, onMounted, watch } from 'vue'
import { useUnboundDot } from '../utils/useUnboundDot'
import { useAuth } from '../stores/auth'
import { fmtDateTime } from '../format'
import { t } from '../i18n'
import { dotState, dotHealthRows, dotFingerprint, dotRequest, dotNameProblem, dotCanDisable, dotStatus, DOT_FLOOR_HOURS } from '../utils/unbound'

const props = defineProps({ serverId: { type: [Number, String], required: true } })
const emit = defineEmits(['changed'])
const auth = useAuth()
const { view, error, busy, loaded, load, save } = useUnboundDot(props.serverId)
const isAdmin = computed(() => auth.can('servers'))
const form = ref({ tls_name: '', min_remaining_hours: 24 })
const live = ref(false)
onMounted(load)
watch(view, (v) => { if (v?.desired?.tls_name && !form.value.tls_name) form.value.tls_name = v.desired.tls_name; if (v?.desired?.enabled) form.value.min_remaining_hours = v.desired.min_remaining_hours }, { immediate: true })

// a measurement taken just now (Check now) replaces the remembered report on screen; it is never merged with it
const status = computed(() => (live.value && view.value?.live) || dotStatus(view.value))
const state = computed(() => dotState(view.value, status.value))
const rows = computed(() => dotHealthRows(view.value, status.value))
const cert = computed(() => status.value?.certificate || null)
const enabled = computed(() => !!view.value?.desired?.enabled)
const nameProblem = computed(() => dotNameProblem(form.value.tls_name))
const hoursOk = computed(() => Number.isInteger(Number(form.value.min_remaining_hours)) && Number(form.value.min_remaining_hours) >= DOT_FLOOR_HOURS)
const canEnable = computed(() => isAdmin.value && !busy.value && !view.value?.refusal && !nameProblem.value && hoursOk.value && !!view.value?.authorization?.active)
const canDisable = computed(() => isAdmin.value && !busy.value && dotCanDisable(view.value))
const turnOn = async () => { await save(dotRequest({ ...form.value, enabled: true })); emit('changed') }
const turnOff = async () => { await save(dotRequest({ ...form.value, enabled: false })); emit('changed') }
const check = async () => { live.value = true; await load(true); live.value = !!view.value?.live }
const reload = () => load()
defineExpose({ reload })
</script>

<template>
  <section class="dot" data-testid="dot-root" :aria-label="t('DNS-over-TLS')">
    <div class="dot-card">
      <div class="dot-head">
        <div>
          <h3>{{ t('Local DNS-over-TLS listener') }}</h3>
          <p class="hint">{{ t('Off unless you turn it on. When on, Unbound also answers DNS-over-TLS on 127.0.0.1 only, on port 8535; plain DNS keeps its own port. This is the only thing this switch does: it does not change AdGuard Home and it does not enable DoH or DoQ.') }}</p>
        </div>
        <span :class="['pill', state[1]]" data-testid="dot-state">{{ t(state[0]) }}</span>
      </div>
      <div v-if="error" class="dot-alert bad" role="alert" data-testid="dot-error">{{ error }}</div>
      <div v-if="loaded && view && view.refusal" class="dot-alert info" data-testid="dot-refused">{{ view.refusal }}</div>

      <template v-if="view && !view.refusal">
        <ul class="dot-rows" data-testid="dot-rows">
          <li v-for="r in rows" :key="r.key" :data-testid="`dot-row-${r.key}`" :data-ok="r.ok ? 'yes' : 'no'">
            <span :class="['pill', r.ok ? 'ok' : (r.known ? 'bad' : 'neutral')]">{{ r.ok ? t('OK') : (r.known ? t('Not OK') : t('Unknown')) }}</span>
            <span>
              {{ r.key === 'authorization' ? t('Authorization') : r.key === 'listener' ? t('Listener') : r.key === 'plain_dns' ? t('Plain DNS') : r.key === 'effective_config' ? t('Effective Unbound configuration') : t('Certificate') }}
            </span>
            <span v-if="r.detail" class="mono hint">{{ r.detail }}</span>
          </li>
        </ul>
        <p class="hint" data-testid="dot-auth-text">{{ t(view.authorization.text) }}</p>

        <div v-if="cert" class="dot-cert" data-testid="dot-cert">
          <div><strong>{{ t('Certificate fingerprint (SHA-256)') }}</strong> <span class="mono" data-testid="dot-fingerprint" :title="cert.fingerprint">{{ dotFingerprint(cert.fingerprint) }}</span></div>
          <div><strong>{{ t('Expires') }}</strong> <span data-testid="dot-expiry">{{ fmtDateTime(cert.not_after) }}</span> · <span data-testid="dot-days">{{ cert.days_left }} {{ t('days left') }}</span></div>
          <div v-if="status && status.tls_name"><strong>{{ t('Name') }}</strong> <span class="mono">{{ status.tls_name }}</span></div>
        </div>
        <p v-if="status && status.message" class="dot-alert warn" data-testid="dot-message">{{ status.message }}</p>
        <ul v-if="status && (status.problems || []).length" class="dot-problems" data-testid="dot-problems"><li v-for="p in status.problems" :key="p">{{ p }}</li></ul>
        <p v-if="view.status_stale && enabled && !(live && view.live)" class="dot-alert warn" data-testid="dot-stale">{{ t('The last report from the host is old or missing. Use Check now to measure it.') }}</p>
        <p v-if="view.push_error" class="dot-alert warn" data-testid="dot-push-error">{{ view.push_error }}</p>
        <p v-if="view.live_error" class="dot-alert warn" data-testid="dot-live-error">{{ view.live_error }}</p>
        <p v-if="view.integrated" class="dot-alert info" data-testid="dot-integrated">{{ t('AdGuard Home uses this listener as an upstream. To switch DoT off, first withdraw that upstream (previewed and approved by you), then switch DoT off. Nothing here switches AdGuard Home by itself.') }}</p>

        <div v-if="isAdmin" class="dot-form" data-testid="dot-form">
          <label>{{ t('DNS name AdGuard Home will dial') }}
            <input v-model="form.tls_name" data-testid="dot-name" :disabled="busy || (enabled && view.integrated)" placeholder="unbound.example.net" autocomplete="off" spellcheck="false" />
          </label>
          <p v-if="form.tls_name && nameProblem" class="hint" data-testid="dot-name-problem">{{ t(nameProblem) }}</p>
          <label>{{ t('Refuse a certificate with less validity left than (hours)') }}
            <input v-model.number="form.min_remaining_hours" type="number" :min="DOT_FLOOR_HOURS" data-testid="dot-hours" :disabled="busy" />
          </label>
          <p class="hint">{{ t('The chain and the name are always verified strictly; there is no way to skip that. At least one hour of validity is always required.') }}</p>
          <div class="dot-bar">
            <button class="btn btn-sm primary" type="button" :disabled="!canEnable" data-testid="dot-enable" @click="turnOn">{{ enabled ? t('Update') : t('Turn on') }}</button>
            <button class="btn btn-sm" type="button" :disabled="!canDisable" data-testid="dot-disable" @click="turnOff">{{ t('Turn off') }}</button>
            <button class="btn btn-sm" type="button" :disabled="busy || !enabled" data-testid="dot-check" @click="check">{{ t('Check now') }}</button>
          </div>
          <p v-if="!view.authorization.active" class="hint" data-testid="dot-needs-auth">{{ t('Turning on needs a DoT authorization from the operator. Without one DoT stays off.') }}</p>
        </div>
      </template>
    </div>
  </section>
</template>

<style scoped>
.dot { min-width: 0; overflow-wrap: anywhere; }
.dot-card { border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 16px; display: flex; flex-direction: column; gap: 8px; }
.dot-card h3 { font-size: 14px; margin: 0 0 4px; }
.dot-head { display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.dot-alert { border-radius: var(--radius); padding: 8px 12px; font-size: 13.5px; border: 1px solid var(--border); background: var(--hover); margin: 0; }
.dot-alert.bad { background: var(--red-light); color: var(--red); }
.dot-rows { list-style: none; padding: 0; margin: 0; display: grid; gap: 4px; font-size: 13.5px; }
.dot-rows li { display: flex; gap: 8px; align-items: baseline; flex-wrap: wrap; }
.dot-cert { display: flex; flex-direction: column; gap: 2px; font-size: 13.5px; }
.dot-problems { margin: 0; padding-left: 18px; font-size: 13.5px; }
.dot-form { display: flex; flex-direction: column; gap: 8px; max-width: 560px; }
.dot-form label { display: flex; flex-direction: column; gap: 3px; font-size: 13.5px; }
.dot-bar { display: flex; gap: 8px; flex-wrap: wrap; }
</style>
