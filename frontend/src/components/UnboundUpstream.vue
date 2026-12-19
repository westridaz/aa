<script setup>
// R6.3 C5: connect AdGuard Home to this server's Unbound. Off by default. Nothing is changed until the operator has seen the exact
// before/after list and approved that preview; the page never switches AdGuard Home's upstreams by itself and never moves them back
// when Unbound fails.
import { ref, computed, onMounted } from 'vue'
import { useUnboundUpstream } from '../utils/useUnboundUpstream'
import { useAuth } from '../stores/auth'
import { fmtDateTime } from '../format'
import { t } from '../i18n'
import { upModeFact, upRequest, upCanApply, upReadinessRows, upReasonText, shortHash } from '../utils/unbound'

const props = defineProps({ serverId: { type: [Number, String], required: true } })
const auth = useAuth()
const { view, error, busy, loaded, load, preview, cancel, apply } = useUnboundUpstream(props.serverId)
const isAdmin = computed(() => auth.can('servers'))
const form = ref({ action: 'add', port: '', ipv6: false, confirm_replace: false, acknowledge_loop_check: false })
onMounted(async () => { await load(); if (view.value?.targets?.default_port) form.value.port = view.value.targets.default_port })

const mode = computed(() => upModeFact(view.value?.mode))
const rows = computed(() => upReadinessRows(view.value?.readiness))
const pv = computed(() => view.value?.preview || null)
const integrated = computed(() => (view.value?.mode || 'off') !== 'off')
const ipv6Ok = computed(() => (view.value?.targets?.ipv6_ports || []).includes(Number(form.value.port)))
const canPreview = computed(() => isAdmin.value && !busy.value && view.value?.available && (form.value.action === 'restore' || !!Number(form.value.port)))
const makePreview = () => preview(upRequest(form.value))
const doApply = async () => { await apply(); if (!error.value) form.value.acknowledge_loop_check = form.value.confirm_replace = false }
</script>

<template>
  <section class="up" data-testid="up-root" :aria-label="t('AdGuard Home upstream')">
    <div class="up-card">
      <div class="up-head">
        <div>
          <h3>{{ t('Use this Unbound as an AdGuard Home upstream') }}</h3>
          <p class="hint">{{ t('Off unless you turn it on. AdGuard Admin changes only the upstream list of AdGuard Home on this server, only after you approve the exact list shown, and never changes it again by itself.') }}</p>
        </div>
        <span :class="['pill', mode[1]]" data-testid="up-mode">{{ t(mode[0]) }}</span>
      </div>
      <div v-if="error" class="up-alert bad" role="alert" data-testid="up-error">{{ error }}</div>
      <div v-if="loaded && view && !view.available" class="up-alert info" data-testid="up-refused">{{ t(view.refusal.text) }}</div>

      <template v-if="view && view.available">
        <h4>{{ t('Is Unbound ready?') }}</h4>
        <ul class="up-ready" data-testid="up-readiness">
          <li v-for="r in rows" :key="r.key" :data-testid="`up-ready-${r.key}`"><span :class="['pill', r.ok ? 'ok' : 'warn']">{{ r.ok ? t('Yes') : t('No') }}</span> {{ r.key.replace(/_/g, ' ') }}</li>
        </ul>
        <ul v-if="!view.readiness.ready" class="up-reasons" data-testid="up-reasons"><li v-for="c in view.readiness.reasons" :key="c">{{ t(upReasonText(c)) }}</li></ul>
        <p class="hint">{{ t('Configuration, a running process, a real DNS answer and DNSSEC validation are separate facts. An Unbound that was not verified is never connected.') }}</p>

        <h4>{{ t('AdGuard Home upstreams now') }}</h4>
        <p v-if="view.adguard.error" class="up-alert warn" data-testid="up-adguard-error">{{ view.adguard.error }}</p>
        <ul v-else class="mono up-list" data-testid="up-current"><li v-for="u in view.adguard.upstreams" :key="u">{{ u }}</li><li v-if="!(view.adguard.upstreams || []).length" class="hint">{{ t('None') }}</li></ul>
        <p v-for="o in view.observations" :key="o.code" class="up-alert warn" :data-testid="`up-obs-${o.code}`">{{ t(o.text) }}</p>
        <p v-if="integrated" class="hint" data-testid="up-entries">{{ t('Added by AdGuard Admin') }}: <span class="mono">{{ view.entries.join(', ') }}</span> · {{ fmtDateTime(view.applied_at) }}</p>

        <div v-if="isAdmin" class="up-form" data-testid="up-form">
          <label>{{ t('Action') }}
            <select v-model="form.action" data-testid="up-action">
              <option v-if="!integrated" value="add">{{ t('Add next to the current upstreams') }}</option>
              <option v-if="!integrated" value="replace">{{ t('Replace the current upstreams') }}</option>
              <option v-if="integrated" value="restore">{{ t('Restore the previous list') }}</option>
            </select>
          </label>
          <template v-if="form.action !== 'restore'">
            <label>{{ t('Unbound port on 127.0.0.1') }}
              <select v-model="form.port" data-testid="up-port"><option v-for="p in view.targets.candidates" :key="p" :value="p">{{ p }}</option></select>
            </label>
            <label class="up-check" v-if="ipv6Ok"><input type="checkbox" v-model="form.ipv6" data-testid="up-ipv6" /> {{ t('Also add [::1]') }}</label>
            <label class="up-check"><input type="checkbox" v-model="form.acknowledge_loop_check" data-testid="up-ack" /> {{ t('I checked that this Unbound does not forward queries back to AdGuard Home. AdGuard Admin cannot see that.') }}</label>
            <label class="up-check" v-if="form.action === 'replace'"><input type="checkbox" v-model="form.confirm_replace" data-testid="up-confirm-replace" /> {{ t('Replacing removes every current upstream, including per-domain rules. They are kept so you can restore them.') }}</label>
          </template>
          <button class="btn btn-sm" type="button" :disabled="!canPreview" data-testid="up-preview" @click="makePreview">{{ t('Preview') }}</button>
        </div>

        <div v-if="pv" class="up-preview" data-testid="up-preview-box">
          <h4>{{ t('Preview') }} <span class="mono hint">{{ shortHash(pv.hash) }}</span></h4>
          <div class="up-cols">
            <div><strong>{{ t('Before') }}</strong><ul class="mono"><li v-for="u in pv.before" :key="u" :class="{ gone: pv.removed.includes(u) }">{{ u }}</li></ul></div>
            <div><strong>{{ t('After') }}</strong><ul class="mono"><li v-for="u in pv.after" :key="u" :class="{ added: pv.added.includes(u) }">{{ u }}</li></ul></div>
          </div>
          <p v-for="w in pv.warnings" :key="w" class="up-alert warn">{{ t(w) }}</p>
          <p class="hint">{{ t('AdGuard Home tests the new upstream first. If it cannot resolve, nothing is written. The result is read back and checked.') }}</p>
          <div class="up-bar">
            <button class="btn btn-sm primary" type="button" :disabled="!upCanApply(view, busy)" data-testid="up-apply" @click="doApply">{{ t('Approve and apply') }}</button>
            <button class="btn btn-sm" type="button" :disabled="busy" data-testid="up-cancel" @click="cancel">{{ t('Discard preview') }}</button>
          </div>
        </div>

        <div v-if="view.history.length" data-testid="up-history">
          <h4>{{ t('History') }}</h4>
          <ul class="hint"><li v-for="(h, i) in view.history" :key="i">{{ fmtDateTime(h.at) }} · {{ h.by }} · {{ h.action }} · {{ h.result }}</li></ul>
        </div>
      </template>
    </div>
  </section>
</template>

<style scoped>
.up { min-width: 0; overflow-wrap: anywhere; }
.up-card { border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 16px; display: flex; flex-direction: column; gap: 8px; }
.up-card h3 { font-size: 14px; margin: 0 0 4px; }
.up-card h4 { font-size: 13px; margin: 6px 0 0; }
.up-head { display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
.up-alert { border-radius: var(--radius); padding: 8px 12px; font-size: 13.5px; border: 1px solid var(--border); background: var(--hover); margin: 0; }
.up-alert.bad { background: var(--red-light); color: var(--red); }
.up-ready, .up-list, .up-reasons { margin: 0; padding-left: 18px; font-size: 13.5px; }
.up-ready { list-style: none; padding: 0; display: grid; gap: 4px; }
.up-form { display: flex; flex-direction: column; gap: 8px; max-width: 560px; }
.up-form label { display: flex; flex-direction: column; gap: 3px; font-size: 13.5px; }
.up-form .up-check { flex-direction: row; align-items: flex-start; gap: 8px; }
.up-cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; }
.up-cols ul { margin: 4px 0; padding-left: 18px; font-size: 13px; }
.gone { text-decoration: line-through; color: var(--red); }
.added { color: var(--green, inherit); font-weight: 600; }
.up-bar { display: flex; gap: 8px; }
</style>
