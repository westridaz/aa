<script setup>
// R6.3 C5: connect AdGuard Home to this server's Unbound. Off by default. Nothing is changed until the operator has seen the exact
// before/after list and approved that preview; the page never switches AdGuard Home's upstreams by itself and never moves them back
// when Unbound fails.
import { ref, computed, onMounted, watch } from 'vue'
import { useUnboundUpstream } from '../utils/useUnboundUpstream'
import { useUnboundDot } from '../utils/useUnboundDot'
import { useAuth } from '../stores/auth'
import { fmtDateTime } from '../format'
import { t } from '../i18n'
import { dotFingerprint, upModeFact, upRequest, upCanApply, upReadinessRows, upReasonText, upOpFact, upOpOpen, upActions, upVerdictTone, upRecoveryText, shortHash } from '../utils/unbound'

const props = defineProps({ serverId: { type: [Number, String], required: true } })
const emit = defineEmits(['changed'])
const auth = useAuth()
const { view, error, busy, loaded, load, preview, cancel, apply } = useUnboundUpstream(props.serverId)
const dot = useUnboundDot(props.serverId)
const isAdmin = computed(() => auth.can('servers'))
const form = ref({ action: 'add', port: '', ipv6: false, confirm_replace: false, transport: 'plain' })
// DoT is offered only when the operator turned it on; the choice never changes by itself
const dotOffered = computed(() => !!dot.view.value?.desired?.enabled && !dot.view.value?.refusal)
const isDot = computed(() => form.value.action !== 'restore' && form.value.transport === 'dot' && dotOffered.value)
onMounted(async () => { await dot.load(); await load(); if (view.value?.targets?.default_port) form.value.port = view.value.targets.default_port })
const actions = computed(() => upActions(view.value))
// the form follows what the manager offers: add or replace while off, only a withdrawal once integrated
watch(actions, (a) => { if (a.length && !a.includes(form.value.action)) form.value.action = a[0] }, { immediate: true })
const op = computed(() => view.value?.operation || null)
const opFact = computed(() => upOpFact(op.value))
const opBlocks = computed(() => upOpOpen(op.value))

const mode = computed(() => upModeFact(view.value?.mode))
const rows = computed(() => upReadinessRows(view.value?.readiness))
const pv = computed(() => view.value?.preview || null)
const integrated = computed(() => (view.value?.mode || 'off') !== 'off')
const integratedDot = computed(() => integrated.value && view.value?.transport === 'dot')
const showUnbound = computed(() => !!view.value?.can_add)
const ipv6Ok = computed(() => (view.value?.targets?.ipv6_ports || []).includes(Number(form.value.port)))
const canPreview = computed(() => isAdmin.value && !busy.value && !opBlocks.value && actions.value.includes(form.value.action) && (form.value.action === 'restore' || isDot.value || !!Number(form.value.port)))
const makePreview = () => preview(upRequest({ ...form.value, transport: isDot.value ? 'dot' : 'plain' }))
const doApply = async () => { await apply(); if (!error.value) form.value.confirm_replace = false; await dot.load(); emit('changed') }
const doCancel = async () => { await cancel(); emit('changed') }
defineExpose({ reloadDot: () => dot.load() })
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
      <div v-if="loaded && view && view.refusal" class="up-alert info" data-testid="up-refused">{{ t(view.refusal.text) }}</div>

      <template v-if="view">
        <div v-if="op" class="up-op" :data-testid="`up-op`" :data-state="op.state">
          <span :class="['pill', opFact[1]]" data-testid="up-op-state">{{ t(opFact[0]) }}</span>
          <span class="hint">{{ op.action }} · {{ fmtDateTime(op.started_at) }}</span>
          <p v-if="op.note" class="hint" data-testid="up-op-note">{{ op.note }}</p>
          <p v-if="opBlocks" class="up-alert warn" data-testid="up-op-open">{{ t('The outcome of this change is not known yet. AdGuard Admin settles it by reading AdGuard Home, never by sending it again. New changes wait until then.') }}</p>
        </div>

        <template v-if="showUnbound">
          <h4>{{ t('Last report from the host') }}</h4>
          <ul class="up-ready" data-testid="up-readiness">
            <li v-for="r in rows" :key="r.key" :data-testid="`up-ready-${r.key}`"><span :class="['pill', r.ok ? 'ok' : 'warn']">{{ r.ok ? t('Yes') : t('No') }}</span> {{ r.key.replace(/_/g, ' ') }}</li>
          </ul>
          <ul v-if="!view.readiness.ready" class="up-reasons" data-testid="up-reasons"><li v-for="c in view.readiness.reasons" :key="c">{{ t(upReasonText(c)) }}</li></ul>
          <p class="hint">{{ t('This is only the last report. Every change asks the host again, right then: configuration, the sockets Unbound really listens on, a real DNS answer, DNSSEC validation, and every forward-zone of its configuration. Nothing is connected unless all of it passes.') }}</p>
        </template>

        <h4>{{ t('AdGuard Home upstreams now') }}</h4>
        <p v-if="view.adguard.error" class="up-alert warn" data-testid="up-adguard-error">{{ view.adguard.error }}</p>
        <ul v-else class="mono up-list" data-testid="up-current"><li v-for="u in view.adguard.upstreams" :key="u">{{ u }}</li><li v-if="!(view.adguard.upstreams || []).length" class="hint">{{ t('None') }}</li></ul>
        <p v-for="o in view.observations" :key="o.code" class="up-alert warn" :data-testid="`up-obs-${o.code}`">{{ t(o.text) }}</p>
        <p v-if="integrated" class="hint" data-testid="up-entries">{{ t('Added by AdGuard Admin') }}: <span class="mono">{{ view.entries.join(', ') }}</span> · {{ fmtDateTime(view.applied_at) }}<span v-if="integratedDot" data-testid="up-transport-dot"> · {{ t('DNS-over-TLS') }}</span></p>

        <div v-if="isAdmin && actions.length" class="up-form" data-testid="up-form">
          <label>{{ t('Action') }}
            <select v-model="form.action" data-testid="up-action" :disabled="busy || opBlocks">
              <option v-if="actions.includes('add')" value="add">{{ t('Add next to the current upstreams') }}</option>
              <option v-if="actions.includes('replace')" value="replace">{{ t('Replace the current upstreams') }}</option>
              <option v-if="actions.includes('restore')" value="restore">{{ t('Restore the previous list') }}</option>
            </select>
          </label>
          <p v-if="form.action === 'restore'" class="hint" data-testid="up-restore-note">{{ t('Withdrawing does not need Unbound. Your own later edits to the list are kept.') }}</p>
          <template v-if="form.action !== 'restore'">
            <label v-if="dotOffered">{{ t('How AdGuard Home reaches Unbound') }}
              <select v-model="form.transport" data-testid="up-transport" :disabled="busy">
                <option value="plain">{{ t('Plain DNS on 127.0.0.1') }}</option>
                <option value="dot">{{ t('DNS-over-TLS (verified certificate and name)') }}</option>
              </select>
            </label>
            <p v-if="isDot" class="hint" data-testid="up-dot-note">{{ t('AdGuard Home will dial') }} <span class="mono">{{ dot.view.value.entry }}</span>. {{ t('Before this is offered, the host proves right now: the listener answers with a verified certificate for that name, plain DNS resolves, and the name leads only to loopback from AdGuard Home (its hosts file and its bootstrap servers).') }}</p>
          </template>
          <template v-if="form.action !== 'restore' && !isDot">
            <label>{{ t('Unbound port on 127.0.0.1') }}
              <select v-model="form.port" data-testid="up-port" :disabled="busy"><option v-for="p in view.targets.candidates" :key="p" :value="p">{{ p }}</option></select>
            </label>
            <label class="up-check" v-if="ipv6Ok"><input type="checkbox" v-model="form.ipv6" data-testid="up-ipv6" /> {{ t('Also add [::1]') }}</label>
            <label class="up-check" v-if="form.action === 'replace'"><input type="checkbox" v-model="form.confirm_replace" data-testid="up-confirm-replace" /> {{ t('Replacing removes every current upstream, including per-domain rules. They are kept so you can restore them.') }}</label>
          </template>
          <label class="up-check" v-if="isDot && form.action === 'replace'"><input type="checkbox" v-model="form.confirm_replace" data-testid="up-confirm-replace" /> {{ t('Replacing removes every current upstream, including per-domain rules. They are kept so you can restore them.') }}</label>
          <button class="btn btn-sm" type="button" :disabled="!canPreview" data-testid="up-preview" @click="makePreview">{{ t('Preview') }}</button>
        </div>

        <div v-if="pv" class="up-preview" data-testid="up-preview-box">
          <h4>{{ t('Preview') }} <span class="mono hint">{{ shortHash(pv.hash) }}</span></h4>
          <div class="up-cols">
            <div><strong>{{ t('Before') }}</strong><ul class="mono"><li v-for="u in pv.before" :key="u" :class="{ gone: pv.removed.includes(u) }">{{ u }}</li></ul></div>
            <div><strong>{{ t('After') }}</strong><ul class="mono"><li v-for="u in pv.after" :key="u" :class="{ added: pv.added.includes(u) }">{{ u }}</li></ul></div>
          </div>
          <div v-if="pv.proof && pv.proof.dot" data-testid="up-dot-proof">
            <p class="hint">{{ t('DNS-over-TLS proved by the host just now') }}: {{ pv.proof.dot.checked_at }}</p>
            <ul class="up-list">
              <li>{{ t('Name') }}: <span class="mono" data-testid="up-dot-name">{{ pv.proof.dot.tls_name }}</span></li>
              <li>{{ t('Certificate fingerprint (SHA-256)') }}: <span class="mono" data-testid="up-dot-fp" :title="pv.proof.dot.fingerprint">{{ dotFingerprint(pv.proof.dot.fingerprint) }}</span></li>
              <li>{{ t('Expires') }}: {{ fmtDateTime(pv.proof.dot.not_after) }}</li>
              <li>{{ t('The name leads only to') }}: <span class="mono" data-testid="up-dot-addrs">{{ pv.proof.dot.addresses.join(', ') }}</span> ({{ t('checked against') }} {{ pv.proof.dot.bootstrap.length ? pv.proof.dot.bootstrap.join(', ') : t('the system resolver') }})</li>
            </ul>
          </div>
          <div v-if="pv.proof" data-testid="up-proof">
            <p class="hint">{{ t('Proved by the host just now') }}: {{ pv.proof.checked_at }}</p>
            <ul class="up-list" data-testid="up-forwarding">
              <li v-if="!pv.proof.forwarding.length" data-testid="up-no-forward">{{ t('Unbound forwards nowhere: no forward-zone or stub-zone in its configuration.') }}</li>
              <li v-for="(z, i) in pv.proof.forwarding" :key="i"><span :class="['pill', upVerdictTone(z.verdict)]">{{ z.verdict }}</span> {{ z.kind }} "{{ z.name }}" → <span class="mono">{{ z.targets.join(', ') }}</span></li>
            </ul>
          </div>
          <p v-for="w in pv.warnings" :key="w" class="up-alert warn">{{ t(w) }}</p>
          <p class="hint">{{ t('Approving asks the host again, checks that AdGuard Home accepts every new upstream, reads the list once more, writes it, and reads it back. If the answer is lost, AdGuard Admin settles it by reading and never sends it again.') }}</p>
          <div class="up-bar">
            <button class="btn btn-sm primary" type="button" :disabled="!upCanApply(view, busy)" data-testid="up-apply" @click="doApply">{{ busy ? t('Working…') : t('Approve and apply') }}</button>
            <button class="btn btn-sm" type="button" :disabled="busy" data-testid="up-cancel" @click="doCancel">{{ t('Discard preview') }}</button>
          </div>
        </div>

        <div v-if="(view.recovery || []).length" data-testid="up-recovery">
          <h4>{{ t('Recovery records') }}</h4>
          <p class="hint">{{ t('Kept so the lists can be put right by hand. Later changes do not remove them; completing a withdrawal marks them resolved.') }}</p>
          <ul class="up-rec">
            <li v-for="r in view.recovery" :key="r.id" data-testid="up-recovery-item" :data-kind="r.kind" :data-resolved="r.resolved_at ? 'yes' : 'no'">
              <strong>{{ t(upRecoveryText(r.kind)) }}</strong> · {{ fmtDateTime(r.at) }}<span v-if="r.resolved_at"> · {{ t('resolved') }} {{ fmtDateTime(r.resolved_at) }}</span>
              <p v-if="r.note" class="hint">{{ r.note }}</p>
              <details>
                <summary>{{ t('Lists') }}</summary>
                <div class="hint">{{ t('Before') }}</div><ul class="mono"><li v-for="u in r.before || []" :key="'b' + u">{{ u }}</li></ul>
                <div class="hint">{{ t('Intended') }}</div><ul class="mono"><li v-for="u in r.after || []" :key="'a' + u">{{ u }}</li></ul>
                <div class="hint">{{ t('Seen last') }}</div><ul class="mono"><li v-for="u in r.observed || []" :key="'o' + u">{{ u }}</li></ul>
                <div v-if="r.previous" class="hint">{{ t('A withdrawal brings back') }}</div><ul v-if="r.previous" class="mono"><li v-for="u in r.previous" :key="'p' + u">{{ u }}</li></ul>
              </details>
            </li>
          </ul>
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
.up-rec { list-style: none; padding: 0; margin: 4px 0 0; display: flex; flex-direction: column; gap: 6px; }
.up-rec details { margin-top: 2px; }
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
.up-op { display: flex; flex-direction: column; gap: 4px; }
.up-op p { margin: 0; }
</style>
