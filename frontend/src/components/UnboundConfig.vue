<script setup>
// R6.3 C4: the managed configuration of an Unbound AdGuard Admin owns (part="editor", Configuration tab) and its revisions, operations and
// rollback (part="history", Management tab). Nothing here edits a file: the page asks the agent for an exact preview, the operator approves
// that preview, the agent runs it, and the page READS the agent's record until it has an outcome. 202 is a start, never the result.
import { ref, computed, onMounted, onBeforeUnmount, watch } from 'vue'
import { useUnboundConfig } from '../utils/useUnboundConfig'
import { useAuth } from '../stores/auth'
import { fmtDateTime } from '../format'
import { t } from '../i18n'
import { cfgByGroup, cfgRequest, cfgHasEdits, cfgSource, opFacts, opOutcome, opOpen, opSummary, CFG_TARGET, shortHash, cfgDisplayValue, cfgDiffRows, cfgRecoveryText } from '../utils/unbound'

const props = defineProps({ serverId: { type: [Number, String], required: true }, part: { type: String, default: 'editor' } })
const emit = defineEmits(['view'])
const auth = useAuth()
const { view, error, busy, loaded, load, refresh, preview, approve, stop } = useUnboundConfig(props.serverId)
const isAdmin = computed(() => auth.can('servers'))
const edits = ref({})
const override = ref({})
const expand = ref({})
const ackChange = ref(false)
const dismissedPreview = ref(null)
const open = ref({})

onMounted(load)
onBeforeUnmount(stop)
watch(view, (v) => emit('view', v), { immediate: true })

const doc = computed(() => view.value?.document || null)
const writable = computed(() => !!doc.value?.writable && !!view.value?.available)
const groups = computed(() => cfgByGroup(doc.value?.options))
const pv = computed(() => {
  const response = view.value?.preview?.response
  return response && response.preview_hash !== dismissedPreview.value ? response : null
})
const diff = computed(() => cfgDiffRows(pv.value?.before, pv.value?.after))
const recovery = computed(() => !!doc.value?.target && doc.value.writable === false && !!view.value?.available)
const verifiedHash = computed(() => (view.value?.operations || []).find(o => o.outcome === 'committed' && o.new_revision === doc.value?.revision)?.after_sha256 || '')
function cancelPreview() { dismissedPreview.value = pv.value?.preview_hash; ackChange.value = false }

const op = computed(() => view.value?.open_operation || null)
const last = computed(() => (view.value?.operations || [])[0] || null)
const shown = computed(() => op.value || last.value)
const outdated = computed(() => !!view.value?.preview_outdated)
const lockedByOp = computed(() => opOpen(op.value))
const target = computed(() => (doc.value?.target ? CFG_TARGET[doc.value.target] : ''))
const kindOfPreview = computed(() => view.value?.preview?.request?.kind || 'apply')
const conflicts = computed(() => (pv.value?.options || []).filter((o) => o.action === 'conflict' || o.action === 'override'))
const expansions = computed(() => (pv.value?.options || []).filter((o) => o.expansion))
const needsAck = computed(() => !!pv.value?.operator_changed)
const approvable = computed(() => writable.value && !!pv.value && !view.value?.preview?.stale && !pv.value.refusals.length && !outdated.value && !lockedByOp.value && (!needsAck.value || ackChange.value))
const revisionLine = computed(() => (doc.value ? t('Revision {n}', { n: doc.value.revision }) : ''))

function start(o) { edits.value = { ...edits.value, [o.name]: o.desired || o.effective || '' } }
function remove(o) { edits.value = { ...edits.value, [o.name]: null } }
function cancel(o) { const e = { ...edits.value }; delete e[o.name]; edits.value = e }
function request() { return cfgRequest(edits.value, override.value, expand.value) }
const makePreview = () => { dismissedPreview.value = null; ackChange.value = false; return preview(request()) }
function discard() { edits.value = {}; override.value = {}; expand.value = {}; ackChange.value = false }
async function doApprove() { await approve(); if (!error.value) discard() }
function rollbackPreview() { dismissedPreview.value = null; ackChange.value = false; return preview({ kind: 'rollback', set: {}, unset: [], override: {}, expand: [] }) }
const sourceView = (s) => { const [a, b] = cfgSource(s); return [t(a), b] }
const factsOf = (o) => opFacts(o).map((f) => ({ ...f, label: t(f.label), text: t(f.text) }))
const outcomeOf = (o) => { const [a, b] = opOutcome(o); return [t(a), b] }
const summaryOf = (o) => { const text = opSummary(o); return o?.outcome === 'committed' ? t('Revision {n} was written, Unbound reloaded without a restart, and the running process reports the approved values.', { n: o.new_revision }) : t(text) }
const runtimeText = (o) => (o.runtime ? cfgDisplayValue(o.name, o.runtime) : t('not reported'))
const effText = (o) => cfgDisplayValue(o.name, o.effective)
const ACTION = { set: 'Change', add: 'Add', override: 'Override your value', unset: 'Remove', revert: 'Restore', noop: 'No change', conflict: 'Conflict', refused: 'Refused' }
</script>

<template>
  <section class="cf" data-testid="cf-root" :data-part="part" :aria-label="part === 'editor' ? t('Configuration editor') : t('Configuration revisions')">
    <div v-if="error" class="cf-alert bad" role="alert" data-testid="cf-error">{{ error }}</div>

    <div v-if="recovery" class="cf-card cf-recovery" data-testid="cf-recovery">
      <h3>{{ t('Configuration recovery required') }}</h3>
      <p>{{ cfgRecoveryText(doc.why) }}</p>
      <p>{{ t('Editing and revision rollback are unavailable while ownership is not verified. Nothing is overwritten automatically.') }}</p>
      <p v-if="verifiedHash" class="hint">{{ t('Last verified file checksum') }}: <span class="mono">{{ verifiedHash }}</span></p>
      <p v-if="doc.file_sha256" class="hint">{{ t('Current file checksum') }}: <span class="mono">{{ doc.file_sha256 }}</span></p>
      <p>{{ t('On the host, preserve the current file first. Restore only the exact last verified managed file from a trusted backup, check its ownership and configuration syntax, then check again here. If no verified backup exists, stop and investigate; do not overwrite or release the file.') }}</p>
      <button v-if="part === 'history' && isAdmin" class="btn btn-sm" :disabled="busy" data-testid="cf-recovery-refresh" @click="refresh">{{ t('Check again') }}</button>
    </div>

    <!-- ---------------------------------------------------------------- Configuration tab -->
    <template v-if="part === 'editor'">
      <div class="cf-card" v-if="loaded && !view?.available" data-testid="cf-readonly">
        <h3>{{ t('Editing configuration') }}</h3>
        <p class="cf-pillrow"><span class="pill neutral">{{ t('Read-only') }}</span></p>
        <p>{{ view?.refusal ? t(view.refusal.text) : t('The configuration of this Unbound cannot be edited.') }}</p>
        <p class="hint">{{ t('The values below were found on the host. They are shown, never changed, unless AdGuard Admin manages this Unbound.') }}</p>
      </div>

      <template v-else-if="doc">
        <div class="cf-card" data-testid="cf-doc">
          <div class="cf-head">
            <div>
              <h3>{{ t('Editing configuration') }}</h3>
              <p class="hint" data-testid="cf-target">{{ t(target) }}</p>
              <p class="hint">{{ t('File') }}: <span class="mono">{{ doc.target_path }}</span> · <span data-testid="cf-revision">{{ revisionLine }}</span></p>
            </div>
            <div class="cf-actions">
              <span :class="['pill', doc.in_sync ? 'ok' : 'warn']" data-testid="cf-sync">{{ doc.in_sync ? t('Running process matches the files') : t('Not confirmed in sync') }}</span>
              <button class="btn btn-sm" :disabled="busy" data-testid="cf-refresh" @click="refresh">{{ t('Check again') }}</button>
            </div>
          </div>
          <ul v-if="doc.reasons.length" class="cf-reasons" data-testid="cf-reasons"><li v-for="r in doc.reasons" :key="r">{{ r }}</li></ul>
          <p v-if="!doc.writable" class="cf-alert warn" data-testid="cf-notwritable">{{ cfgRecoveryText(doc.why) }}</p>
          <p class="hint" v-if="doc.control_note">{{ doc.control_note }}</p>
          <p class="hint">{{ t('Every change here is a reload of the running Unbound. It never restarts, never edits your own files, and never touches listeners, ports, certificates or AdGuard Home.') }}</p>
        </div>

        <div v-if="lockedByOp" class="cf-alert warn" data-testid="cf-locked">{{ t('A change is running. Editing is paused until the agent reports its outcome.') }}</div>

        <div class="cf-card" v-for="g in groups" :key="g.id" :data-testid="`cf-group-${g.id}`">
          <h3>{{ t(g.label) }}</h3>
          <div class="table-wrap">
            <table class="cf-table">
              <thead><tr><th>{{ t('Option') }}</th><th>{{ t('In the files') }}</th><th>{{ t('Running') }}</th><th>{{ t('Managed value') }}</th><th>{{ t('Source') }}</th><th>{{ t('Change') }}</th></tr></thead>
              <tbody>
                <tr v-for="o in g.options" :key="o.name" :data-testid="`cf-opt-${o.name}`">
                  <td :data-label="t('Option')"><strong>{{ t(o.label) }}</strong><div class="mono hint">{{ o.name }} · {{ t('applied by a reload') }}</div><div class="hint" v-if="o.help">{{ t(o.help) }}</div></td>
                  <td :data-label="t('In the files')" class="mono" :data-testid="`cf-eff-${o.name}`">{{ effText(o) }}</td>
                  <td :data-label="t('Running')" class="mono" :data-testid="`cf-run-${o.name}`">{{ runtimeText(o) }}<span v-if="o.divergent" class="pill warn cf-gap">{{ t('differs') }}</span></td>
                  <td :data-label="t('Managed value')" class="mono" :data-testid="`cf-des-${o.name}`">{{ cfgDisplayValue(o.name, o.desired) }}</td>
                  <td :data-label="t('Source')"><span :class="['pill', sourceView(o.source)[1]]" :data-testid="`cf-src-${o.name}`">{{ sourceView(o.source)[0] }}</span><div class="hint mono" v-if="o.where">{{ o.where }}</div></td>
                  <td :data-label="t('Change')">
                    <template v-if="writable && isAdmin && !lockedByOp">
                      <template v-if="edits[o.name] === undefined">
                        <button class="btn btn-sm" :data-testid="`cf-edit-${o.name}`" @click="start(o)">{{ t('Change') }}</button>
                        <button v-if="o.managed" class="btn btn-sm" :data-testid="`cf-remove-${o.name}`" @click="remove(o)">{{ t('Remove') }}</button>
                      </template>
                      <template v-else>
                        <span v-if="edits[o.name] === null" class="hint" :data-testid="`cf-removing-${o.name}`">{{ t('Will be removed from the managed file') }}</span>
                        <select v-else-if="o.kind === 'yesno'" v-model="edits[o.name]" :data-testid="`cf-val-${o.name}`" :aria-label="o.name"><option value="yes">yes</option><option value="no">no</option></select>
                        <input v-else v-model="edits[o.name]" :data-testid="`cf-val-${o.name}`" :aria-label="o.name" :inputmode="o.kind === 'int' ? 'numeric' : 'text'" :placeholder="o.constraint" />
                        <button class="btn btn-sm" :data-testid="`cf-cancel-${o.name}`" @click="cancel(o)">{{ t('Cancel') }}</button>
                      </template>
                      <div class="hint" v-if="edits[o.name] !== undefined && edits[o.name] !== null">{{ t(o.constraint) }}</div>
                    </template>
                    <span v-else class="hint">{{ writable ? t('Paused') : t('Read-only') }}</span>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="cf-card" v-if="doc.read_only.length" data-testid="cf-readonly-list">
          <h3>{{ t('Not editable here') }}</h3>
          <ul class="cf-reasons"><li v-for="r in doc.read_only" :key="r.name"><span class="mono">{{ r.name }}</span>: {{ t(r.reason) }}</li></ul>
        </div>

        <div class="cf-bar" v-if="writable && isAdmin">
          <button class="btn btn-primary" :disabled="busy || lockedByOp || !cfgHasEdits(edits)" data-testid="cf-preview" @click="makePreview">{{ t('Preview the change') }}</button>
          <button class="btn" :disabled="!cfgHasEdits(edits)" data-testid="cf-discard" @click="discard">{{ t('Discard edits') }}</button>
        </div>

        <!-- the exact change, before anything is written -->
        <div v-if="pv && kindOfPreview === 'apply'" class="cf-card" data-testid="cf-preview-card">
          <div class="cf-head"><h3>{{ t('Preview') }}</h3>
            <span :class="['pill', pv.refusals.length ? 'bad' : outdated || !writable ? 'warn' : 'ok']" data-testid="cf-preview-state">{{ pv.refusals.length ? t('Cannot be applied as it is') : outdated || !writable ? t('Preview again before approving') : t('Ready to approve') }}</span></div>
          <div v-if="outdated || view.preview.stale" class="cf-alert warn" data-testid="cf-outdated">{{ t('The host or the revision changed since this preview. Preview again before approving.') }}</div>
          <ul v-if="pv.refusals.length" class="cf-reasons bad" data-testid="cf-refusals"><li v-for="r in pv.refusals" :key="r">{{ cfgRecoveryText(r) }}</li></ul>
          <ul v-if="pv.warnings.length" class="cf-reasons" data-testid="cf-warnings"><li v-for="w in pv.warnings" :key="w">{{ w }}</li></ul>
          <div class="table-wrap" v-if="pv.options.length"><table class="cf-table" data-testid="cf-diff">
            <thead><tr><th>{{ t('Option') }}</th><th>{{ t('Action') }}</th><th>{{ t('Now') }}</th><th>{{ t('After') }}</th><th>{{ t('Where it comes from') }}</th></tr></thead>
            <tbody><tr v-for="o in pv.options" :key="o.name" :data-testid="`cf-pv-${o.name}`">
              <td :data-label="t('Option')" class="mono">{{ o.name }}</td>
              <td :data-label="t('Action')">{{ t(ACTION[o.action] || o.action) }}<div class="hint" v-if="o.reason">{{ o.reason }}</div></td>
              <td :data-label="t('Now')" class="mono">{{ cfgDisplayValue(o.name, o.effective) }}</td>
              <td :data-label="t('After')" class="mono">{{ cfgDisplayValue(o.name, o.after) }}</td>
              <td :data-label="t('Where it comes from')"><span :class="['pill', sourceView(o.source)[1]]">{{ sourceView(o.source)[0] }}</span><div class="hint mono" v-if="o.where">{{ o.where }}</div></td>
            </tr></tbody></table></div>

          <div v-if="expansions.length && isAdmin" class="cf-alert warn" data-testid="cf-expansion">
            <strong>{{ t('This extends what AdGuard Admin owns.') }}</strong> {{ t('These options are not in the adopted fragment yet. Adding them makes them AdGuard Admin options; your own files are not changed.') }}
            <label v-for="o in expansions" :key="o.name" class="cf-choice"><input type="checkbox" v-model="expand[o.name]" :data-testid="`cf-expand-${o.name}`" /> {{ t('Add {name} to the adopted fragment', { name: o.name }) }}</label>
            <button class="btn btn-sm" :disabled="busy" data-testid="cf-reexpand" @click="makePreview">{{ t('Preview again') }}</button>
          </div>
          <div v-if="conflicts.length && isAdmin" class="cf-alert warn" data-testid="cf-conflicts">
            <strong>{{ t('Your own file sets these.') }}</strong> {{ t('The managed value would take precedence because it is read later. Your file is not changed.') }}
            <label v-for="o in conflicts" :key="o.name" class="cf-choice"><input type="checkbox" v-model="override[o.name]" :data-testid="`cf-override-${o.name}`" /> {{ t('Let the managed value take precedence for {name}', { name: o.name }) }}</label>
            <button class="btn btn-sm" :disabled="busy" data-testid="cf-repreview" @click="makePreview">{{ t('Preview again') }}</button>
          </div>
          <div v-if="needsAck" class="cf-alert warn" data-testid="cf-opchanged">
            {{ t('Your own configuration files changed since this Unbound was adopted.') }}
            <label class="cf-choice"><input type="checkbox" v-model="ackChange" data-testid="cf-ack" /> {{ t('I have seen that, and want to continue from the files as they are now') }}</label>
          </div>

          <details class="cf-details" data-testid="cf-file">
            <summary>{{ t('The file before and after') }}</summary>
            <p class="hint">{{ t('Before') }} <span class="mono">{{ shortHash(pv.before_sha256) }}</span> → {{ t('after') }} <span class="mono">{{ shortHash(pv.after_sha256) }}</span></p>
            <div class="cf-two"><div><strong>{{ t('Before') }}</strong><pre class="cf-pre" data-testid="cf-before"><span v-for="(line, i) in diff.before" :key="i" :class="{ 'cf-removed': line.changed }">{{ line.text }}{{ '\n' }}</span></pre></div><div><strong>{{ t('After') }}</strong><pre class="cf-pre" data-testid="cf-after"><span v-for="(line, i) in diff.after" :key="i" :class="{ 'cf-added': line.changed }">{{ line.text }}{{ '\n' }}</span></pre></div></div>
          </details>
          <p class="hint" data-testid="cf-untouched">{{ t('{n} of your files are not changed.', { n: pv.untouched.length }) }} {{ pv.will_reload ? t('Unbound is reloaded, not restarted.') : '' }}</p>
          <p class="hint">{{ t('If anything fails, the previous file is restored and nothing is reported as applied until the running process shows the approved values.') }}</p>
          <div class="cf-bar" v-if="isAdmin">
            <button class="btn btn-primary" :disabled="busy || !approvable" data-testid="cf-approve" @click="doApprove">{{ t('Approve and apply') }}</button>
            <button class="btn" :disabled="busy" data-testid="cf-again" @click="makePreview">{{ t('Preview again') }}</button>
          </div>
        </div>
      </template>
      <p v-else-if="loaded" class="muted" data-testid="cf-none">{{ t('The agent has not given a configuration yet.') }}</p>
    </template>

    <!-- the operation, wherever it is shown -->
    <div v-if="shown && part === 'editor'" class="cf-card" data-testid="cf-op" :data-outcome="shown.outcome || 'open'">
      <div class="cf-head"><h3>{{ opOpen(shown) ? t('Change in progress') : t('Last change') }}</h3>
        <span :class="['pill', outcomeOf(shown)[1]]" data-testid="cf-outcome">{{ outcomeOf(shown)[0] }}</span></div>
      <ul class="cf-facts" data-testid="cf-facts">
        <li v-for="f in factsOf(shown)" :key="f.key" :data-testid="`cf-fact-${f.key}`"><span class="hint">{{ f.label }}</span> <span :class="['pill', f.tone]">{{ f.text }}</span></li>
      </ul>
      <p data-testid="cf-summary">{{ summaryOf(shown) }}</p>
      <ul v-if="(shown.problems || []).length" class="cf-reasons bad" data-testid="cf-problems"><li v-for="p in shown.problems" :key="p">{{ p }}</li></ul>
      <ul v-if="(shown.notes || []).length" class="cf-reasons"><li v-for="p in shown.notes" :key="p">{{ p }}</li></ul>
      <p class="hint" v-if="shown.changes?.length">{{ t('Options') }}: <span class="mono">{{ shown.changes.join(', ') }}</span></p>
    </div>

    <!-- ---------------------------------------------------------------- Management tab -->
    <template v-if="part === 'history'">
      <div class="cf-card" data-testid="cf-revisions">
        <h3>{{ t('Configuration revisions') }}</h3>
        <p v-if="!doc" class="muted">{{ view?.refusal ? t(view.refusal.text) : t('No configuration is managed on this server.') }}</p>
        <template v-else>
          <p class="hint">{{ revisionLine }} · <span class="mono">{{ doc.target_path }}</span> · {{ t('file') }} <span class="mono">{{ shortHash(doc.file_sha256) }}</span></p>
          <ul class="cf-hist" data-testid="cf-hist"><li v-for="(h, i) in doc.history.slice().reverse()" :key="i"><span class="hint">{{ h.at }}</span> {{ h.action }} · {{ h.result }}<span v-if="h.detail" class="hint"> · {{ h.detail }}</span></li>
            <li v-if="!doc.history.length" class="muted">{{ t('No revisions yet.') }}</li></ul>
          <div v-if="writable && isAdmin && doc.revision > 0" class="cf-bar">
            <button class="btn" :disabled="busy || lockedByOp" data-testid="cf-rollback" @click="rollbackPreview">{{ t('Restore the previous revision') }}</button>
          </div>
          <div v-if="pv && kindOfPreview === 'rollback'" class="cf-card" data-testid="cf-rollback-card">
            <h3>{{ t('Restore the previous revision') }}</h3>
            <p class="hint">{{ t('Revision {n}', { n: pv.base_revision }) }} → {{ t('Revision {n}', { n: pv.base_revision + 1 }) }} · {{ t('The previous file contents become a new revision.') }}</p>
            <div v-if="outdated || view.preview.stale" class="cf-alert warn" data-testid="cf-rollback-outdated">{{ t('The host or the revision changed since this preview. Preview again before approving.') }}</div>
            <ul v-if="pv.refusals.length" class="cf-reasons bad"><li v-for="r in pv.refusals" :key="r">{{ cfgRecoveryText(r) }}</li></ul>
            <ul v-if="pv.options.length" class="cf-reasons" data-testid="cf-rollback-summary"><li v-for="o in pv.options" :key="o.name"><strong>{{ o.name }}</strong>: {{ cfgDisplayValue(o.name, o.effective) }} → {{ cfgDisplayValue(o.name, o.after) }}</li></ul>
            <div v-if="needsAck" class="cf-alert warn"><label class="cf-choice"><input type="checkbox" v-model="ackChange" /> {{ t('Your own configuration files changed since this Unbound was adopted.') }} {{ t('I have seen that, and want to continue from the files as they are now') }}</label></div>
            <details class="cf-details" open><summary>{{ t('The file before and after') }}</summary>
              <div class="cf-two"><div><strong>{{ t('Before') }}</strong><pre class="cf-pre" data-testid="cf-before"><span v-for="(line, i) in diff.before" :key="i" :class="{ 'cf-removed': line.changed }">{{ line.text }}{{ '\n' }}</span></pre></div><div><strong>{{ t('After') }}</strong><pre class="cf-pre" data-testid="cf-after"><span v-for="(line, i) in diff.after" :key="i" :class="{ 'cf-added': line.changed }">{{ line.text }}{{ '\n' }}</span></pre></div></div></details>
            <p class="hint">{{ t('A restore goes through the same steps as any change: check, reload, compare the running process, and undo if it does not match.') }}</p>
            <div class="cf-bar" v-if="isAdmin"><button class="btn btn-primary" :disabled="busy || !approvable" data-testid="cf-approve-rollback" @click="doApprove">{{ t('Approve and restore') }}</button><button class="btn" :disabled="busy" data-testid="cf-cancel-rollback" @click="cancelPreview">{{ t('Cancel') }}</button></div>
          </div>
        </template>
      </div>
      <div class="cf-card" data-testid="cf-operations">
        <h3>{{ t('Change history') }}</h3>
        <ul class="cf-hist"><li v-for="o in (view?.operations || [])" :key="o.id" :data-testid="`cf-oprow-${o.outcome || 'open'}`">
          <span class="hint">{{ fmtDateTime(o.approved_at) }}</span> · {{ o.kind === 'rollback' ? t('Restore') : t('Change') }} · <span :class="['pill', outcomeOf(o)[1]]">{{ outcomeOf(o)[0] }}</span>
          <span class="hint"> · {{ t('approved by {name}', { name: o.approved_by }) }}</span><span class="hint mono" v-if="o.changes?.length"> · {{ o.changes.join(', ') }}</span></li>
          <li v-if="!(view?.operations || []).length" class="muted">{{ t('No configuration changes have been made from here.') }}</li></ul>
        <ul class="cf-reasons" data-testid="cf-never"><li v-for="n in (view?.never || [])" :key="n">{{ t('Never: {what}', { what: t(n) }) }}</li></ul>
      </div>
    </template>
  </section>
</template>

<style scoped>
.cf { min-width: 0; overflow-wrap: anywhere; display: flex; flex-direction: column; gap: 12px; }
.cf-card { min-width: 0; border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 16px; background: var(--surface, transparent); }
.cf-card h3 { font-size: 14px; margin: 0 0 6px; }
.cf-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
.cf-actions, .cf-bar { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
.cf-alert { border-radius: var(--radius); padding: 9px 13px; font-size: 13.5px; border: 1px solid var(--border); background: var(--hover); }
.cf-alert.bad { background: var(--red-light); color: var(--red); }
.cf-alert.warn { background: var(--amber-bg, var(--hover)); color: var(--amber-text, inherit); }
.cf-reasons { margin: 6px 0; padding-left: 18px; font-size: 13.5px; }
.cf-reasons.bad { color: var(--red); }
.cf-table th, .cf-table td { padding: 6px 10px; vertical-align: top; }
.cf-table input, .cf-table select { max-width: 140px; }
.cf-choice { display: flex; gap: 8px; align-items: center; justify-content: flex-start; margin-top: 6px; }
.cf-choice input[type="checkbox"] { width: auto; flex: none; margin: 0; }
.cf-details { margin: 8px 0; font-size: 13px; }
.cf-two { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr)); gap: 10px; }
.cf-pre { margin: 0; padding: 8px 10px; border: 1px solid var(--border); border-radius: var(--radius); font-size: 12px; overflow: auto; max-height: 260px; white-space: pre-wrap; overflow-wrap: anywhere; }
.cf-pre span { min-height: 1em; }
.cf-removed { background: var(--red-light); color: var(--red); }
.cf-added { background: var(--green-light); color: var(--green-dark); }
.cf-two > div { min-width: 0; }
.cf-facts { list-style: none; margin: 6px 0; padding: 0; display: flex; gap: 14px; flex-wrap: wrap; }
.cf-facts li { display: flex; gap: 6px; align-items: center; }
.cf-hist { list-style: none; margin: 6px 0; padding: 0; font-size: 13.5px; }
.cf-hist li { padding: 4px 0; border-top: 1px solid var(--border); }
.cf-gap { margin-left: 6px; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
.pill { display: inline-block; padding: 2px 9px; border-radius: 20px; font-size: 12px; font-weight: 600; background: var(--hover); color: var(--text-muted); white-space: nowrap; }
.pill.ok { background: var(--green-light); color: var(--green-dark); }
.pill.bad { background: var(--red-light); color: var(--red); }
.pill.warn { background: var(--amber-bg, var(--hover)); color: var(--amber-text, var(--text-muted)); }
.pill.neutral { background: var(--hover); color: var(--text); border: 1px solid var(--border); }
@media (max-width: 720px) {
  .cf .pill { white-space: normal; }
  .cf-table { width: 100%; }
  .cf-table thead { display: none; }
  .cf-table, .cf-table tbody, .cf-table tr, .cf-table td { display: block; }
  .cf-table tr { border-top: 1px solid var(--border); padding: 6px 0; }
  .cf-table td { border: 0; padding: 3px 4px; }
  .cf-table td::before { content: attr(data-label) ': '; color: var(--text-muted); font-size: 12px; }
  .cf-table input, .cf-table select { max-width: 100%; }
}
</style>
