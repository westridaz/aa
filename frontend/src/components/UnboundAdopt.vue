<script setup>
// R6.3 C3: adopt an EXISTING Unbound. Two levels only: observe (nothing is written) or one fragment file with a few options that
// take effect on a reload. Nothing is sent until an administrator approves the exact preview; the operator's own files are never
// changed, Unbound is never restarted, and certificates, listeners and AdGuard Home upstreams are never touched.
import { ref, computed, onMounted, onBeforeUnmount, watch } from 'vue'
import api from '../api'
import { fmtDateTime } from '../format'
import { useAuth } from '../stores/auth'
import { t } from '../i18n'
import { adoptStatus, adoptRequest, canApprove, optionStatus, ADOPT_OPTIONS, shortHash, releaseLabel, lastOutcome, effectiveValue, optionSource, SOURCE_LABEL } from '../utils/unbound'

// `settings` is the last DISCOVERY observation (read-only facts); nothing on this page is measured by an active test.
const props = defineProps({ serverId: { type: [Number, String], required: true }, settings: { type: Object, default: null } })
const emit = defineEmits(['changed', 'view'])
const auth = useAuth()
const d = ref(null)
const error = ref('')
const busy = ref(false)
const level = ref('observe')
const picked = ref({})
const override = ref({})
let timer = null

const base = () => `/servers/${props.serverId}/unbound/adopt`
async function load() {
  try { d.value = (await api.get(base())).data; error.value = '' } catch (e) { error.value = e?.response?.data?.detail || String(e.message || e) }
}
async function act(fn) {
  busy.value = true
  try { d.value = (await fn()).data; error.value = ''; emit('changed') } catch (e) { error.value = e?.response?.data?.detail || String(e.message || e) } finally { busy.value = false }
}
const makePreview = () => act(() => api.post(`${base()}/preview`, adoptRequest(level.value, picked.value, override.value)))
const approve = () => act(() => api.post(`${base()}/apply`, { preview_hash: d.value.preview.response.preview_hash }))
const rollback = () => act(() => api.post(`${base()}/rollback`))
const release = (removeFragment) => act(() => api.post(`${base()}/release`, { remove_fragment: removeFragment }))

onMounted(() => { load().then(() => { timer = setInterval(load, 30000) }) })
onBeforeUnmount(() => clearInterval(timer))
watch(() => props.serverId, load)

const isAdmin = computed(() => auth.isAdmin)
const pv = computed(() => d.value?.preview?.response || null)
const st = computed(() => adoptStatus(d.value?.status?.state || d.value?.state))
const approvable = computed(() => canApprove(d.value))
const conflicts = computed(() => (pv.value?.options || []).filter((o) => o.status === 'conflict'))
const visible = computed(() => d.value && (d.value.available || d.value.adopted || d.value.history?.length || d.value.refusal?.code === 'agent_lacks_capability'))
function picks(name, def) { if (picked.value[name] === undefined) picked.value[name] = def; else delete picked.value[name] }
const TONE = { ok: 'ok', warn: 'warn', bad: 'bad', neutral: 'neutral' }
// What happened last: a successful release or rollback is never shown as a failure.
const outcome = computed(() => lastOutcome(d.value, busy.value))
const showOutcome = computed(() => d.value && outcome.value.kind !== 'none' && !error.value)
const keptFragment = computed(() => outcome.value.kind === 'released' && /kept/.test(outcome.value.title))
const allSame = computed(() => !!pv.value && pv.value.options.length > 0 && pv.value.options.every((o) => o.status === 'same'))
watch([() => d.value?.status?.state, () => d.value?.state, outcome], () => {
  if (d.value) emit('view', { state: d.value.state, status: d.value.status?.state || '', level: d.value.level, outcome: outcome.value })
}, { immediate: true })
const eff = (name) => effectiveValue(name, props.settings)
const srcOf = (o) => t(SOURCE_LABEL[optionSource(o)])
</script>

<template>
  <section v-if="visible" class="ua" data-testid="ua-root" :aria-label="t('Adopt this Unbound')">
    <div v-if="error" class="ua-alert bad" role="alert" data-testid="ua-error">{{ error }}</div>

    <div v-if="showOutcome" :class="['ua-alert', outcome.tone]" role="status" data-testid="ua-outcome" :data-kind="outcome.kind">
      <strong>{{ t(outcome.title) }}</strong> {{ t(outcome.text) }}
      <ul v-if="outcome.problems && outcome.problems.length"><li v-for="p in outcome.problems" :key="p">{{ p }}</li></ul>
    </div>

    <!-- adopted: what the host is, and what the agent last saw -->
    <div v-if="d.adopted" class="ua-card" data-testid="ua-adopted">
      <div class="ua-head">
        <h3>{{ t('Adopted Unbound') }}</h3>
        <span :class="['pill', TONE[st[1]]]" data-testid="ua-status">{{ t(st[0]) }}</span>
        <span class="muted" v-if="d.status?.at">{{ t('Checked {time}', { time: fmtDateTime(d.status.at) }) }}</span>
      </div>
      <p class="hint">{{ d.level === 'fragment' ? t('This is still your Unbound. AdGuard Admin owns one file with the options below; every other file is yours and is unchanged.') : t('This is still your Unbound. Nothing on the host was changed; the observation is recorded and changes to your files are reported.') }}</p>
      <ul v-if="d.status?.reasons?.length" class="ua-reasons" data-testid="ua-reasons"><li v-for="r in d.status.reasons" :key="r">{{ r }}</li></ul>
      <dl v-if="d.record">
        <dt>{{ t('Adopted by') }}</dt><dd>{{ d.record.approved_by }} · {{ fmtDateTime(d.record.adopted_at) }}</dd>
        <template v-if="d.level === 'fragment'">
          <dt>{{ t('Options managed') }}</dt><dd class="mono" data-testid="ua-managed">{{ Object.entries(d.record.options).map(([k, v]) => `${k}: ${v}`).join(', ') }}</dd>
          <dt>{{ t('Fragment fingerprint') }}</dt><dd class="mono">{{ shortHash(d.record.fragment_sha256) }}</dd>
          <dt>{{ t('Rollback record before the change') }}</dt><dd class="mono" data-testid="ua-backup">{{ d.record.backup.files }} {{ t('files fingerprinted') }} · {{ shortHash(d.record.backup.sha256) }}</dd>
        </template>
      </dl>
      <p class="hint">{{ t('Drift and changes to your own files are reported here and never repaired automatically.') }}</p>
      <p v-if="d.level === 'fragment'" class="hint" data-testid="ua-release-help">{{ t('Releasing keeps the fragment file exactly as it is, still in effect, and does not reload Unbound. It becomes your file: it is no longer checked or repaired, whatever its first line says. Releasing and removing deletes only that file.') }}</p>
      <p v-else class="hint" data-testid="ua-release-help">{{ t('Releasing only deletes the record. Nothing was written to the host, so nothing is removed.') }}</p>
      <div class="ua-actions" v-if="isAdmin">
        <button v-if="d.level === 'fragment'" class="btn" :disabled="busy" data-testid="ua-rollback" @click="rollback">{{ t('Roll back to before the adoption') }}</button>
        <button class="btn" :disabled="busy" data-testid="ua-release" @click="release(false)">{{ t(releaseLabel(d.level)) }}</button>
        <button v-if="d.level === 'fragment'" class="btn" :disabled="busy" data-testid="ua-release-remove" @click="release(true)">{{ t('Release and remove the fragment file') }}</button>
      </div>
    </div>

    <!-- offer + preview -->
    <template v-else>
      <div class="ua-card" data-testid="ua-offer">
        <h3>{{ t('Adopt this Unbound') }}</h3>
        <p class="hint" v-if="d.refusal" data-testid="ua-refusal">{{ t(d.refusal.text) }}</p>
        <template v-else>
          <p class="hint">{{ t('Optional. Choose how much AdGuard Admin may do with the Unbound that is already running here. You see the exact change first, and nothing happens until you approve it.') }}</p>
          <ul class="ua-never" data-testid="ua-never">
            <li>{{ t('It never restarts Unbound, never edits your files, never replaces a certificate and never changes a listener, a port or an AdGuard Home upstream.') }}</li>
            <li>{{ t('A rollback record is taken first: the fingerprints of your files, never their contents or keys. If anything is wrong after the reload, the change is undone automatically.') }}</li>
          </ul>
          <fieldset class="ua-levels" :disabled="busy || !isAdmin">
            <legend>{{ t('Level') }}</legend>
            <label class="ua-choice"><input type="radio" v-model="level" value="observe" data-testid="ua-level-observe" />
              <span><strong>{{ t('Observe only') }}</strong><span class="hint">{{ t('Nothing is written to the host.') }}</span></span></label>
            <label class="ua-choice"><input type="radio" v-model="level" value="fragment" data-testid="ua-level-fragment" />
              <span><strong>{{ t('Manage a few options in one fragment file') }}</strong><span class="hint">{{ t('Applied with a reload, never a restart.') }}</span></span></label>
          </fieldset>
          <fieldset v-if="level === 'fragment'" class="ua-opts" :disabled="busy || !isAdmin" data-testid="ua-options">
            <legend>{{ t('Options') }}</legend>
            <p class="hint ua-opts-help" data-testid="ua-opts-help">{{ t('Current values are from the last discovery. Whether a value is set in your files or is Unbound\'s default is shown in the preview, which reads your files.') }}</p>
            <div class="ua-opt ua-opt-head" aria-hidden="true"><span></span><span>{{ t('Option') }}</span><span>{{ t('Current') }}</span><span>{{ t('Value to write') }}</span></div>
            <div v-for="[name, label, kind, def] in ADOPT_OPTIONS" :key="name" class="ua-opt" :class="{ on: picked[name] !== undefined }">
              <input type="checkbox" :id="`ua-chk-${name}`" :checked="picked[name] !== undefined" :data-testid="`ua-pick-${name}`" @change="picks(name, def)" />
              <label :for="`ua-chk-${name}`" class="ua-opt-name"><span>{{ t(label) }}</span> <code>{{ name }}</code></label>
              <span class="ua-cur" :data-testid="`ua-cur-${name}`"><span class="ua-lbl">{{ t('Current') }}: </span>{{ eff(name).known ? eff(name).text : t('not reported by discovery') }}</span>
              <span v-if="picked[name] !== undefined" class="ua-val">
                <select v-if="picked[name] !== undefined && kind === 'yesno'" v-model="picked[name]" :data-testid="`ua-val-${name}`" :aria-label="name"><option value="yes">yes</option><option value="no">no</option></select>
                <input v-else-if="picked[name] !== undefined" v-model="picked[name]" :data-testid="`ua-val-${name}`" :aria-label="name" :inputmode="kind === 'int' ? 'numeric' : 'text'" />
              </span>
            </div>
          </fieldset>
          <button v-if="isAdmin" class="btn btn-primary" :disabled="busy || (level === 'fragment' && !Object.keys(picked).length)" data-testid="ua-preview" @click="makePreview">{{ t('Preview the change') }}</button>
          <p v-else class="hint">{{ t('Only an administrator can adopt an Unbound.') }}</p>
        </template>
      </div>

      <div v-if="pv" class="ua-card" data-testid="ua-preview-card">
        <div class="ua-head">
          <h3>{{ t('Preview') }}</h3>
          <span :class="['pill', pv.refusals.length ? 'bad' : 'ok']" data-testid="ua-preview-state">{{ pv.refusals.length ? t('Cannot be adopted as it is') : t('Ready to approve') }}</span>
          <span class="muted">{{ t('Fingerprint {hash}', { hash: shortHash(pv.preview_hash) }) }}</span>
        </div>
        <div v-if="d.preview.stale || d.preview_outdated" class="ua-alert warn" data-testid="ua-outdated">{{ t('The host changed since this preview. Preview again before approving.') }}</div>
        <ul v-if="pv.refusals.length" class="ua-reasons bad" data-testid="ua-refusals"><li v-for="r in pv.refusals" :key="r">{{ r }}</li></ul>
        <div class="ua-tablewrap" v-if="pv.options.length"><table class="ua-table" data-testid="ua-diff">
          <thead><tr><th>{{ t('Option') }}</th><th>{{ t('Now') }}</th><th>{{ t('After') }}</th><th>{{ t('Result') }}</th></tr></thead>
          <tbody>
            <tr v-for="o in pv.options" :key="o.name" :data-testid="`ua-opt-${o.name}`">
              <td class="mono">{{ o.name }}</td>
              <td class="mono">{{ o.current || '—' }}<div class="hint" :data-testid="`ua-src-${o.name}`">{{ srcOf(o) }}</div></td><td class="mono">{{ o.requested }}</td>
              <td><span :class="['pill', optionStatus(o.status)[1]]">{{ t(optionStatus(o.status)[0]) }}</span><div class="hint" v-if="o.where">{{ o.where }}</div></td>
            </tr>
          </tbody>
        </table></div>
        <p v-if="allSame" class="ua-alert warn" data-testid="ua-noop">{{ t('Every requested option is already in effect, so there is nothing to write. Pick a different value, or leave this Unbound as it is.') }}</p>
        <div v-if="conflicts.length && isAdmin" class="ua-alert warn" data-testid="ua-conflicts">
          <p>{{ t('These options are set in your own files. Those files are not changed, so without your explicit approval the fragment would not take effect. Allow it for each option below, then preview again.') }}</p>
          <label v-for="o in conflicts" :key="o.name" class="ua-choice ua-ov"><input type="checkbox" v-model="override[o.name]" :data-testid="`ua-override-${o.name}`" />
            <span>{{ t('Let the fragment replace the value in my files for') }} <code>{{ o.name }}</code> <span class="hint">({{ o.current }} → {{ o.requested }}, {{ o.where }})</span></span></label>
          <button class="btn" :disabled="busy" data-testid="ua-repreview" @click="makePreview">{{ t('Preview again') }}</button>
        </div>
        <div v-if="pv.fragment" data-testid="ua-fragment">
          <p class="hint">{{ t('The only file that will be written:') }} <code>{{ pv.fragment_path }}</code></p>
          <pre class="ua-pre">{{ pv.fragment }}</pre>
        </div>
        <p v-if="pv.duplicates.length" class="hint" data-testid="ua-dups">{{ t('Options set more than once in your files: {names}', { names: pv.duplicates.map((x) => x.option).join(', ') }) }}</p>
        <p class="hint">{{ pv.will_reload ? t('Applied with a reload. No restart: the process, its listeners and its certificates stay as they are.') : t('Nothing is written to the host.') }}
          {{ t('{n} of your files are not changed.', { n: pv.untouched.length }) }}</p>
        <details v-if="pv.untouched.length"><summary>{{ t('Your files (unchanged)') }}</summary>
          <ul class="ua-files"><li v-for="u in pv.untouched" :key="u.path" class="mono">{{ u.path }} · {{ shortHash(u.sha256) }}</li></ul>
        </details>
        <div class="ua-actions" v-if="isAdmin">
          <button class="btn btn-primary" :disabled="busy || !approvable" data-testid="ua-approve" @click="approve">{{ pv.level === 'observe' ? t('Approve and record') : t('Approve and adopt') }}</button>
          <button class="btn" :disabled="busy" data-testid="ua-again" @click="makePreview">{{ t('Preview again') }}</button>
        </div>
      </div>

    </template>

    <details v-if="d.history?.length" class="ua-card" data-testid="ua-history">
      <summary>{{ t('History') }}</summary>
      <ul class="ua-files"><li v-for="h in d.history" :key="h.at + h.action">{{ fmtDateTime(h.at) }} · {{ h.by }} · {{ h.action }}: {{ h.result }}<span v-if="h.detail" class="hint"> — {{ h.detail }}</span></li></ul>
    </details>
  </section>
</template>

<style scoped>
.ua { display: flex; flex-direction: column; gap: 12px; }
.ua-card { border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 16px; }
.ua-card h3 { font-size: 14px; margin: 0 0 6px; }
.ua-head { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.ua-head h3 { margin: 0; }
.ua-never { margin: 6px 0 10px; padding-left: 18px; font-size: 13.5px; }
.ua-levels { border: 0; padding: 0; margin: 0 0 10px; display: grid; gap: 8px; font-size: 13.5px; }
.ua-levels legend { font-size: 13px; color: var(--text-muted); padding: 0; margin-bottom: 4px; }
.ua-choice { display: grid; grid-template-columns: auto 1fr; gap: 0 8px; align-items: start; cursor: pointer; }
.ua-choice input { margin: 3px 0 0; }
.ua-choice .hint { display: block; }
.ua-ov { margin: 6px 0; }
.ua-opts { border: 1px solid var(--border); border-radius: var(--radius); margin: 0 0 10px; padding: 8px 12px 10px; display: grid; gap: 2px; min-width: 0; }
.ua-opts legend { font-size: 13px; padding: 0 6px; color: var(--text-muted); }
.ua-opts-help { margin: 0 0 4px; }
.ua-opt { display: grid; grid-template-columns: auto minmax(0, 1fr) minmax(110px, 150px) 120px; gap: 8px 12px; align-items: center; padding: 4px 0; font-size: 13.5px; border-top: 1px solid var(--border); }
.ua-opt-head { border-top: 0; font-size: 12px; color: var(--text-muted); padding-bottom: 0; }
.ua-opt input[type='checkbox'] { margin: 0; }
.ua-opt-name { cursor: pointer; overflow-wrap: anywhere; }
.ua-opt-name code { margin-left: 4px; color: var(--text-muted); }
.ua-cur { color: var(--text-muted); }
.ua-lbl { display: none; }
.ua-val input, .ua-val select { width: 100%; box-sizing: border-box; }
.ua-tablewrap { overflow-x: auto; }
.ua-table { width: 100%; border-collapse: collapse; font-size: 13.5px; margin: 8px 0; }
.ua-table th, .ua-table td { text-align: left; padding: 5px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
.ua-pre { background: var(--hover); border-radius: var(--radius); padding: 10px 12px; overflow-x: auto; font-size: 12.5px; margin: 6px 0; }
.ua-reasons { margin: 6px 0; padding-left: 18px; font-size: 13.5px; overflow-wrap: anywhere; }
.ua-reasons.bad { color: var(--red); }
.ua-files { list-style: none; margin: 6px 0 0; padding: 0; font-size: 12.5px; display: grid; gap: 3px; overflow-wrap: anywhere; }
.ua-ov { display: inline-flex; gap: 6px; margin: 4px 14px 4px 0; }
.ua-actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 8px; }
.ua-alert { border-radius: var(--radius); padding: 9px 13px; font-size: 13.5px; border: 1px solid var(--border); overflow-wrap: anywhere; }
.ua-alert.warn { background: var(--amber-bg, var(--hover)); color: var(--amber-text, inherit); }
.ua-alert.ok { background: var(--green-light); color: var(--green-dark); }
.ua-alert.bad { background: var(--red-light); color: var(--red); }
dl { display: grid; grid-template-columns: minmax(130px, 34%) 1fr; gap: 5px 12px; margin: 6px 0; font-size: 13.5px; }
dt { color: var(--text-muted); }
dd { margin: 0; overflow-wrap: anywhere; }
.mono, code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
.pill { display: inline-block; padding: 2px 9px; border-radius: 20px; font-size: 12px; font-weight: 600; background: var(--hover); color: var(--text-muted); white-space: nowrap; }
.pill.ok { background: var(--green-light); color: var(--green-dark); }
.pill.bad { background: var(--red-light); color: var(--red); }
.pill.warn { background: var(--amber-bg, var(--hover)); color: var(--amber-text, var(--text-muted)); }
.pill.neutral { background: var(--hover); color: var(--text); border: 1px solid var(--border); }
@media (max-width: 720px) {
  dl { grid-template-columns: 1fr; gap: 0; } dt { margin-top: 6px; } .ua-table { font-size: 12.5px; }
  .ua-opt { grid-template-columns: auto minmax(0, 1fr); }
  .ua-opt-head { display: none; }
  .ua-cur, .ua-val { grid-column: 2; }
  .ua-lbl { display: inline; }
}
</style>
