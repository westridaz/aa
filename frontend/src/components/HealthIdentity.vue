<script setup>
// R6.2.7: the DoH gateway's readiness probe as an identified AdGuard Home client, and what is left out of AdGuard Home's own
// query log and statistics because of it. Everything shown is what the manager read back or the agent reported; a setting
// here records what the operator wants and the backends apply it on their next pass.
import { ref, computed, onMounted, onUnmounted } from 'vue'
import api from '../api'
import { t } from '../i18n'

const props = defineProps({ backends: { type: Array, required: true }, canConfigure: { type: Boolean, default: false }, zoneId: { type: [Number, String], required: true } })
const data = ref(null)
const error = ref('')
const saving = ref(false)
let timer = null

async function load() {
  try { data.value = (await api.get('/health-identity')).data; error.value = '' } catch (e) { error.value = e?.response?.data?.detail || String(e.message || e) }
}
async function change(key, value) {
  saving.value = true
  try { data.value = (await api.put('/health-identity', { [key]: value })).data; error.value = '' } catch (e) { error.value = e?.response?.data?.detail || String(e.message || e); await load() } finally { saving.value = false }
}
onMounted(() => { load(); timer = setInterval(() => { if (!document.hidden && !saving.value) load() }, 15000) })
onUnmounted(() => clearInterval(timer))

const s = computed(() => (data.value ? data.value.settings : null))
const rows = computed(() => (data.value ? data.value.servers : []).filter((r) => props.backends.some((b) => b.name === r.name)))

const IDENTITY = { identified: 'Identified', refused: 'Refused by AdGuard Home', unconfigured: 'Not identified' }
const CONFIG = { provisioned: 'Configured and verified', conflict: 'Conflict', blocked: 'Blocked by access lists', error: 'Not verified', off: 'Off' }
const LOG = { excluded: 'Excluded (verified in the query log)', leaking: 'Still logged', logged: 'Logged (exclusion off)', unknown: 'Not verified yet', log_disabled: 'AdGuard Home query log is off' }
const STATS = { configured: 'Excluded (client configuration verified)', counted: 'Counted (exclusion off)', unknown: 'Not verified yet' }
const tone = (ok) => (ok === true ? 'ok' : ok === false ? 'bad' : 'warn')
function view(r) {
  const st = r.status || {}
  const idn = (r.agent || {}).identity || 'unconfigured'
  return {
    identity: [t(IDENTITY[idn] || idn), tone(idn === 'identified' ? true : idn === 'refused' ? false : null)],
    config: [t(CONFIG[st.state] || 'Not checked yet'), tone(st.state === 'provisioned' ? true : ['conflict', 'blocked', 'error'].includes(st.state) ? false : null)],
    log: [t(LOG[st.querylog] || 'Not verified yet'), tone(st.querylog === 'excluded' || st.querylog === 'log_disabled' ? true : st.querylog === 'leaking' ? false : null)],
    stats: [t(STATS[st.statistics] || 'Not verified yet'), tone(st.statistics === 'configured' ? true : null)],
    reason: st.reason || st.querylog_reason || '',
  }
}
</script>

<template>
  <section class="hc" :data-testid="`hc-${zoneId}`" :aria-label="t('Health-check identity')">
    <div class="hc-head">
      <strong>{{ t('Health-check identity') }}</strong>
      <span class="muted hc-sub" v-if="data">{{ t('The DoH gateway asks its own AdGuard Home for the root NS record every {n} seconds as client {id}.', { n: data.interval_seconds, id: data.client_id }) }}</span>
    </div>
    <div v-if="error" class="hint" style="color:var(--red)" data-testid="hc-error">{{ error }}</div>
    <template v-if="s">
      <div class="hc-toggles">
        <label class="check"><input type="checkbox" :checked="s.enabled" :disabled="!canConfigure || saving" data-testid="hc-enabled" @change="change('enabled', $event.target.checked)" /> {{ t('Identify the probe') }}</label>
        <label class="check"><input type="checkbox" :checked="s.exclude_querylog" :disabled="!canConfigure || saving || !s.enabled" data-testid="hc-querylog" @change="change('exclude_querylog', $event.target.checked)" /> {{ t('Keep it out of the AdGuard Home query log') }}</label>
        <label class="check"><input type="checkbox" :checked="s.exclude_statistics" :disabled="!canConfigure || saving || !s.enabled" data-testid="hc-statistics" @change="change('exclude_statistics', $event.target.checked)" /> {{ t('Keep it out of the AdGuard Home statistics') }}</label>
      </div>
      <div class="hint">{{ t('Readiness monitoring keeps running either way. Client queries and other localhost queries are never excluded, and access lists and other clients are never changed.') }}</div>
      <div class="table-wrap" v-if="rows.length">
        <table class="hc-table" :data-testid="`hc-table-${zoneId}`">
          <thead><tr><th>{{ t('Backend') }}</th><th>{{ t('Probe') }}</th><th>{{ t('AdGuard Home client') }}</th><th>{{ t('Query log') }}</th><th>{{ t('Statistics') }}</th></tr></thead>
          <tbody>
            <tr v-for="r in rows" :key="r.server_id" :data-testid="`hc-row-${r.name}`">
              <td data-label="Backend"><strong>{{ r.name }}</strong></td>
              <td :data-label="t('Probe')"><span :class="['hc-pill', view(r).identity[1]]">{{ view(r).identity[0] }}</span></td>
              <td :data-label="t('AdGuard Home client')"><span :class="['hc-pill', view(r).config[1]]">{{ view(r).config[0] }}</span>
                <div class="hint" v-if="view(r).reason">{{ view(r).reason }}</div></td>
              <td :data-label="t('Query log')"><span :class="['hc-pill', view(r).log[1]]">{{ view(r).log[0] }}</span></td>
              <td :data-label="t('Statistics')"><span :class="['hc-pill', view(r).stats[1]]">{{ view(r).stats[0] }}</span></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else class="hint" data-testid="hc-none">{{ t('No backend of this zone has reported its probe yet.') }}</div>
    </template>
  </section>
</template>

<style scoped>
.hc { border: 1px solid var(--border); border-radius: var(--radius); padding: 10px 14px; margin-bottom: 12px; }
.hc-head { display: flex; flex-wrap: wrap; gap: 4px 12px; align-items: baseline; }
.hc-sub { font-size: 12.5px; }
.hc-toggles { display: flex; flex-wrap: wrap; gap: 6px 18px; margin: 8px 0 2px; }
.hc-toggles .check { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; }
.hc-toggles input { width: auto; margin: 0; }
.hc-table { margin-top: 6px; }
.hc-table th, .hc-table td { padding: 7px 10px; }
.hc-pill { display: inline-block; padding: 2px 9px; border-radius: 20px; font-size: 12px; font-weight: 600; background: var(--hover); color: var(--text-muted); }
.hc-pill.ok { background: var(--green-light); color: var(--green-dark); }
.hc-pill.bad { background: var(--red-light); color: var(--red); }
.hc-pill.warn { background: var(--amber-bg, var(--hover)); color: var(--amber-text, var(--text-muted)); }
@media (max-width: 720px) {
  .hc-table thead { display: none; }
  .hc-table, .hc-table tbody, .hc-table tr, .hc-table td { display: block; }
  .hc-table tr { border-top: 1px solid var(--border); padding: 6px 0; }
  .hc-table td { border: 0; padding: 3px 4px; }
  .hc-table td::before { content: attr(data-label) ': '; color: var(--text-muted); font-size: 12px; }
}
</style>
