<script setup>
// "Active operations" on the Overview (R6.2.2). Read-only: it reads /encrypted-dns/operations, which is
// built from state the agents already reported, and never reconciles, restarts or contacts an agent.
// Hidden while nothing is in progress; it still checks every 30 s so a new operation appears by itself.
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import api from '../api'
import { t } from '../i18n'
import { createPoller } from '../utils/poll'
import { opState, TYPE_LABEL, STAGE_LABEL, progressText, ageSeconds, ageText } from '../utils/operations'
import { PROTOCOL_LABEL } from '../utils/encrypted'

const data = ref(null)
const stale = ref(false)       // the last poll failed: what is shown is the last answer, and says so
const nowMs = ref(Date.now())
let tick = null

const ops = computed(() => data.value?.operations || [])
const poller = createPoller({
  read: async () => (await api.get('/encrypted-dns/operations')).data,
  isActive: () => ops.value.length > 0,
  onData: (d) => { data.value = d; stale.value = false },
  onError: () => { stale.value = true },
})
onMounted(() => { poller.start(); tick = setInterval(() => { nowMs.value = Date.now() }, 1000) })
onBeforeUnmount(() => { poller.stop(); if (tick) clearInterval(tick) })

const age = (iso) => { const a = ageText(ageSeconds(iso, nowMs.value)); return a ? t(a.key, { n: a.n }) : null }
const proto = (p) => PROTOCOL_LABEL[p] || p
const retryText = (r) => {
  if (!r?.held) return null
  const n = r.attempts
  const base = n === 1 ? t('Held after 1 attempt') : t('Held after {n} attempts', { n })
  return r.manual_retries ? `${base} · ${t('{n} manual retry', { n: r.manual_retries })}` : base
}
</script>

<template>
  <section v-if="ops.length" class="card active-ops" data-testid="active-operations" :aria-label="t('Active operations')">
    <div class="card-header">
      <h2>{{ t('Active operations') }}</h2>
      <span class="muted" role="status">
        <template v-if="stale">{{ t('Not refreshed: the last request failed. Showing the previous answer.') }}</template>
        <template v-else>{{ ops.length }}</template>
      </span>
    </div>
    <ul class="ops-list">
      <li v-for="o in ops" :key="`${o.type}-${o.zone_id}-${o.protocol}-${o.agent || ''}`" class="op" :data-testid="`op-${o.type}-${o.protocol || o.agent}`">
        <div class="op-head">
          <strong v-if="o.zone">{{ o.zone }} · {{ proto(o.protocol) }}</strong>
          <strong v-else>{{ t('Agent {name}', { name: o.agent }) }}</strong>
          <span class="muted">{{ t(TYPE_LABEL[o.type] || o.type) }}</span>
          <span class="badge" :class="opState(stale ? 'unknown' : o.state).cls" :data-testid="`op-state-${o.protocol || o.agent}`"><span class="dot"></span>{{ t(opState(stale ? 'unknown' : o.state).label) }}</span>
        </div>
        <div v-if="o.hostname" class="mono muted">{{ o.hostname }}:{{ o.port }}</div>
        <div v-if="progressText(o.progress)" class="op-progress" data-testid="op-progress">
          <div class="bar" role="progressbar" :aria-valuemin="0" :aria-valuemax="o.progress.total" :aria-valuenow="o.progress.done" :aria-label="t('Stages complete')">
            <span :style="{ width: o.progress.percent + '%' }"></span>
          </div>
          <span>{{ t('{done} of {total} stages complete — {percent}%', progressText(o.progress)) }}</span>
        </div>
        <div v-if="o.progress?.current" class="muted">{{ t('Current stage') }}: {{ t(STAGE_LABEL[o.progress.current] || o.progress.current) }}</div>
        <div v-if="o.reason" class="op-reason" data-testid="op-reason"><strong v-if="['blocked', 'failed'].includes(o.state)">{{ t('Why it is blocked') }}: </strong>{{ o.reason }}</div>
        <div v-if="o.affected?.length" class="muted">{{ t('Affected') }}: {{ o.affected.join(', ') }}</div>
        <div v-if="retryText(o.retry)" class="muted" data-testid="op-retry">{{ retryText(o.retry) }}</div>
        <div class="muted op-obs">
          <template v-if="o.last_observation?.observed_at">{{ t('Last runtime observation') }}: {{ age(o.last_observation.observed_at) }}</template>
          <template v-else-if="o.last_observation?.collected_at">{{ t('Last collected by the manager') }}: {{ age(o.last_observation.collected_at) }} · {{ t('no runtime observation reported') }}</template>
          <template v-else>{{ t('No observation yet') }}</template>
        </div>
        <router-link class="btn btn-sm" :to="o.link" :data-testid="`op-link-${o.protocol || o.agent}`">{{ t('Details') }}</router-link>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.ops-list { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 1px; background: var(--border); }
.op { background: var(--card); padding: 14px 16px; display: flex; flex-direction: column; gap: 6px; min-width: 0; }
.op-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.op-progress { display: flex; flex-direction: column; gap: 4px; }
.bar { height: 8px; border-radius: 4px; background: var(--border); overflow: hidden; }
.bar > span { display: block; height: 100%; background: var(--green); }
.op-reason { color: var(--text); overflow-wrap: anywhere; }
.op .btn { align-self: flex-start; margin-top: 4px; }
</style>
