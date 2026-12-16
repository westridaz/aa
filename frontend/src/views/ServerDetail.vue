<script setup>
// The details page of one DNS server. R6.3 C1 adds the Resolver (Unbound) tab for agent-managed servers; there was no
// details page before, so the first tab only gathers what the servers list already knows.
import { ref, computed, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import api from '../api'
import { fmtDateTime } from '../format'
import UnboundResolver from '../components/UnboundResolver.vue'
import ZoneBadge from '../components/ZoneBadge.vue'
import { t } from '../i18n'

const route = useRoute()
const router = useRouter()
const id = computed(() => Number(route.params.id))
const server = ref(null)
const zones = ref([])
const agents = ref([])
const loaded = ref(false)
const error = ref('')

const tabs = computed(() => [
  { id: 'overview', title: 'Overview' },
  ...(server.value && server.value.agent_id ? [{ id: 'resolver', title: 'Resolver (Unbound)' }] : []),
])
const tab = computed(() => (tabs.value.some((x) => x.id === route.query.tab) ? route.query.tab : 'overview'))
function pick(x) { router.replace({ query: { ...route.query, tab: x } }) }

onMounted(async () => {
  try {
    const [s, z, a] = await Promise.all([api.get('/servers'), api.get('/zones'), api.get('/agents')])
    server.value = s.data.find((x) => x.id === id.value) || null
    zones.value = z.data
    agents.value = a.data
    if (!server.value) error.value = t('Server not found')
  } catch (e) { error.value = e?.response?.data?.detail || String(e.message || e) } finally { loaded.value = true }
})
const zone = computed(() => zones.value.find((z) => z.id === server.value?.zone_id))
const agent = computed(() => agents.value.find((a) => a.id === server.value?.agent_id))
</script>

<template>
  <div>
    <div class="topbar">
      <div>
        <router-link to="/servers" class="muted">← {{ t('Servers') }}</router-link>
        <h1 data-testid="sd-title">{{ server ? server.name : t('Server') }}</h1>
      </div>
    </div>
    <p v-if="error" class="hint" style="color:var(--red)" data-testid="sd-error">{{ error }}</p>
    <template v-if="server">
      <nav class="seg settings-tabs" role="tablist" :aria-label="t('Server sections')">
        <button v-for="x in tabs" :key="x.id" type="button" role="tab" class="seg-btn wide" :class="{ on: tab === x.id }"
                :aria-selected="tab === x.id" :data-testid="`sd-tab-${x.id}`" @click="pick(x.id)">{{ t(x.title) }}</button>
      </nav>
      <section v-show="tab === 'overview'" class="card" style="margin-top:12px">
        <div class="card-body">
          <dl class="sd-dl" data-testid="sd-overview">
            <dt>{{ t('Name') }}</dt><dd>{{ server.name }}</dd>
            <dt>{{ t('Address') }}</dt><dd class="mono">{{ server.url }}</dd>
            <dt>{{ t('Zone') }}</dt><dd><ZoneBadge v-if="zone" :id="zone.id" :label="zone.name" /><span v-else>—</span></dd>
            <dt>{{ t('Host') }}</dt><dd>{{ agent ? agent.name : t('Not managed by an agent') }}</dd>
            <dt>{{ t('AdGuard Home version') }}</dt><dd>{{ server.version || '—' }}</dd>
            <dt>{{ t('Last synced') }}</dt><dd>{{ server.last_synced ? fmtDateTime(server.last_synced) : '—' }}</dd>
          </dl>
        </div>
      </section>
      <section v-if="server.agent_id" v-show="tab === 'resolver'" class="card" style="margin-top:12px">
        <div class="card-body"><UnboundResolver v-if="tab === 'resolver'" :server-id="server.id" /></div>
      </section>
    </template>
  </div>
</template>

<style scoped>
.sd-dl { display: grid; grid-template-columns: minmax(130px, 220px) 1fr; gap: 8px 14px; margin: 0; font-size: 14px; }
.sd-dl dt { color: var(--text-muted); }
.sd-dl dd { margin: 0; overflow-wrap: anywhere; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
@media (max-width: 720px) { .sd-dl { grid-template-columns: 1fr; gap: 0; } .sd-dl dt { margin-top: 8px; } }
</style>
