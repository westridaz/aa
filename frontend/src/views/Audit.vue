<script setup>
// System → Audit log: who did what, and from where. Admins only.
import { computed, onMounted, ref, watch } from 'vue'
import { fmtDateTime } from '../format'
import api from '../api'
import { t } from '../i18n'
import TablePager from '../components/TablePager.vue'

const SIZE = 50
const items = ref([])
const total = ref(0)
const actions = ref({})
const page = ref(0)
const q = ref('')
const action = ref('')
const error = ref('')
const loading = ref(false)
let timer = null

const pages = computed(() => Math.max(1, Math.ceil(total.value / SIZE)))
const when = (s) => fmtDateTime(s.endsWith('Z') ? s : s + 'Z', { seconds: true })
const label = (a) => (actions.value[a] ? t(actions.value[a]) : a)

async function load() {
  loading.value = true; error.value = ''
  try {
    const { data } = await api.get('/audit', { params: { limit: SIZE, offset: page.value * SIZE, q: q.value, action: action.value } })
    items.value = data.items; total.value = data.total; actions.value = data.actions
  } catch (e) { error.value = e.response?.data?.detail || t('Something went wrong') } finally { loading.value = false }
}
watch(page, load)
watch(action, () => { page.value = 0; load() })
watch(q, () => { clearTimeout(timer); timer = setTimeout(() => { page.value = 0; load() }, 300) })
onMounted(load)
</script>

<template>
  <div class="topbar"><h1>{{ t('Audit log') }}</h1></div>
  <div class="content audit-page">
    <div class="card">
      <div class="card-header">
        <h2>{{ t('Who did what') }}</h2>
        <div class="flex" style="gap:8px;flex-wrap:wrap">
          <select v-model="action" :aria-label="t('What')">
            <option value="">{{ t('All actions') }}</option>
            <option v-for="(text, key) in actions" :key="key" :value="key">{{ t(text) }}</option>
          </select>
          <input v-model="q" type="search" :placeholder="t('Search name, address or detail')" :aria-label="t('Search')" />
        </div>
      </div>
      <div v-if="error" class="alert alert-error" style="margin:12px">{{ error }}</div>
      <div class="table-scroll">
        <table class="dest-table audit-table">
          <thead><tr><th>{{ t('When') }}</th><th>{{ t('Who') }}</th><th>{{ t('What') }}</th><th>{{ t('Target') }}</th><th>{{ t('Details') }}</th><th>{{ t('Address') }}</th></tr></thead>
          <tbody>
            <tr v-for="e in items" :key="e.id">
              <td class="when">{{ when(e.at) }}</td>
              <td><strong>{{ e.actor || '—' }}</strong></td>
              <td>{{ label(e.action) }}</td>
              <td>{{ e.target || '—' }}</td>
              <td class="muted">{{ e.detail }}</td>
              <td class="muted">{{ e.ip || '—' }}</td>
            </tr>
            <tr v-if="!items.length && !loading"><td colspan="6" class="muted" style="padding:18px">{{ t('Nothing recorded yet.') }}</td></tr>
          </tbody>
        </table>
      </div>
      <div class="backup-pager"><TablePager v-model:page="page" :pages="pages" :total="total" :size="SIZE" /></div>
    </div>
    <p class="muted small" style="margin-top:10px">{{ t('Entries are kept for a year. Restoring a backup brings back the log as it was in that backup.') }}</p>
  </div>
</template>
