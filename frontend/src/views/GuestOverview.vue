<script setup>
// What a guest sees on the Overview: whether the protection works and what the lists hold.
// Numbers only. No server names, addresses or settings.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import api from '../api'
import { t, localeTag } from '../i18n'

const data = ref(null)
const error = ref('')
let timer = null
const total = (kind) => (data.value?.lists || []).filter((l) => l.kind === kind).reduce((n, l) => n + (l.domains || 0), 0)
const newest = () => (data.value?.lists || []).map((l) => l.last_refresh).filter(Boolean).sort().pop()
const num = (n) => (n == null ? '—' : Number(n).toLocaleString(localeTag()))
const utcMs = (d) => new Date(d.endsWith('Z') || d.includes('+') ? d : d + 'Z').getTime()
function ago(d) {
  if (!d) return '—'
  const s = Math.max(0, (Date.now() - utcMs(d)) / 1000)
  return s < 90 ? t('just now') : s < 5400 ? t('{n} min ago', { n: Math.round(s / 60) }) : s < 129600 ? t('{n} h ago', { n: Math.round(s / 3600) }) : t('{n} d ago', { n: Math.round(s / 86400) })
}
async function load() {
  try { data.value = (await api.get('/guest/overview')).data; error.value = '' }
  catch (e) { error.value = e.response?.data?.detail || t('Could not load the overview') }
}
onMounted(() => { load(); timer = setInterval(load, 60000) })
onBeforeUnmount(() => clearInterval(timer))
</script>

<template>
  <div class="topbar"><h1>{{ t('Overview') }}</h1></div>
  <div class="content">
    <div v-if="error" class="alert alert-error">{{ error }}</div>
    <template v-if="data">
      <div v-if="data.backends || data.sources || data.lists.length" class="guest-stats">
        <div v-if="data.backends" class="guest-stat">
          <div class="n">{{ data.backends.online }}/{{ data.backends.total }}</div>
          <div class="l">{{ t('DNS backends online') }}</div>
        </div>
        <div v-if="data.sources" class="guest-stat">
          <div class="n">{{ data.sources.total - data.sources.failing }}/{{ data.sources.total }}</div>
          <div class="l">{{ t('List sources healthy') }}</div>
        </div>
        <template v-if="data.lists.length">
          <div class="guest-stat">
            <div class="n" style="color:var(--green-dark)">{{ num(total('blocklist')) }}</div>
            <div class="l">{{ t('Blocking rules') }}</div>
          </div>
          <div class="guest-stat">
            <div class="n" style="color:var(--blue)">{{ num(total('allowlist')) }}</div>
            <div class="l">{{ t('Exception rules') }}</div>
          </div>
          <div class="guest-stat">
            <div class="n">{{ ago(newest()) }}</div>
            <div class="l">{{ t('Last list refresh') }}</div>
          </div>
        </template>
      </div>
      <div v-if="data.lists.length || (!data.backends && !data.sources)" class="card">
        <table class="stack">
          <thead><tr><th>{{ t('List') }}</th><th>{{ t('Type') }}</th><th>{{ t('Rules') }}</th><th>{{ t('Last refresh') }}</th><th>{{ t('Added / removed') }}</th><th>{{ t('Status') }}</th></tr></thead>
          <tbody>
            <tr v-for="l in data.lists" :key="l.name">
              <td><strong>{{ l.name }}</strong></td>
              <td>{{ l.kind === 'allowlist' ? t('Allowlist') : t('Blocklist') }}</td>
              <td>{{ num(l.domains) }}</td>
              <td>{{ ago(l.last_refresh) }}</td>
              <td><span v-if="l.added != null" class="delta"><span class="delta-add">+{{ num(l.added) }}</span> / <span class="delta-rem">−{{ num(l.removed) }}</span></span><span v-else class="muted">—</span></td>
              <td><span class="badge" :class="l.in_use ? 'synced' : 'offline'">{{ l.in_use ? t('In use') : t('Not used') }}</span></td>
            </tr>
            <tr v-if="!data.lists.length"><td colspan="6" class="empty">{{ t('No lists are in use yet.') }}</td></tr>
          </tbody>
        </table>
      </div>
    </template>
  </div>
</template>
