<script setup>
// Guide: the "which list suits you" table shown under the lists on the sign-in page.
import ListsNav from '../components/ListsNav.vue'
import { ref, onMounted } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import { t, localeTag } from '../i18n'

const num = (n) => (n == null ? '—' : Number(n).toLocaleString(localeTag()))

const auth = useAuth()
const guide = ref(null)
const lists = ref([])
const error = ref('')
const msg = ref('')
const saving = ref(false)

async function load() {
  try { guide.value = (await api.get('/lists/guide')).data; error.value = '' }
  catch (e) { error.value = e.response?.data?.detail || t('Could not load the guide') }
}
onMounted(async () => {
  load()
  try { lists.value = (await api.get('/lists')).data } catch { /* the picker stays empty */ }
})
const pickList = (r) => {
  const l = lists.value.find((x) => x.id === r.list_id)
  if (l && !r.name.trim()) r.name = l.name
}

const add = () => guide.value.rows.push({ name: '', url: '', best_for: '', risk: '', list_id: null })
const remove = (i) => guide.value.rows.splice(i, 1)
function move(i, d) {
  const rows = guide.value.rows
  const j = i + d
  if (j < 0 || j >= rows.length) return
  ;[rows[i], rows[j]] = [rows[j], rows[i]]
}
async function save() {
  saving.value = true; error.value = ''; msg.value = ''
  try {
    guide.value = (await api.put('/lists/guide', guide.value)).data
    msg.value = t('Saved. The sign-in page shows it now.')
  } catch (e) { error.value = e.response?.data?.detail || t('Save failed') } finally { saving.value = false }
}
</script>

<template>
  <ListsNav />
  <div class="topbar"><h1>{{ t('Guide') }}</h1></div>
  <div class="content">
    <div v-if="error" class="alert alert-error" @click="error = ''">{{ error }}</div>
    <div v-if="msg" class="alert alert-success" @click="msg = ''">{{ msg }}</div>

    <div v-if="guide" class="card">
      <div class="card-header">
        <h2>{{ t('Sign-in table') }}</h2>
        <label class="checkbox-row" style="font-weight:500;margin:0">
          <input type="checkbox" v-model="guide.enabled" :disabled="!auth.can('lists')" /> {{ t('Show on the sign-in page') }}
        </label>
      </div>
      <div class="card-body">
        <details class="guide-rename">
          <summary>{{ t('Rename the columns') }}</summary>
          <div class="guide-cols">
            <div class="form-row" v-for="(c, i) in guide.columns" :key="i">
              <label>{{ t('Column {n}', { n: i + 1 }) }}</label>
              <input v-model="guide.columns[i]" maxlength="40" :disabled="!auth.can('lists')" />
            </div>
          </div>
        </details>

        <div class="guide-grid guide-head" aria-hidden="true">
          <span>{{ guide.columns[0] }}</span><span>{{ t('Our list (optional)') }}</span><span>{{ t('Link (optional)') }}</span>
          <span>{{ guide.columns[2] }}</span><span>{{ guide.columns[3] }}</span><span></span>
        </div>
        <div v-for="(r, i) in guide.rows" :key="i" class="guide-grid guide-line">
          <input v-model="r.name" maxlength="60" :placeholder="guide.columns[0]" :aria-label="guide.columns[0]" :disabled="!auth.can('lists')" />
          <select v-model="r.list_id" :aria-label="t('Our list (optional)')" :title="r.list_id ? `${num(r.list_domains)} ${t('rules')}` : ''" :disabled="!auth.can('lists')" @change="pickList(r)">
            <option :value="null">{{ t('None') }}</option>
            <optgroup :label="t('Blocklists')"><option v-for="l in lists.filter((x) => x.kind === 'blocklist')" :key="l.id" :value="l.id">{{ l.name }}</option></optgroup>
            <optgroup :label="t('Allowlists')"><option v-for="l in lists.filter((x) => x.kind === 'allowlist')" :key="l.id" :value="l.id">{{ l.name }}</option></optgroup>
          </select>
          <input v-model="r.url" class="mono" placeholder="https://" :aria-label="t('Link (optional)')" :disabled="!auth.can('lists')" />
          <div class="guide-grow"><textarea v-model="r.best_for" rows="1" maxlength="500" :aria-label="guide.columns[2]" :disabled="!auth.can('lists')"></textarea></div>
          <div class="guide-grow"><textarea v-model="r.risk" rows="1" maxlength="400" :aria-label="guide.columns[3]" :disabled="!auth.can('lists')"></textarea></div>
          <div v-if="auth.can('lists')" class="guide-actions">
            <button class="btn btn-sm" type="button" :disabled="i === 0" :aria-label="t('Move up')" @click="move(i, -1)">↑</button>
            <button class="btn btn-sm" type="button" :disabled="i === guide.rows.length - 1" :aria-label="t('Move down')" @click="move(i, 1)">↓</button>
            <button class="btn btn-sm btn-danger" type="button" :aria-label="t('Remove')" :title="t('Remove')" @click="remove(i)">✕</button>
          </div>
        </div>
        <div v-if="!guide.rows.length" class="empty">{{ t('No rows yet.') }}</div>

        <div v-if="auth.can('lists')" class="flex" style="gap:8px;margin-top:14px">
          <button class="btn" type="button" @click="add">{{ t('+ Add row') }}</button>
          <button class="btn btn-primary" type="button" :disabled="saving" @click="save">{{ saving ? t('Saving…') : t('Save') }}</button>
          <span class="muted" style="align-self:center;font-size:13px">{{ t('Click a text box to see all of it.') }}</span>
        </div>
        <p class="muted" style="margin:12px 0 0;font-size:13px">{{ t('A table under the protection lists on the sign-in page that helps people pick a list. Edit the wording, add rows, or switch it off.') }}</p>
      </div>
    </div>
  </div>
</template>
