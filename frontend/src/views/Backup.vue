<script setup>
// System → Backup & recovery: the daily backup, the list of backups, and restoring one.
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import api from '../api'
import { useAuth } from '../stores/auth'
import { t, localeTag } from '../i18n'
import TablePager from '../components/TablePager.vue'
import { usePaged } from '../utils/paged'

const auth = useAuth()
const router = useRouter()
const d = ref({ supported: true, enabled: true, time: '03:00', timezone: 'UTC', keep: 10, saved: true, next_run: null, last_ok_at: null, last_error: null, folder: '', backups: [] })
const form = ref({ enabled: true, time: '03:00', timezone: 'UTC', keep: 10 })
const loading = ref(true)
const busy = ref(false)
const msg = ref('')
const error = ref('')
const restoring = ref(null)        // a backup name, or 'upload'
const word = ref('')
const file = ref(null)

const backups = computed(() => d.value.backups)
const paged = usePaged(backups, () => '', 10)
const zones = computed(() => (typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf('timeZone') : ['UTC', 'Europe/Amsterdam']))
const browserZone = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC' } catch { return 'UTC' } }

const utc = (s) => new Date(s.endsWith('Z') ? s : s + 'Z')
const when = (s) => (s ? utc(s).toLocaleString(localeTag(), { dateStyle: 'medium', timeStyle: 'short' }) : '')
const size = (n) => (n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB')
const kindLabel = (k) => ({ auto: t('Automatic'), manual: t('Manual'), 'pre-restore': t('Before a restore') }[k] || k)

function take(data) {
  d.value = data
  form.value = { enabled: data.enabled, time: data.time, timezone: data.saved ? data.timezone : browserZone(), keep: data.keep }
}
async function load() {
  try { take((await api.get('/backups')).data) }
  catch (e) { error.value = e.response?.data?.detail || t('Could not load the backups') }
  finally { loading.value = false }
}
onMounted(load)

async function run(fn, ok) {
  error.value = ''; msg.value = ''; busy.value = true
  try { await fn(); if (ok) msg.value = ok } catch (e) { error.value = e.response?.data?.detail || t('Something went wrong') } finally { busy.value = false }
}
const save = () => run(async () => { take((await api.put('/backups/settings', { ...form.value, keep: Number(form.value.keep) })).data) }, t('Backup schedule saved'))
const backupNow = () => run(async () => { take((await api.post('/backups/run')).data) }, t('Backup made'))
const remove = (b) => {
  if (!confirm(t('Delete this backup?'))) return
  run(async () => { take((await api.delete(`/backups/${b.name}`)).data) })
}
async function download(b) {
  await run(async () => {
    const r = await api.get(`/backups/${b.name}/download`, { responseType: 'blob' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(r.data); a.download = b.name; document.body.appendChild(a); a.click(); a.remove()
    setTimeout(() => URL.revokeObjectURL(a.href), 2000)
  })
}
function startRestore(which) { restoring.value = which; word.value = ''; file.value = null; error.value = ''; msg.value = '' }
async function doRestore() {
  await run(async () => {
    if (restoring.value === 'upload') {
      const fd = new FormData(); fd.append('file', file.value); fd.append('confirm', word.value)
      await api.post('/backups/restore-upload', fd)
    } else {
      await api.post(`/backups/${restoring.value}/restore`, { confirm: word.value })
    }
    // The accounts may differ in the restored data, so sign in again.
    auth.logout()
    router.replace('/login?restored=1')
  })
}
</script>

<template>
  <div class="topbar"><h1>{{ t('Backup & recovery') }}</h1></div>
  <div class="content backup-page">
    <div v-if="error" class="alert alert-error">{{ error }}</div>
    <div v-if="msg" class="alert alert-success">{{ msg }}</div>
    <div v-if="!loading && !d.supported" class="alert alert-info">{{ t('Built-in backups work with the default SQLite database. Back up your database server instead.') }}</div>

    <template v-if="d.supported">
      <div class="backup-grid">
        <div class="card">
          <div class="card-header"><h2>{{ t('Daily backup') }}</h2></div>
          <form class="card-body" @submit.prevent="save">
            <p class="muted" style="margin-top:0">{{ t('Saves your users, servers, zones, lists and settings. The app keeps running while it works.') }}</p>
            <label class="alert-switch"><input type="checkbox" v-model="form.enabled" /> {{ t('Back up every day') }}</label>
            <div class="form-row"><label for="bk-time">{{ t('At') }}</label>
              <input id="bk-time" v-model="form.time" type="time" required style="max-width:140px" /></div>
            <div class="form-row"><label for="bk-tz">{{ t('Time zone') }}</label>
              <input id="bk-tz" v-model="form.timezone" list="bk-zones" required />
              <datalist id="bk-zones"><option v-for="z in zones" :key="z" :value="z" /></datalist></div>
            <div class="form-row"><label for="bk-keep">{{ t('Retention: how many automatic backups to keep') }}</label>
              <input id="bk-keep" v-model="form.keep" type="number" min="1" max="365" style="max-width:120px" />
              <div class="hint">{{ t('When there are more, the oldest automatic ones are removed. Manual backups and the safety copies from restores are kept (the last 3 of those).') }}</div></div>
            <div class="flex" style="gap:8px;flex-wrap:wrap">
              <button class="btn btn-primary" type="submit" :disabled="busy">{{ t('Save') }}</button>
              <button class="btn" type="button" :disabled="busy" @click="backupNow">{{ t('Back up now') }}</button>
            </div>
          </form>
        </div>

        <div class="card">
          <div class="card-header"><h2>{{ t('Status') }}</h2></div>
          <div class="card-body backup-status">
            <div><span class="muted">{{ t('Last backup') }}</span><strong>{{ d.last_ok_at ? when(d.last_ok_at) : t('None yet') }}</strong></div>
            <div v-if="d.enabled"><span class="muted">{{ t('Next backup') }}</span><strong>{{ when(d.next_run) }}</strong></div>
            <div v-else><span class="muted">{{ t('Next backup') }}</span><strong>{{ t('Off') }}</strong></div>
            <div v-if="d.last_error" class="alert alert-error" style="margin:0">{{ t('The last scheduled backup failed: {why}', { why: d.last_error }) }}</div>
            <div class="muted small">{{ t('Stored in {folder} on the server. Download a copy now and then and keep it somewhere else too, in case the server itself is lost.', { folder: d.folder }) }}</div>
            <div class="muted small">{{ t('A backup holds password hashes and encrypted credentials, so treat it like a password. It does not contain your SECRET_KEY or FERNET_KEY from the .env file. Keep those safe as well: without them a restored backup cannot be used.') }}</div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><h2>{{ t('Saved backups') }}</h2>
          <button class="btn btn-sm" @click="startRestore('upload')">{{ t('Restore from a file…') }}</button></div>
        <div class="card-body" style="padding:0">
          <table v-if="d.backups.length">
            <thead><tr><th>{{ t('Made') }}</th><th>{{ t('Kind') }}</th><th>{{ t('Size') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="b in paged.shown.value" :key="b.name">
                <td>{{ when(b.created_at) }}</td><td>{{ kindLabel(b.kind) }}</td><td>{{ size(b.size) }}</td>
                <td class="actions">
                  <button class="btn btn-sm" :disabled="busy" @click="download(b)">{{ t('Download') }}</button>
                  <button class="btn btn-sm" :disabled="busy" @click="startRestore(b.name)">{{ t('Restore') }}</button>
                  <button class="btn btn-sm btn-danger" :disabled="busy" @click="remove(b)">{{ t('Delete') }}</button>
                </td>
              </tr>
            </tbody>
          </table>
          <div v-if="d.backups.length" class="backup-pager"><TablePager v-model:page="paged.page.value" :pages="paged.pages.value" :total="paged.filtered.value.length" :size="paged.size" /></div>
          <p v-else class="muted" style="padding:16px 20px;margin:0">{{ t('No backups yet. The first one is made at the time above, or press “Back up now”.') }}</p>
        </div>
      </div>

      <div v-if="restoring" class="card restore-card">
        <div class="card-header"><h2>{{ t('Restore a backup') }}</h2></div>
        <form class="card-body" @submit.prevent="doRestore">
          <div class="alert alert-error" style="margin-top:0">{{ t('This replaces everything in the app with what was in the backup: users, servers, lists and settings made since then are lost. A safety copy of the current data is saved first. You will be signed out afterwards.') }}</div>
          <div v-if="restoring === 'upload'" class="form-row"><label for="bk-file">{{ t('Backup file (.db.gz)') }}</label>
            <input id="bk-file" type="file" accept=".gz" @change="file = $event.target.files[0]" /></div>
          <div v-else class="muted" style="margin-bottom:12px">{{ restoring }}</div>
          <div class="form-row"><label for="bk-word">{{ t('Type restore to confirm') }}</label>
            <input id="bk-word" v-model="word" autocomplete="off" style="max-width:220px" /></div>
          <div class="flex" style="gap:8px">
            <button class="btn btn-danger" type="submit" :disabled="busy || word.trim().toLowerCase() !== 'restore' || (restoring === 'upload' && !file)">{{ t('Restore') }}</button>
            <button class="btn" type="button" @click="restoring = null">{{ t('Cancel') }}</button>
          </div>
        </form>
      </div>
    </template>
  </div>
</template>
