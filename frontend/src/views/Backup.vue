<script setup>
// System → Backup & recovery: the daily backup, the list of backups, and restoring one.
import { computed, onMounted, ref } from 'vue'
import { fmtDateTime } from '../format'
import { timeZone } from '../prefs'
import { useRouter } from 'vue-router'
import api from '../api'
import { useAuth } from '../stores/auth'
import { t } from '../i18n'
import Icon from '../components/Icon.vue'
import Modal from '../components/Modal.vue'
import TablePager from '../components/TablePager.vue'
import { usePaged } from '../utils/paged'

const auth = useAuth()
const router = useRouter()
const d = ref({ supported: true, enabled: true, time: '03:00', timezone: 'UTC', keep: 10, keep_weekly: 4, keep_monthly: 12, saved: true, next_run: null, last_ok_at: null, last_error: null, folder: '', backups: [] })
const form = ref({ enabled: true, time: '03:00', timezone: 'UTC', keep: 10, keep_weekly: 4, keep_monthly: 12 })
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

const when = (s) => (s ? fmtDateTime(s, { seconds: false }) : '')
const bytes = (n) => (n > 1073741824 ? (n / 1073741824).toFixed(1) + ' GB' : n > 1048576 ? (n / 1048576).toFixed(0) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB')
const size = (n) => (n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB')
const kindLabel = (k) => ({ auto: t('Automatic'), manual: t('Manual'), 'pre-restore': t('Before a restore') }[k] || k)

// ---- the copies that leave this server (3-2-1: keep a second and third copy somewhere else) ----
const blankDest = () => ({ id: null, name: '', enabled: true, kind: 'smb', keep: 30, keep_weekly: 4, keep_monthly: 12, folder: { path: '' },
  s3: { endpoint: '', region: '', bucket: '', prefix: '', access_key: '', secret_key: '', path_style: false, has_secret: false },
  smb: { host: '', port: 445, share: '', path: '', username: '', password: '', has_password: false } })
const dest = ref(null)                 // the destination open in the panel, or null
const destError = ref('')
const destTest = ref('')
const destBusy = ref(false)
const destinations = computed(() => d.value.offsite || [])
const KIND_LABEL = { smb: 'Network share (SMB)', folder: 'Folder', s3: 'S3 bucket' }
function openDest(x) {
  destError.value = ''; destTest.value = ''
  dest.value = x ? { ...blankDest(), ...JSON.parse(JSON.stringify(x)), s3: { ...blankDest().s3, ...x.s3, secret_key: '' }, smb: { ...blankDest().smb, ...x.smb, password: '' } } : blankDest()
}
const destBody = () => ({ id: dest.value.id, name: dest.value.name, enabled: dest.value.enabled, kind: dest.value.kind, keep: Number(dest.value.keep), keep_weekly: Number(dest.value.keep_weekly), keep_monthly: Number(dest.value.keep_monthly),
  folder: dest.value.folder, s3: { ...dest.value.s3, secret_key: dest.value.s3.secret_key || null },
  smb: { ...dest.value.smb, port: Number(dest.value.smb.port) || 445, password: dest.value.smb.password || null } })
async function destCall(fn) {
  destError.value = ''; destBusy.value = true
  try { await fn() } catch (e) { destError.value = e.response?.data?.detail || t('Something went wrong') } finally { destBusy.value = false }
}
const saveDest = () => destCall(async () => {
  const r = dest.value.id ? await api.put(`/backups/offsite/${dest.value.id}`, destBody()) : await api.post('/backups/offsite', destBody())
  take(r.data); dest.value = null; msg.value = t('Destination saved')
})
const testDest = () => destCall(async () => { destTest.value = ''; await api.post('/backups/offsite/test', destBody()); destTest.value = t('Works: a test file was written and removed again.') })
const toggleDest = (x) => run(async () => { take((await api.put(`/backups/offsite/${x.id}`, { ...x, s3: { ...x.s3, secret_key: null }, smb: { ...x.smb, password: null }, enabled: !x.enabled })).data) })
// ---- match a destination to what is on this server ----
const syncFor = ref(null)
const syncPlan = ref(null)
const syncConfirm = ref('')
const syncError = ref('')
const syncBusy = ref(false)
async function openSync(x) {
  syncFor.value = x; syncPlan.value = null; syncConfirm.value = ''; syncError.value = ''
  try { syncPlan.value = (await api.get(`/backups/offsite/${x.id}/sync`)).data }
  catch (e) { syncError.value = e.response?.data?.detail || t('Something went wrong') }
}
async function applySync() {
  syncBusy.value = true; syncError.value = ''
  try {
    const { data } = await api.post(`/backups/offsite/${syncFor.value.id}/sync`, { confirm: syncConfirm.value })
    take(data); msg.value = t('Removed {n} from {name}', { n: data.removed.length, name: syncFor.value.name }); syncFor.value = null
  } catch (e) { syncError.value = e.response?.data?.detail || t('Something went wrong') } finally { syncBusy.value = false }
}
const removeDest = (x) => {
  if (!confirm(t('Remove the destination "{name}"? Copies already there are left alone.', { name: x.name }))) return
  run(async () => { take((await api.delete(`/backups/offsite/${x.id}`)).data) })
}
const copyOff = (b) => run(async () => { take((await api.post(`/backups/${b.name}/offsite`)).data) }, t('Copied off the server'))

function take(data) {
  d.value = data
  form.value = { enabled: data.enabled, time: data.time, timezone: data.saved ? data.timezone : timeZone.value, keep: data.keep, keep_weekly: data.keep_weekly, keep_monthly: data.keep_monthly }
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
const save = () => run(async () => { take((await api.put('/backups/settings', { ...form.value, keep: Number(form.value.keep), keep_weekly: Number(form.value.keep_weekly), keep_monthly: Number(form.value.keep_monthly) })).data) }, t('Backup schedule saved'))
const backupNow = () => run(async () => {
  const r = (await api.post('/backups/run')).data
  take(r)
  if (r.offsite_errors?.length) error.value = t('The backup was made, but copying it off the server failed: {why}', { why: r.offsite_errors.map((p) => `${p.name}: ${p.error}`).join('; ') })
}, t('Backup made'))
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
  <div class="topbar"><h1>{{ t('Backup & Recovery') }}</h1></div>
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
            <div class="form-row"><label>{{ t('Retention: what to keep') }}</label>
              <div class="keep-grid">
                <label for="bk-keep">{{ t('Daily') }}<input id="bk-keep" v-model="form.keep" type="number" min="1" max="365" /></label>
                <label for="bk-keep-w">{{ t('Weekly') }}<input id="bk-keep-w" v-model="form.keep_weekly" type="number" min="0" max="520" /></label>
                <label for="bk-keep-m">{{ t('Monthly') }}<input id="bk-keep-m" v-model="form.keep_monthly" type="number" min="0" max="240" /></label>
              </div>
              <div class="hint">{{ t('Keeps the newest daily backups, then the newest one of each of the last weeks and months. Only older automatic backups are removed. Manual backups and the safety copies from restores are kept (the last 3 of those).') }}</div></div>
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
            <div v-if="d.disk"><span class="muted">{{ t('Free space') }}</span><strong>{{ bytes(d.disk.free) }} <span class="muted" style="font-weight:400">{{ t('of {total}', { total: bytes(d.disk.total) }) }}</span></strong></div>
            <div v-if="d.disk"><span class="muted">{{ t('Used by backups') }}</span><strong>{{ bytes(d.backups.reduce((n, b) => n + b.size, 0)) }}</strong></div>
            <div v-if="d.last_error" class="alert alert-error" style="margin:0">{{ t('The last scheduled backup failed: {why}', { why: d.last_error }) }}</div>
            <div class="muted small">{{ t('Stored in {folder} on the server. Download a copy now and then and keep it somewhere else too, in case the server itself is lost.', { folder: d.folder }) }}</div>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="card-header"><h2>{{ t('Local backup') }}</h2>
          <button class="btn btn-sm" @click="startRestore('upload')">{{ t('Restore from a file…') }}</button></div>
        <div class="card-body" style="padding:0">
          <table v-if="d.backups.length" class="dest-table">
            <thead><tr><th>{{ t('Name') }}</th><th>{{ t('Type') }}</th><th>{{ t('Where') }}</th><th>{{ t('Keeps') }}</th><th>{{ t('Made') }}</th><th>{{ t('Size') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="b in paged.shown.value" :key="b.name">
                <td><strong>{{ t('This host') }}</strong></td>
                <td><span class="state-pill" :class="b.kind === 'manual' ? 'is-off' : 'is-on'">{{ kindLabel(b.kind) }}</span></td>
                <td class="dest-where">{{ d.folder }}</td>
                <td><div>{{ t('{n} daily', { n: d.keep }) }}</div><div class="muted small">{{ t('+ {w} weekly, {m} monthly', { w: d.keep_weekly, m: d.keep_monthly }) }}</div></td>
                <td><div class="when"><Icon name="clock" :size="13" />{{ when(b.created_at) }}</div></td>
                <td>{{ size(b.size) }}<div v-if="b.sha256" class="muted small sha" :title="'SHA-256 ' + b.sha256">SHA-256 {{ b.sha256.slice(0, 10) }}…</div></td>
                <td class="actions">
                  <button v-if="destinations.some((x) => x.enabled)" class="btn btn-sm" :disabled="busy" @click="copyOff(b)">{{ t('To remote') }}</button>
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
      <div class="card">
        <div class="card-header"><h2>{{ t('Remote backup') }}</h2>
          <button class="btn btn-sm btn-primary" :disabled="destinations.length >= 6" @click="openDest(null)">{{ t('+ Add destination') }}</button></div>
        <div class="card-body" style="padding:0">
          <table v-if="destinations.length" class="dest-table">
            <thead><tr><th>{{ t('Name') }}</th><th>{{ t('Where') }}</th><th>{{ t('Keeps') }}</th><th>{{ t('Last copy') }}</th><th>{{ t('Size') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="x in destinations" :key="x.id" :class="{ 'dest-off': !x.enabled }">
                <td><strong>{{ x.name }}</strong><div class="muted small">{{ t(KIND_LABEL[x.kind]) }}</div></td>
                <td class="dest-where long">{{ x.summary }}</td>
                <td><div>{{ t('{n} daily', { n: x.keep }) }}</div><div class="muted small">{{ t('+ {w} weekly, {m} monthly', { w: x.keep_weekly, m: x.keep_monthly }) }}</div></td>
                <td>
                  <span v-if="!x.enabled" class="state-pill is-off">{{ t('Paused') }}</span>
                  <template v-else-if="x.last_error"><span class="state-pill is-off">{{ t('Failed') }}</span><div class="muted small dest-err" :title="x.last_error">{{ x.last_error }}</div></template>
                  <template v-else-if="x.last_ok_at"><span class="state-pill is-on">{{ t('OK') }}</span><div class="muted small when"><Icon name="clock" :size="13" />{{ when(x.last_ok_at) }}</div></template>
                  <span v-else class="muted">{{ t('None yet') }}</span>
                </td>
                <td><template v-if="x.last_ok_size != null">{{ size(x.last_ok_size) }}<div v-if="x.last_ok_sha" class="muted small sha" :title="'SHA-256 ' + x.last_ok_sha">SHA-256 {{ x.last_ok_sha.slice(0, 10) }}…</div></template><span v-else class="muted">—</span></td>
                <td class="actions tight">
                  <button class="btn btn-sm" :disabled="busy" @click="toggleDest(x)">{{ x.enabled ? t('Pause') : t('Resume') }}</button>
                  <button class="btn btn-sm" :disabled="busy" @click="openSync(x)" :title="t('Remove what is no longer on this server')">{{ t('Match local') }}</button>
                  <button class="btn btn-sm" @click="openDest(x)">{{ t('Edit') }}</button>
                  <button class="btn btn-sm btn-danger" :disabled="busy" @click="removeDest(x)">{{ t('Remove') }}</button>
                </td>
              </tr>
            </tbody>
          </table>
          <p v-else class="muted" style="padding:4px 20px 18px;margin:0">{{ t('No second copy yet. Add a place to send every backup to, for example your Synology.') }}</p>
        </div>
      </div>

    </template>
  </div>

  <Modal v-if="syncFor" :title="t('Match {name} to this server', { name: syncFor.name })" @close="syncFor = null">
    <div v-if="syncError" class="alert alert-error">{{ syncError }}</div>
    <template v-if="syncPlan">
      <p v-if="!syncPlan.extra.length" class="muted">{{ t('{name} already matches: every backup there is also on this server.', { name: syncFor.name }) }}</p>
      <template v-else>
        <p>{{ t('These {n} backups are on {name} but no longer on this server. They will be removed from {name}. Nothing on this server changes, and files that are not backups made by this app are never touched.', { n: syncPlan.extra.length, name: syncFor.name }) }}</p>
        <ul class="sync-list"><li v-for="n in syncPlan.extra" :key="n">{{ n }}</li></ul>
        <p class="muted small">{{ t('This cannot be undone. If a backup was deleted here by mistake, it will be gone from {name} too.', { name: syncFor.name }) }}</p>
        <div class="form-row"><label for="sync-confirm">{{ t('Type remove to confirm') }}</label><input id="sync-confirm" v-model="syncConfirm" autocomplete="off" /></div>
      </template>
    </template>
    <template #footer>
      <button class="btn" @click="syncFor = null">{{ t('Cancel') }}</button>
      <button v-if="syncPlan && syncPlan.extra.length" class="btn btn-danger" :disabled="syncBusy || syncConfirm.trim().toLowerCase() !== 'remove'" @click="applySync">{{ t('Remove {n} from {name}', { n: syncPlan.extra.length, name: syncFor.name }) }}</button>
    </template>
  </Modal>

  <Modal v-if="dest" :title="dest.id ? t('Edit {name}', { name: dest.name }) : t('Add destination')" @close="dest = null">
    <div v-if="destError" class="alert alert-error">{{ destError }}</div>
    <div v-if="destTest" class="alert alert-success">{{ destTest }}</div>
    <div class="form-row"><label for="dest-name">{{ t('Name') }}</label><input id="dest-name" v-model="dest.name" maxlength="40" :placeholder="t('Synology')" autocomplete="off" /></div>
    <div class="form-row"><label for="dest-kind">{{ t('Where to') }}</label>
      <select id="dest-kind" v-model="dest.kind">
        <option value="smb">{{ t('Network share (SMB): Synology, Windows, Samba') }}</option>
        <option value="folder">{{ t('A folder (an NFS or other share mounted on the server)') }}</option>
        <option value="s3">{{ t('S3 bucket (AWS, MinIO, Backblaze, Wasabi, R2 …)') }}</option>
      </select></div>

    <template v-if="dest.kind === 'smb'">
      <div class="hint" style="margin-bottom:10px">{{ t('On a Synology: turn on SMB in Control Panel → File Services, make a shared folder (for example "backups") and a user that may write to it. Enter that user here. Use a user made only for this.') }}</div>
      <div class="form-row"><label for="smb-host">{{ t('Server') }}</label><input id="smb-host" v-model="dest.smb.host" placeholder="synology.local or 10.0.10.5" autocomplete="off" /></div>
      <div class="form-row"><label for="smb-share">{{ t('Shared folder') }}</label><input id="smb-share" v-model="dest.smb.share" placeholder="backups" autocomplete="off" /></div>
      <div class="form-row"><label for="smb-path">{{ t('Subfolder (optional)') }}</label><input id="smb-path" v-model="dest.smb.path" placeholder="adguard-admin" autocomplete="off" /></div>
      <div class="form-row"><label for="smb-port">{{ t('Port') }}</label><input id="smb-port" v-model="dest.smb.port" type="number" min="1" max="65535" style="max-width:120px" /></div>
      <div class="form-row"><label for="smb-user">{{ t('User name') }}</label><input id="smb-user" v-model="dest.smb.username" autocomplete="off" /></div>
      <div class="form-row"><label for="smb-pw">{{ t('Password') }}</label><input id="smb-pw" v-model="dest.smb.password" type="password" autocomplete="new-password" :placeholder="dest.smb.has_password ? t('Saved. Leave empty to keep it.') : ''" /></div>
    </template>

    <template v-if="dest.kind === 'folder'">
      <div class="form-row"><label for="off-path">{{ t('Folder') }}</label><input id="off-path" v-model="dest.folder.path" placeholder="/backups-offsite" autocomplete="off" />
        <div class="hint">{{ t('A path inside the container. With Docker, mount your NFS or network folder into it, for example "- /mnt/nas/adguard:/backups-offsite" under volumes.') }}</div></div>
    </template>

    <template v-if="dest.kind === 's3'">
      <div class="form-row"><label for="s3-bucket">{{ t('Bucket') }}</label><input id="s3-bucket" v-model="dest.s3.bucket" autocomplete="off" /></div>
      <div class="form-row"><label for="s3-prefix">{{ t('Folder in the bucket (optional)') }}</label><input id="s3-prefix" v-model="dest.s3.prefix" placeholder="adguard-admin" autocomplete="off" /></div>
      <div class="form-row"><label for="s3-ep">{{ t('Endpoint (leave empty for AWS)') }}</label><input id="s3-ep" v-model="dest.s3.endpoint" placeholder="https://s3.eu-central-003.backblazeb2.com" autocomplete="off" /></div>
      <div class="form-row"><label for="s3-region">{{ t('Region') }}</label><input id="s3-region" v-model="dest.s3.region" placeholder="eu-central-1" autocomplete="off" /></div>
      <div class="form-row"><label for="s3-ak">{{ t('Access key') }}</label><input id="s3-ak" v-model="dest.s3.access_key" autocomplete="off" /></div>
      <div class="form-row"><label for="s3-sk">{{ t('Secret key') }}</label><input id="s3-sk" v-model="dest.s3.secret_key" type="password" autocomplete="new-password" :placeholder="dest.s3.has_secret ? t('Saved. Leave empty to keep it.') : ''" /></div>
      <label class="alert-switch"><input type="checkbox" v-model="dest.s3.path_style" /> {{ t('Use path-style addresses (needed by MinIO and some others)') }}</label>
    </template>

    <div class="form-row"><label>{{ t('Retention: what to keep there') }}</label>
      <div class="keep-grid">
        <label for="off-keep">{{ t('Daily') }}<input id="off-keep" v-model="dest.keep" type="number" min="1" max="3650" /></label>
        <label for="off-keep-w">{{ t('Weekly') }}<input id="off-keep-w" v-model="dest.keep_weekly" type="number" min="0" max="520" /></label>
        <label for="off-keep-m">{{ t('Monthly') }}<input id="off-keep-m" v-model="dest.keep_monthly" type="number" min="0" max="240" /></label>
      </div>
      <div class="hint">{{ t('Older automatic copies are removed from there. Manual ones are never removed.') }}</div></div>
    <label class="alert-switch"><input type="checkbox" v-model="dest.enabled" /> {{ t('Send backups here') }}</label>

    <template #footer>
      <button class="btn" @click="dest = null">{{ t('Cancel') }}</button>
      <button class="btn" :disabled="destBusy" @click="testDest">{{ t('Test connection') }}</button>
      <button class="btn btn-primary" :disabled="destBusy" @click="saveDest">{{ t('Save') }}</button>
    </template>
  </Modal>
</template>
