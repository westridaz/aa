<script setup>
// System → Notifications: outgoing mail. Sign-up links and password resets are sent from here.
import { onMounted, ref } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import { t, localeTag } from '../i18n'

const auth = useAuth()
const f = ref({ host: '', port: 587, security: 'starttls', username: '', password: '', from_address: '', from_name: 'AdGuard Admin', link_base: '' })
const hasPassword = ref(false)
const configured = ref(false)
const loading = ref(true)
const saving = ref(false)
const msg = ref('')
const error = ref('')

async function load() {
  try {
    const d = (await api.get('/notifications/mail')).data
    f.value = { host: d.host, port: d.port, security: d.security, username: d.username, password: '', from_address: d.from_address, from_name: d.from_name, link_base: d.link_base }
    hasPassword.value = d.has_password; configured.value = d.configured
  } catch (e) { error.value = e.response?.data?.detail || t('Could not load the mail settings') } finally { loading.value = false }
}
onMounted(load)

function onSecurity() { f.value.port = { starttls: 587, ssl: 465, none: 25 }[f.value.security] || f.value.port }

async function save() {
  error.value = ''; msg.value = ''; saving.value = true
  try {
    const body = { ...f.value, port: Number(f.value.port) }
    if (!body.password) body.password = null          // empty keeps the saved password
    const d = (await api.put('/notifications/mail', body)).data
    hasPassword.value = d.has_password; configured.value = d.configured; f.value.password = ''
    await auth.loadConfig()
    msg.value = t('Mail settings saved')
  } catch (e) { error.value = e.response?.data?.detail || t('Save failed') } finally { saving.value = false }
}

// ---- alerts ----
const al = ref({ enabled: false, recipients: '', events: {}, change_percent: 10, mail_ready: false, effective_recipients: [], event_labels: {}, log: [] })
const alMsg = ref('')
const alError = ref('')
const alBusy = ref(false)
async function loadAlerts() {
  try { al.value = (await api.get('/notifications/alerts')).data } catch { /* admin only */ }
}
async function saveAlerts() {
  alError.value = ''; alMsg.value = ''; alBusy.value = true
  try {
    const a = al.value
    al.value = (await api.put('/notifications/alerts', { enabled: a.enabled, recipients: a.recipients, events: a.events, change_percent: Number(a.change_percent) })).data
    alMsg.value = t('Alert settings saved')
  } catch (e) { alError.value = e.response?.data?.detail || t('Save failed') } finally { alBusy.value = false }
}
async function sampleAlert() {
  alError.value = ''; alMsg.value = ''; alBusy.value = true
  try { const r = (await api.post('/notifications/alerts/sample')).data; alMsg.value = t('Sample alert sent to {to}', { to: r.sent_to.join(', ') }) }
  catch (e) { alError.value = e.response?.data?.detail || t('Could not send') } finally { alBusy.value = false }
}
const utcMs = (d) => new Date(d.endsWith('Z') || d.includes('+') ? d : d + 'Z')
const when = (d) => utcMs(d).toLocaleString(localeTag(), { dateStyle: 'short', timeStyle: 'short' })
onMounted(loadAlerts)

const to = ref(auth.user?.email || '')
const testing = ref(false)
const testMsg = ref('')
const testError = ref('')
async function sendTest() {
  testMsg.value = ''; testError.value = ''; testing.value = true
  try { await api.post('/notifications/test', { to: to.value }); testMsg.value = t('Test email sent to {to}', { to: to.value }) }
  catch (e) { testError.value = e.response?.data?.detail || t('Could not send') } finally { testing.value = false }
}
</script>

<template>
  <div class="topbar"><h1>{{ t('Notifications') }}</h1></div>
  <div class="content profile-wrap">
    <div class="card">
      <div class="card-header"><h2>{{ t('Outgoing mail') }}</h2></div>
      <form class="card-body" @submit.prevent="save">
        <p class="muted" style="margin-top:0">{{ t('Used for account activation links and password resets. Certificates are always checked.') }}</p>
        <div v-if="error" class="alert alert-error">{{ error }}</div>
        <div v-if="msg" class="alert alert-success">{{ msg }}</div>
        <div class="form-row"><label for="m-host">{{ t('Mail server') }}</label><input id="m-host" v-model="f.host" placeholder="smtp.example.com" autocomplete="off" /></div>
        <div class="form-row"><label for="m-sec">{{ t('Connection') }}</label>
          <select id="m-sec" v-model="f.security" @change="onSecurity">
            <option value="starttls">STARTTLS (587)</option><option value="ssl">SSL/TLS (465)</option><option value="none">{{ t('None, plain (25)') }}</option>
          </select></div>
        <div class="form-row"><label for="m-port">{{ t('Port') }}</label><input id="m-port" v-model="f.port" type="number" min="1" max="65535" /></div>
        <div class="form-row"><label for="m-user">{{ t('Username') }}</label><input id="m-user" v-model="f.username" autocomplete="off" /></div>
        <div class="form-row"><label for="m-pw">{{ t('Password') }}</label>
          <input id="m-pw" v-model="f.password" type="password" autocomplete="new-password" :placeholder="hasPassword ? t('Saved. Type to replace it.') : ''" /></div>
        <div class="form-row"><label for="m-from">{{ t('From address') }}</label><input id="m-from" v-model="f.from_address" type="email" placeholder="adguard@example.com" /></div>
        <div class="form-row"><label for="m-name">{{ t('From name') }}</label><input id="m-name" v-model="f.from_name" maxlength="60" /></div>
        <div class="form-row"><label for="m-link">{{ t('Address used in email links') }}</label><input id="m-link" v-model="f.link_base" placeholder="https://aa.example.com" />
          <div class="hint">{{ t('Where the buttons in emails point to. Leave empty to use the address set when the app was installed.') }}</div></div>
        <button class="btn btn-primary" type="submit" :disabled="saving">{{ saving ? t('Saving…') : t('Save') }}</button>
      </form>
    </div>

    <div class="profile-col">
      <div class="card">
        <div class="card-header"><h2>{{ t('Send a test email') }}</h2></div>
        <form class="card-body" @submit.prevent="sendTest">
          <div v-if="testError" class="alert alert-error">{{ testError }}</div>
          <div v-if="testMsg" class="alert alert-success">{{ testMsg }}</div>
          <p v-if="!configured" class="muted" style="margin-top:0">{{ t('Save the settings first.') }}</p>
          <div class="form-row"><label for="t-to">{{ t('Send to') }}</label><input id="t-to" v-model="to" type="email" required /></div>
          <button class="btn" type="submit" :disabled="testing || !configured || !to">{{ testing ? t('Sending…') : t('Send test email') }}</button>
        </form>
      </div>
    </div>
    <div class="card alerts-card">
      <div class="card-header"><h2>{{ t('Mail alerts') }}</h2></div>
      <form class="card-body" @submit.prevent="saveAlerts">
        <p class="muted" style="margin-top:0">{{ t('One email per round when something needs attention, and once more when it is fixed. Short blips are ignored.') }}</p>
        <div v-if="alError" class="alert alert-error">{{ alError }}</div>
        <div v-if="alMsg" class="alert alert-success">{{ alMsg }}</div>
        <div v-if="!al.mail_ready" class="alert alert-info">{{ t('Set up outgoing mail first.') }}</div>
        <div class="form-row">
          <label class="alert-switch"><input type="checkbox" v-model="al.enabled" :disabled="!al.mail_ready && !al.enabled" /> {{ t('Send alerts') }}</label>
        </div>
        <div class="form-row"><label for="al-to">{{ t('Send to') }}</label>
          <textarea id="al-to" v-model="al.recipients" rows="2" :placeholder="al.effective_recipients.join(', ')"></textarea>
          <div class="hint">{{ t('Separate addresses with commas. Empty means every active administrator with an email address.') }}</div></div>
        <div class="form-row"><label>{{ t('Tell me when') }}</label>
          <div class="alert-events">
            <label v-for="(label, key) in al.event_labels" :key="key"><input type="checkbox" v-model="al.events[key]" /> {{ t(label) }}</label>
          </div></div>
        <div class="form-row"><label for="al-pct">{{ t('A change counts as big from (%)') }}</label>
          <input id="al-pct" v-model="al.change_percent" type="number" min="1" max="100" style="max-width:120px" /></div>
        <div class="flex" style="gap:8px;flex-wrap:wrap">
          <button class="btn btn-primary" type="submit" :disabled="alBusy">{{ t('Save') }}</button>
          <button class="btn" type="button" :disabled="alBusy || !al.mail_ready" @click="sampleAlert">{{ t('Send a sample alert') }}</button>
        </div>
        <div v-if="al.log.length" class="alert-log">
          <div class="muted" style="margin:16px 0 6px">{{ t('Recently sent') }}</div>
          <div v-for="(l, i) in al.log" :key="i" class="alert-log-row"><span class="dot" :class="l.level"></span><span class="muted">{{ when(l.at) }}</span><span>{{ l.text }}</span></div>
        </div>
      </form>
    </div>
  </div>
</template>
