<script setup>
// System → Notifications: outgoing mail. Sign-up links and password resets are sent from here.
import { onMounted, ref } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import { t } from '../i18n'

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
  </div>
</template>
