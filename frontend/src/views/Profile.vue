<script setup>
// Your own profile: what you may change about yourself. Username and role stay with the admins.
import { computed, ref } from 'vue'
import { fmtDate } from '../format'
import api from '../api'
import { useAuth } from '../stores/auth'
import { t } from '../i18n'
import AppearanceFields from '../components/AppearanceFields.vue'
import { defaults, personalState, setPersonal } from '../prefs'

const auth = useAuth()
const me = computed(() => auth.user || {})
const form = ref({ display_name: me.value.display_name || '', email: me.value.email || '' })
const saving = ref(false)
const msg = ref('')
const error = ref('')

const roleLabel = computed(() => ({ admin: t('Administrator'), editor: t('Editor'), viewer: t('Viewer') }[me.value.role] || me.value.role))
const created = computed(() => (me.value.created_at ? fmtDate(me.value.created_at) : '—'))
const sso = computed(() => !!me.value.oidc_sub)

async function saveProfile() {
  error.value = ''; msg.value = ''; saving.value = true
  try {
    const { data } = await api.patch('/auth/profile', form.value)
    auth.user = data
    msg.value = t('Profile saved')
  } catch (e) { error.value = e.response?.data?.detail || t('Save failed') } finally { saving.value = false }
}

// Personal look and formats: kept in this browser; a missing value means "use the default".
const mine = computed({
  get: () => personalState.value,
  set: (next) => {
    for (const k of ['font', 'font_size', 'language', 'time_format', 'date_format', 'timezone']) {
      const had = personalState.value[k]
      const now = next[k] === undefined ? null : next[k]
      if ((had === undefined ? null : had) !== now) setPersonal(k, now)
    }
  },
})

const pw = ref({ current: '', next: '', again: '' })
const pwBusy = ref(false)
const pwMsg = ref('')
const pwError = ref('')
async function changePassword() {
  pwError.value = ''; pwMsg.value = ''
  if (pw.value.next !== pw.value.again) { pwError.value = t('The two new passwords are not the same'); return }
  pwBusy.value = true
  try {
    await api.post('/auth/password', { current_password: pw.value.current, new_password: pw.value.next })
    pw.value = { current: '', next: '', again: '' }
    pwMsg.value = t('Password changed')
  } catch (e) { pwError.value = e.response?.data?.detail || t('Save failed') } finally { pwBusy.value = false }
}

// ---- two-step sign-in ----
const tf = ref({ stage: 'idle', password: '', setup: null, code: '', codes: [], error: '', busy: false })
const on = computed(() => !!me.value.totp_enabled)
async function tfStart() {
  tf.value.error = ''; tf.value.busy = true
  try {
    tf.value.setup = (await api.post('/auth/totp/setup', { password: tf.value.password })).data
    tf.value.stage = 'scan'; tf.value.password = ''
  } catch (e) { tf.value.error = e.response?.data?.detail || t('Save failed') } finally { tf.value.busy = false }
}
async function tfEnable() {
  tf.value.error = ''; tf.value.busy = true
  try {
    tf.value.codes = (await api.post('/auth/totp/enable', { code: tf.value.code })).data.recovery_codes
    tf.value.stage = 'codes'; tf.value.code = ''; tf.value.setup = null
    await auth.fetchMe()
  } catch (e) { tf.value.error = e.response?.data?.detail || t('Save failed') } finally { tf.value.busy = false }
}
async function tfDisable() {
  tf.value.error = ''; tf.value.busy = true
  try {
    await api.post('/auth/totp/disable', { password: tf.value.password, code: tf.value.code })
    tf.value = { stage: 'idle', password: '', setup: null, code: '', codes: [], error: '', busy: false }
    await auth.fetchMe()
  } catch (e) { tf.value.error = e.response?.data?.detail || t('Save failed') } finally { tf.value.busy = false }
}
function tfCancel() { tf.value = { stage: 'idle', password: '', setup: null, code: '', codes: [], error: '', busy: false } }
async function copyCodes() { try { await navigator.clipboard.writeText(tf.value.codes.join('\n')) } catch { /* clipboard blocked */ } }
</script>

<template>
  <div class="topbar"><h1>{{ t('Profile') }}</h1></div>
  <div class="content profile-wrap">
    <div class="profile-col">
    <div class="card">
      <div class="card-header"><h2>{{ t('About you') }}</h2></div>
      <form class="card-body" @submit.prevent="saveProfile">
        <div v-if="error" class="alert alert-error">{{ error }}</div>
        <div v-if="msg" class="alert alert-success">{{ msg }}</div>
        <div class="form-row">
          <label for="p-name">{{ t('Display name') }}</label>
          <input id="p-name" v-model="form.display_name" maxlength="60" :placeholder="me.username" autocomplete="name" />
          <div class="hint">{{ t('Shown in the menu instead of your username.') }}</div>
        </div>
        <div class="form-row">
          <label for="p-mail">{{ t('Email') }}</label>
          <input id="p-mail" v-model="form.email" type="email" autocomplete="email" />
        </div>
        <dl class="profile-facts">
          <div><dt>{{ t('Username') }}</dt><dd>{{ me.username }}</dd></div>
          <div><dt>{{ t('Role') }}</dt><dd>{{ roleLabel }}</dd></div>
          <div><dt>{{ t('Signs in with') }}</dt><dd>{{ sso ? t('Single sign-on') : t('Password') }}</dd></div>
          <div><dt>{{ t('Member since') }}</dt><dd>{{ created }}</dd></div>
        </dl>
        <button class="btn btn-primary" type="submit" :disabled="saving">{{ saving ? t('Saving…') : t('Save') }}</button>
      </form>
    </div>

    <div v-if="!sso" class="card">
      <div class="card-header"><h2>{{ t('Change password') }}</h2></div>
      <form class="card-body" @submit.prevent="changePassword">
        <div v-if="pwError" class="alert alert-error">{{ pwError }}</div>
        <div v-if="pwMsg" class="alert alert-success">{{ pwMsg }}</div>
        <div class="form-row"><label for="pw-cur">{{ t('Current password') }}</label><input id="pw-cur" v-model="pw.current" type="password" autocomplete="current-password" /></div>
        <div class="form-row"><label for="pw-new">{{ t('New password') }}</label><input id="pw-new" v-model="pw.next" type="password" autocomplete="new-password" />
          <div class="hint">{{ t('At least 8 characters.') }}</div></div>
        <div class="form-row"><label for="pw-again">{{ t('New password again') }}</label><input id="pw-again" v-model="pw.again" type="password" autocomplete="new-password" /></div>
        <button class="btn btn-primary" type="submit" :disabled="pwBusy || !pw.current || !pw.next">{{ pwBusy ? t('Saving…') : t('Change password') }}</button>
      </form>
    </div>
    </div>
    <div v-if="!sso" class="profile-col">
    <div class="card">
      <div class="card-header"><h2>{{ t('Two-step sign-in') }}</h2></div>
      <div class="card-body">
        <div v-if="tf.error" class="alert alert-error">{{ tf.error }}</div>

        <template v-if="tf.stage === 'codes'">
          <div class="alert alert-success">{{ t('Two-step sign-in is on.') }}</div>
          <p>{{ t('Save these recovery codes somewhere safe. Each works once if you lose your phone. They are not shown again.') }}</p>
          <pre class="recovery-codes">{{ tf.codes.join('\n') }}</pre>
          <div class="flex" style="gap:8px">
            <button class="btn" type="button" @click="copyCodes">{{ t('Copy') }}</button>
            <button class="btn btn-primary" type="button" @click="tfCancel">{{ t('I have saved them') }}</button>
          </div>
        </template>

        <template v-else-if="tf.stage === 'scan'">
          <p>{{ t('Scan this with an authenticator app (Google Authenticator, Aegis, 1Password, Microsoft Authenticator), then enter the 6-digit code it shows.') }}</p>
          <div class="totp-qr" v-html="tf.setup.qr"></div>
          <div class="hint">{{ t('Cannot scan? Enter this key in the app:') }} <code>{{ tf.setup.secret }}</code></div>
          <form class="form-row" style="margin-top:12px" @submit.prevent="tfEnable">
            <label for="tf-code">{{ t('Code') }}</label>
            <input id="tf-code" v-model="tf.code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" />
            <div class="flex" style="gap:8px;margin-top:10px">
              <button class="btn btn-primary" type="submit" :disabled="tf.busy || !tf.code">{{ t('Turn on') }}</button>
              <button class="btn" type="button" @click="tfCancel">{{ t('Cancel') }}</button>
            </div>
          </form>
        </template>

        <template v-else-if="tf.stage === 'off'">
          <p>{{ t('Enter your password and a current code (or a recovery code) to turn it off.') }}</p>
          <form @submit.prevent="tfDisable">
            <div class="form-row"><label for="tf-pw">{{ t('Password') }}</label><input id="tf-pw" v-model="tf.password" type="password" autocomplete="current-password" /></div>
            <div class="form-row"><label for="tf-c2">{{ t('Code') }}</label><input id="tf-c2" v-model="tf.code" autocomplete="one-time-code" /></div>
            <div class="flex" style="gap:8px">
              <button class="btn btn-danger" type="submit" :disabled="tf.busy || !tf.password || !tf.code">{{ t('Turn off') }}</button>
              <button class="btn" type="button" @click="tfCancel">{{ t('Cancel') }}</button>
            </div>
          </form>
        </template>

        <template v-else>
          <p class="muted" style="margin-top:0">{{ on ? t('On. You are asked for a code from your authenticator app when you sign in.') : t('Off. Add a code from an authenticator app to your sign-in for extra safety.') }}</p>
          <form v-if="!on" @submit.prevent="tfStart">
            <div class="form-row"><label for="tf-start">{{ t('Your password') }}</label><input id="tf-start" v-model="tf.password" type="password" autocomplete="current-password" /></div>
            <button class="btn btn-primary" type="submit" :disabled="tf.busy || !tf.password">{{ t('Set up') }}</button>
          </form>
          <button v-else class="btn" type="button" @click="tf.stage = 'off'">{{ t('Turn off…') }}</button>
        </template>
      </div>
    </div>

    </div>
    <div class="card profile-appearance">
      <div class="card-header"><h2>{{ t('Appearance') }}</h2></div>
      <div class="card-body">
        <p class="muted" style="margin-top:0">{{ t('Only changes how you see the app, in this browser. Choose "Default" to follow the setting your administrator chose.') }}</p>
        <AppearanceFields v-model="mine" personal :defaults="defaults" />
      </div>
    </div>
  </div>
</template>
