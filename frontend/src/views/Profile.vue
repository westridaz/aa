<script setup>
// Your own profile: what you may change about yourself. Username and role stay with the admins.
import { computed, ref } from 'vue'
import { fmtDate, fmtDateTime } from '../format'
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
const lastSignIn = computed(() => (me.value.last_login_at ? fmtDateTime(me.value.last_login_at) : '—'))
const shown = computed(() => me.value.display_name || me.value.username || '?')
const COLORS = ['green', 'blue', 'purple', 'pink', 'orange', 'teal', 'red', 'slate']
const colorLabel = (c) => ({ green: t('Green'), blue: t('Blue'), purple: t('Purple'), pink: t('Pink'), orange: t('Orange'), teal: t('Teal'), red: t('Red'), slate: t('Slate') }[c])
async function pickColor(c) {
  try { auth.user = (await api.patch('/auth/profile', { avatar_color: c })).data } catch { /* keep the old colour */ }
}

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
    for (const k of ['font', 'font_size', 'language', 'time_format', 'date_format', 'server_names', 'timezone']) {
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
    const { data } = await api.post('/auth/password', { current_password: pw.value.current, new_password: pw.value.next })
    auth.setToken(data.access_token)      // this device stays signed in; the others do not
    pw.value = { current: '', next: '', again: '' }
    pwMsg.value = t('Password changed. Your other devices were signed out.')
  } catch (e) { pwError.value = e.response?.data?.detail || t('Save failed') } finally { pwBusy.value = false }
}

// ---- sessions ----
const revoking = ref(false)
const revokeMsg = ref('')
async function signOutEverywhere() {
  revoking.value = true; revokeMsg.value = ''
  try {
    const { data } = await api.post('/auth/sessions/revoke')
    auth.setToken(data.access_token)
    revokeMsg.value = t('Signed out everywhere else.')
  } catch (e) { revokeMsg.value = e.response?.data?.detail || t('Save failed') } finally { revoking.value = false }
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
async function tfNewCodes() {
  tf.value.error = ''; tf.value.busy = true
  try {
    tf.value.codes = (await api.post('/auth/totp/recovery', { password: tf.value.password, code: tf.value.code })).data.recovery_codes
    tf.value.stage = 'codes'; tf.value.password = ''; tf.value.code = ''
    await auth.fetchMe()
  } catch (e) { tf.value.error = e.response?.data?.detail || t('Save failed') } finally { tf.value.busy = false }
}
function tfCancel() { tf.value = { stage: 'idle', password: '', setup: null, code: '', codes: [], error: '', busy: false } }
async function copyCodes() { try { await navigator.clipboard.writeText(tf.value.codes.join('\n')) } catch { /* clipboard blocked */ } }
</script>

<template>
  <div class="topbar"><h1>{{ t('Profile') }}</h1></div>
  <div class="content profile-wrap">
    <div v-if="me.two_step_required" class="alert alert-error" style="grid-column:1/-1" role="alert">
      <strong>{{ t('Your administrator requires two-step sign-in.') }}</strong>
      {{ t('Set it up below. Until then the rest of the app stays closed.') }}
    </div>
    <div class="card profile-hero">
      <span class="avatar avatar-xl" :class="'av-' + (me.avatar_color || 'green')">{{ shown.slice(0, 1).toUpperCase() }}</span>
      <div class="hero-main">
        <div class="hero-name">{{ shown }} <span class="state-pill is-on">{{ roleLabel }}</span></div>
        <div class="muted">{{ me.email || t('No email address yet') }}</div>
        <div class="hero-meta">
          <span>{{ t('Member since') }} {{ created }}</span>
          <span>{{ t('Last sign-in') }} {{ lastSignIn }}</span>
        </div>
      </div>
      <div class="swatches" role="radiogroup" :aria-label="t('Avatar colour')">
        <button v-for="c in COLORS" :key="c" type="button" role="radio" class="swatch" :class="['av-' + c, { on: (me.avatar_color || 'green') === c }]" :aria-checked="(me.avatar_color || 'green') === c" :title="colorLabel(c)" @click="pickColor(c)"></button>
      </div>
    </div>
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
          <div><dt>{{ t('Signs in with') }}</dt><dd>{{ sso ? t('Single sign-on') : t('Password') }}</dd></div>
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
    <div class="card">
      <div class="card-header"><h2>{{ t('Appearance') }}</h2></div>
      <div class="card-body">
        <p class="muted" style="margin-top:0">{{ t('Only changes how you see the app, in this browser. Choose "Default" to follow the setting your administrator chose.') }}</p>
        <AppearanceFields v-model="mine" personal :defaults="defaults" />
      </div>
    </div>
    </div>
    <div class="profile-col">
    <div v-if="!sso" class="card">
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

        <template v-else-if="tf.stage === 'new'">
          <p>{{ t('Enter your password and a current code to make a fresh set. The old codes stop working.') }}</p>
          <form @submit.prevent="tfNewCodes">
            <div class="form-row"><label for="tf-pw2">{{ t('Password') }}</label><input id="tf-pw2" v-model="tf.password" type="password" autocomplete="current-password" /></div>
            <div class="form-row"><label for="tf-c3">{{ t('Code') }}</label><input id="tf-c3" v-model="tf.code" autocomplete="one-time-code" /></div>
            <div class="flex" style="gap:8px">
              <button class="btn btn-primary" type="submit" :disabled="tf.busy || !tf.password || !tf.code">{{ t('Make new codes') }}</button>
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
          <template v-else>
            <p class="hint" style="margin-top:0">{{ t('Recovery codes left: {n}', { n: me.recovery_codes_left }) }}</p>
            <div class="flex" style="gap:8px">
              <button class="btn" type="button" @click="tf.stage = 'new'">{{ t('New recovery codes…') }}</button>
              <button class="btn" type="button" @click="tf.stage = 'off'">{{ t('Turn off…') }}</button>
            </div>
          </template>
        </template>
      </div>
    </div>

    <div class="card">
      <div class="card-header"><h2>{{ t('Sessions') }}</h2></div>
      <div class="card-body">
        <p class="muted" style="margin-top:0">{{ t('Signed in somewhere you no longer use? This signs out every other device. You stay signed in here.') }}</p>
        <div v-if="revokeMsg" class="alert alert-success">{{ revokeMsg }}</div>
        <button class="btn" type="button" :disabled="revoking" @click="signOutEverywhere">{{ t('Sign out everywhere else') }}</button>
      </div>
    </div>
    </div>
  </div>
</template>
