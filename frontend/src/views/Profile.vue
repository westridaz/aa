<script setup>
// Your own profile: what you may change about yourself. Username and role stay with the admins.
import { computed, ref } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import { t, localeTag } from '../i18n'

const auth = useAuth()
const me = computed(() => auth.user || {})
const form = ref({ display_name: me.value.display_name || '', email: me.value.email || '' })
const saving = ref(false)
const msg = ref('')
const error = ref('')

const roleLabel = computed(() => ({ admin: t('Administrator'), editor: t('Editor'), viewer: t('Viewer') }[me.value.role] || me.value.role))
const created = computed(() => (me.value.created_at ? new Date(me.value.created_at).toLocaleDateString(localeTag(), { dateStyle: 'long' }) : '—'))
const sso = computed(() => !!me.value.oidc_sub)

async function saveProfile() {
  error.value = ''; msg.value = ''; saving.value = true
  try {
    const { data } = await api.patch('/auth/profile', form.value)
    auth.user = data
    msg.value = t('Profile saved')
  } catch (e) { error.value = e.response?.data?.detail || t('Save failed') } finally { saving.value = false }
}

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
</script>

<template>
  <div class="topbar"><h1>{{ t('Profile') }}</h1></div>
  <div class="content profile-wrap">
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
</template>
