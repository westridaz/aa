<script setup>
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import api from '../api'
import AuthCard from '../components/AuthCard.vue'
import { t } from '../i18n'

const token = useRoute().query.token || ''
const router = useRouter()
const pw = ref('')
const again = ref('')
const busy = ref(false)
const done = ref(false)
const error = ref('')
async function submit() {
  error.value = ''
  if (pw.value !== again.value) { error.value = t('The two new passwords are not the same'); return }
  busy.value = true
  try { await api.post('/auth/reset', { token, new_password: pw.value }); done.value = true; setTimeout(() => router.replace('/login?reset=1'), 2500) }
  catch (e) { error.value = e.response?.data?.detail || t('Something went wrong') } finally { busy.value = false }
}
</script>

<template>
  <AuthCard :sub="t('Choose a new password')">
    <template v-if="done">
      <div class="alert alert-success">{{ t('Your password was changed. You can sign in now.') }}</div>
      <router-link to="/login?reset=1" class="btn btn-primary" style="width:100%;text-align:center">{{ t('Sign in') }}</router-link>
    </template>
    <template v-else-if="!token">
      <div class="alert alert-error">{{ t('This link is not complete. Use the link from the email, or ask for a new one.') }}</div>
      <router-link to="/forgot" class="btn" style="width:100%;text-align:center">{{ t('Ask for a new link') }}</router-link>
    </template>
    <form v-else @submit.prevent="submit">
      <div v-if="error" class="alert alert-error">{{ error }} <router-link to="/forgot">{{ t('Ask for a new link') }}</router-link></div>
      <div class="form-row"><label for="n-pw">{{ t('New password') }}</label><input id="n-pw" v-model="pw" type="password" autocomplete="new-password" required minlength="8" />
        <div class="hint">{{ t('At least 8 characters.') }}</div></div>
      <div class="form-row"><label for="n-pw2">{{ t('New password again') }}</label><input id="n-pw2" v-model="again" type="password" autocomplete="new-password" required /></div>
      <button class="btn btn-primary" style="width:100%" :disabled="busy"><span v-if="busy" class="spinner"></span><span>{{ t('Change password') }}</span></button>
    </form>
  </AuthCard>
</template>
