<script setup>
import { ref } from 'vue'
import api from '../api'
import AuthCard from '../components/AuthCard.vue'
import { t } from '../i18n'

const identifier = ref('')
const busy = ref(false)
const done = ref(false)
const error = ref('')
async function submit() {
  error.value = ''; busy.value = true
  try { await api.post('/auth/forgot', { identifier: identifier.value }); done.value = true }
  catch (e) { error.value = e.response?.data?.detail || t('Something went wrong') } finally { busy.value = false }
}
</script>

<template>
  <AuthCard :sub="t('Forgot your password?')">
    <template v-if="done">
      <div class="alert alert-success">{{ t('If that account exists, we sent an email with a link to reset the password.') }}</div>
      <p class="muted" style="font-size:13px">{{ t('The link works for 60 minutes. Nothing arrived? Check your spam folder.') }}</p>
      <router-link to="/login" class="btn" style="width:100%;text-align:center">{{ t('Back to sign in') }}</router-link>
    </template>
    <form v-else @submit.prevent="submit">
      <div v-if="error" class="alert alert-error">{{ error }}</div>
      <p class="muted" style="font-size:13px;margin-top:0">{{ t('Enter your username or the email address on your account and we will send you a link.') }}</p>
      <div class="form-row"><label for="f-id">{{ t('Username or email') }}</label><input id="f-id" v-model="identifier" autocomplete="username" required /></div>
      <button class="btn btn-primary" style="width:100%" :disabled="busy || !identifier"><span v-if="busy" class="spinner"></span><span>{{ t('Send reset link') }}</span></button>
      <p class="signup-line"><router-link to="/login">{{ t('Back to sign in') }}</router-link></p>
    </form>
  </AuthCard>
</template>
