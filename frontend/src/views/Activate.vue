<script setup>
import { onMounted, ref } from 'vue'
import { useRoute } from 'vue-router'
import api from '../api'
import AuthCard from '../components/AuthCard.vue'
import { t } from '../i18n'

const token = useRoute().query.token || ''
const state = ref('working')
const error = ref('')
onMounted(async () => {
  if (!token) { state.value = 'failed'; error.value = t('This link is not complete.'); return }
  try { await api.post('/auth/activate', { token }); state.value = 'ok' }
  catch (e) { state.value = 'failed'; error.value = e.response?.data?.detail || t('Something went wrong') }
})
</script>

<template>
  <AuthCard :sub="t('Activating your account')">
    <div v-if="state === 'working'" class="muted" style="text-align:center"><span class="spinner dark"></span></div>
    <template v-else-if="state === 'ok'">
      <div class="alert alert-success">{{ t('Your account is active. You can sign in now.') }}</div>
      <router-link to="/login" class="btn btn-primary" style="width:100%;text-align:center">{{ t('Sign in') }}</router-link>
    </template>
    <template v-else>
      <div class="alert alert-error">{{ error }}</div>
      <router-link to="/login" class="btn" style="width:100%;text-align:center">{{ t('Back to sign in') }}</router-link>
    </template>
  </AuthCard>
</template>
