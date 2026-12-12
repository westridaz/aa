<script setup>
import { onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import api from '../api'
import AuthCard from '../components/AuthCard.vue'
import { t } from '../i18n'

const token = useRoute().query.token || ''
const router = useRouter()
const state = ref('working')
const error = ref('')
onMounted(async () => {
  if (!token) { state.value = 'failed'; error.value = t('This link is not complete.'); return }
  try {
    await api.post('/auth/activate', { token }); state.value = 'ok'
    setTimeout(() => router.replace('/login?activated=1'), 2500)       // show the confirmation, then on to sign in
  }
  catch (e) { state.value = 'failed'; error.value = e.response?.data?.detail || t('Something went wrong') }
})
</script>

<template>
  <AuthCard :sub="t('Activating your account')">
    <div v-if="state === 'working'" class="muted" style="text-align:center"><span class="spinner dark"></span></div>
    <template v-else-if="state === 'ok'">
      <div class="alert alert-success">{{ t('Your account is activated.') }}</div>
      <p class="muted" style="font-size:13px;text-align:center">{{ t('Taking you to the sign-in page…') }}</p>
      <router-link to="/login?activated=1" class="btn btn-primary" style="width:100%;text-align:center">{{ t('Sign in') }}</router-link>
    </template>
    <template v-else>
      <div class="alert alert-error">{{ error }}</div>
      <router-link to="/login" class="btn" style="width:100%;text-align:center">{{ t('Back to sign in') }}</router-link>
    </template>
  </AuthCard>
</template>
