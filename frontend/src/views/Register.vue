<script setup>
import { ref } from 'vue'
import { useRouter } from 'vue-router'
import api from '../api'
import { useAuth } from '../stores/auth'
import AuthCard from '../components/AuthCard.vue'
import { t } from '../i18n'

const auth = useAuth()
const router = useRouter()
auth.loadConfig().then(() => { if (!auth.signupEnabled) router.replace('/login') })

const f = ref({ username: '', display_name: '', email: '', password: '', again: '', website: '' })
const error = ref('')
const busy = ref(false)
const done = ref(false)

async function submit() {
  error.value = ''
  if (f.value.password !== f.value.again) { error.value = t('The two passwords are not the same'); return }
  busy.value = true
  try {
    const { again, ...body } = f.value
    await api.post('/auth/register', body)
    done.value = true
  } catch (e) { error.value = e.response?.data?.detail || t('Sign-up failed') } finally { busy.value = false }
}
</script>

<template>
  <AuthCard :sub="t('Create an account')">
    <template v-if="done">
      <div class="alert alert-success">{{ t('Check your email. We sent a link to activate your account.') }}</div>
      <p class="muted" style="font-size:13px">{{ t('The link works for 48 hours. New accounts can look but not change anything; an administrator can give you more access later.') }}</p>
      <router-link to="/login" class="btn" style="width:100%;text-align:center">{{ t('Back to sign in') }}</router-link>
    </template>
    <form v-else @submit.prevent="submit">
      <div v-if="error" class="alert alert-error">{{ error }}</div>
      <div class="form-row"><label for="r-user">{{ t('Username') }}</label><input id="r-user" v-model="f.username" autocomplete="username" required minlength="3" maxlength="32" /></div>
      <div class="form-row"><label for="r-name">{{ t('Display name') }}</label><input id="r-name" v-model="f.display_name" autocomplete="name" maxlength="60" :placeholder="t('Optional')" /></div>
      <div class="form-row"><label for="r-mail">{{ t('Email') }}</label><input id="r-mail" v-model="f.email" type="email" autocomplete="email" required /></div>
      <div class="form-row"><label for="r-pw">{{ t('Password') }}</label><input id="r-pw" v-model="f.password" type="password" autocomplete="new-password" required minlength="8" />
        <div class="hint">{{ t('At least 8 characters.') }}</div></div>
      <div class="form-row"><label for="r-pw2">{{ t('New password again') }}</label><input id="r-pw2" v-model="f.again" type="password" autocomplete="new-password" required /></div>
      <input v-model="f.website" class="hp" tabindex="-1" autocomplete="off" aria-hidden="true" />
      <button class="btn btn-primary" style="width:100%" :disabled="busy"><span v-if="busy" class="spinner"></span><span>{{ t('Create account') }}</span></button>
      <p class="signup-line"><router-link to="/login">{{ t('Back to sign in') }}</router-link></p>
    </form>
  </AuthCard>
</template>
