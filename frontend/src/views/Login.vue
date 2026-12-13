<script setup>
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { brand } from '../prefs'
import { useRoute, useRouter } from 'vue-router'
import { useAuth } from '../stores/auth'
import Icon from '../components/Icon.vue'
import ThemeSwitch from '../components/ThemeSwitch.vue'
import LangPicker from '../components/LangPicker.vue'
import { t } from '../i18n'
import api from '../api'
import { copyText } from '../utils/clipboard'

const auth = useAuth()
const router = useRouter()
const route = useRoute()
const notice = computed(() => (route.query.activated ? t('Your account is activated. Sign in below.') : route.query.reset ? t('Your password was changed. Sign in with the new one.') : route.query.restored ? t('The backup was restored. Sign in again.') : ''))
const username = ref('')
const password = ref('')
const error = ref('')
const loading = ref(false)
const lists = ref([])
const copied = ref('')

// The lists an admin chose to show here. A failure just leaves the page as a plain sign-in.
async function loadLists() {
  try { lists.value = (await api.get('/public/lists')).data } catch { /* keep what is shown */ }
}
const guide = ref({ columns: [], rows: [] })
const hasAddress = computed(() => guide.value.rows.some((r) => r.list_url))
async function loadGuide() {
  try { guide.value = (await api.get('/public/guide')).data } catch { /* keep what is shown */ }
}
const num = (n) => Number(n || 0).toLocaleString()
// Re-read the lists every minute (while the tab is visible) and tick the countdowns.
const tick = ref(0)
let poll = null
const utc = (iso) => new Date(iso.endsWith('Z') || iso.includes('+') ? iso : iso + 'Z').getTime()
const lastRefresh = (l) => {
  tick.value
  if (!l.last_refresh) return '—'
  const s = Math.max(0, (Date.now() - utc(l.last_refresh)) / 1000)
  return s < 90 ? t('just now') : s < 5400 ? t('{n} min ago', { n: Math.round(s / 60) }) : s < 129600 ? t('{n} h ago', { n: Math.round(s / 3600) }) : t('{n} d ago', { n: Math.round(s / 86400) })
}
const nextRefresh = (l) => {
  tick.value
  if (l.refresh_pending) return t('Soon')
  if (!l.next_refresh) return '—'
  const left = Math.round((utc(l.next_refresh) - Date.now()) / 60000)
  if (left <= 0) return t('Due now')
  const h = Math.floor(left / 60), m = left % 60
  return h ? `${h} h ${m} min` : `${m} min`
}
async function copy(l) {
  try { await copyText(l.url); copied.value = l.slug; setTimeout(() => { copied.value = '' }, 1500) } catch { /* clipboard blocked */ }
}

onBeforeUnmount(() => clearInterval(poll))
onMounted(async () => {
  loadLists()
  loadGuide()
  poll = setInterval(() => { if (!document.hidden) { tick.value++; loadLists(); loadGuide() } }, 60000)
  await auth.loadConfig()
  // Handle the token handed back by the OIDC callback via URL fragment.
  const hash = new URLSearchParams(location.hash.slice(1))
  const token = hash.get('token')
  if (token) {
    auth.setToken(token)
    history.replaceState(null, '', location.pathname)
    try {
      await auth.fetchMe()
      router.push('/')
    } catch {
      error.value = t('OIDC sign-in failed')
    }
  }
})

const otp = ref('')
const needOtp = ref(false)
const guestBusy = ref(false)
async function continueAsGuest() {
  error.value = ''
  guestBusy.value = true
  try {
    await auth.loginAsGuest()
    router.push('/')
  } catch (e) {
    error.value = e.response?.data?.detail || t('Login failed')
  } finally { guestBusy.value = false }
}

async function submit() {
  error.value = ''
  loading.value = true
  try {
    await auth.login(username.value, password.value, needOtp.value ? otp.value : '')
    router.push('/')
  } catch (e) {
    if (e.response?.headers?.['x-otp-required']) {
      // Password accepted; the account has a second step. Ask for the code instead of failing.
      const first = !needOtp.value
      needOtp.value = true
      error.value = first ? '' : t('That code is not correct')
      otp.value = ''
    } else {
      error.value = e.response?.data?.detail || t('Login failed')
    }
  } finally {
    loading.value = false
  }
}

function oidcLogin() {
  location.href = '/api/auth/oidc/login'
}
</script>

<template>
  <div class="login-wrap" :class="{ split: lists.length }">
    <div class="login-card">
      <div class="login-logo"><img src="/icon.svg" class="login-icon" :alt="brand.name" /></div>
      <h1>{{ brand.name }}</h1>
      <p class="login-sub">{{ t('Sign in to manage your DNS fleet') }}</p>

      <div v-if="notice && !error" class="alert alert-success">{{ notice }}</div>
      <div v-if="error" class="alert alert-error">{{ error }}</div>

      <form @submit.prevent="submit">
        <div class="form-row">
          <label>{{ t('Username') }}</label>
          <input v-model="username" autocomplete="username" required :readonly="needOtp" />
        </div>
        <div class="form-row">
          <label>{{ t('Password') }}</label>
          <input v-model="password" type="password" autocomplete="current-password" required :readonly="needOtp" />
          <div v-if="!needOtp && (auth.signupEnabled || auth.resetEnabled)" class="login-aux">
            <span v-if="auth.signupEnabled">{{ t('No account yet?') }} <router-link to="/register">{{ t('Create an account') }}</router-link></span>
            <router-link v-if="auth.resetEnabled" to="/forgot" class="forgot-link">{{ t('Forgot password?') }}</router-link>
          </div>
        </div>
        <div v-if="needOtp" class="form-row">
          <label for="otp">{{ t('Code from your authenticator app') }}</label>
          <input id="otp" v-model="otp" inputmode="numeric" autocomplete="one-time-code" autofocus required />
          <div class="hint">{{ t('Lost your phone? Use one of your recovery codes instead.') }}</div>
        </div>
        <button class="btn btn-primary" style="width:100%" :disabled="loading">
          <span v-if="loading" class="spinner"></span>
          <span>{{ t('Sign in') }}</span>
        </button>
      </form>

      <div v-if="auth.guestEnabled" class="divider">{{ t('or') }}</div>
      <button v-if="auth.guestEnabled" type="button" class="btn guest-btn" :disabled="guestBusy" @click="continueAsGuest">{{ t('Continue as guest') }}</button>

      <template v-if="auth.oidcEnabled">
        <div class="divider">{{ t('or') }}</div>
        <button class="btn" style="width:100%" @click="oidcLogin">{{ auth.oidcLabel }}</button>
      </template>

      <div class="login-tools">
        <ThemeSwitch />
        <LangPicker up />
      </div>
    </div>

    <section v-if="lists.length" class="login-lists" :aria-label="t('Protection lists')">
      <h2>{{ t('Protection lists') }}</h2>
      <div class="login-list-grid">
        <article v-for="l in lists" :key="l.slug" class="login-list">
          <div class="login-list-top">
            <h3>{{ l.name }}</h3>
            <div class="login-list-actions">
              <button type="button" class="btn btn-sm" :title="t('Copy address')" @click="copy(l)">
                <Icon :name="copied === l.slug ? 'check' : 'copy'" :size="14" />{{ copied === l.slug ? t('Copied!') : t('Copy') }}
              </button>
              <a class="btn btn-sm" :href="l.url" :title="t('Open in a new tab')" target="_blank" rel="noopener">
                <Icon name="external" :size="14" />{{ t('Open') }}
              </a>
            </div>
          </div>
          <div class="login-list-count">
            <span class="login-list-n" :class="{ allow: l.kind === 'allowlist' }">{{ num(l.domains) }}</span>
            <span class="login-list-what">{{ t(l.kind === 'allowlist' ? 'Exception rules' : 'Blocking rules') }}</span>
          </div>
          <dl class="login-list-meta">
            <div><dt>{{ t('Last refresh') }}</dt><dd>{{ lastRefresh(l) }}</dd></div>
            <div><dt>{{ t('Next refresh') }}</dt><dd>{{ nextRefresh(l) }}</dd></div>
            <div><dt>{{ t('Added / removed') }}</dt>
              <dd v-if="l.added == null">—</dd>
              <dd v-else><span class="delta-add">+{{ num(l.added) }}</span> / <span class="delta-rem">−{{ num(l.removed) }}</span></dd></div>
          </dl>
        </article>
      </div>
    </section>

    <section v-if="guide.rows.length" class="login-lists login-guide" :aria-label="t('Which list suits you')">
      <table>
        <thead><tr><th v-for="c in guide.columns" :key="c">{{ t(c) }}</th><th v-if="hasAddress">{{ t('Address') }}</th></tr></thead>
        <tbody>
          <tr v-for="r in guide.rows" :key="r.name">
            <td :data-label="t(guide.columns[0])" class="guide-name">
              <a v-if="r.url" :href="r.url" target="_blank" rel="noopener">{{ r.name }}</a>
              <template v-else>{{ r.name }}</template>
            </td>
            <td :data-label="t(guide.columns[1])" class="guide-rules">{{ r.list_domains == null ? '—' : num(r.list_domains) }}</td>
            <td :data-label="t(guide.columns[2])">{{ t(r.best_for) }}</td>
            <td :data-label="t(guide.columns[3])">{{ t(r.risk) }}</td>
            <td v-if="hasAddress" :data-label="t('Address')" class="guide-addr">
              <template v-if="r.list_url">
                <button type="button" class="btn btn-sm" :title="t('Copy address')" @click="copy({ url: r.list_url, slug: 'guide-' + r.name })">
                  <Icon :name="copied === 'guide-' + r.name ? 'check' : 'copy'" :size="14" />{{ copied === 'guide-' + r.name ? t('Copied!') : t('Copy') }}
                </button>
                <a class="btn btn-sm" :href="r.list_url" target="_blank" rel="noopener" :title="t('Open in a new tab')"><Icon name="external" :size="14" />{{ t('Open') }}</a>
              </template>
            </td>
          </tr>
        </tbody>
      </table>
    </section>
    <footer v-if="brand.footer" class="login-footer">{{ brand.footer }}</footer>
  </div>
</template>
