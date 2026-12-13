<script setup>
// System → General: the defaults for how the app looks and formats things, and its branding.
import { computed, onMounted, ref } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import { t } from '../i18n'
import AppearanceFields from '../components/AppearanceFields.vue'
import { BUILT_IN, setDefaults } from '../prefs'
import { fmtDateTime } from '../format'

const auth = useAuth()
const form = ref({ ...BUILT_IN })
const busy = ref(false)
const msg = ref('')
const error = ref('')

async function load() {
  try { form.value = { ...BUILT_IN, ...(await api.get('/general')).data } }
  catch (e) { error.value = e.response?.data?.detail || t('Could not load the settings') }
}
onMounted(load)

async function save(what) {
  error.value = ''; msg.value = ''; busy.value = true
  try {
    const data = (await api.put('/general', form.value)).data
    form.value = { ...BUILT_IN, ...data }
    setDefaults(data)
    await auth.loadConfig()
    msg.value = what === 'branding' ? t('Branding saved') : t('Appearance saved')
  } catch (e) { error.value = e.response?.data?.detail || t('Save failed') } finally { busy.value = false }
}
function reset(what) {
  const keys = what === 'branding' ? ['brand_name', 'tagline', 'footer'] : ['font', 'font_size', 'language', 'time_format', 'date_format', 'server_names', 'timezone']
  form.value = { ...form.value, ...Object.fromEntries(keys.map((k) => [k, BUILT_IN[k]])) }
}
const sample = computed(() => fmtDateTime(new Date()))
</script>

<template>
  <div class="topbar"><h1>{{ t('General') }}</h1></div>
  <div class="content general-page">
    <div v-if="error" class="alert alert-error">{{ error }}</div>
    <div v-if="msg" class="alert alert-success">{{ msg }}</div>

    <div class="card">
      <div class="card-header"><h2>{{ t('Appearance') }}</h2></div>
      <form class="card-body" @submit.prevent="save('appearance')">
        <p class="muted" style="margin-top:0">{{ t('These are the defaults for everybody. Each person can change them for themselves in their profile.') }}</p>
        <AppearanceFields v-model="form" />
        <div class="preview-line">{{ t('Right now, in the app: {time}', { time: sample }) }}</div>
        <div class="flex" style="gap:8px;margin-top:16px">
          <button class="btn btn-primary" type="submit" :disabled="busy">{{ t('Save changes') }}</button>
          <button class="btn" type="button" @click="reset('appearance')">{{ t('Reset') }}</button>
        </div>
      </form>
    </div>

    <div class="card">
      <div class="card-header"><h2>{{ t('Branding') }}</h2></div>
      <form class="card-body" @submit.prevent="save('branding')">
        <p class="muted" style="margin-top:0">{{ t('The name and texts shown in the menu, on the sign-in page and in the browser tab. Leave a field empty to use the built-in one.') }}</p>
        <div class="appearance-grid">
          <div class="form-row"><label for="br-name">{{ t('Brand name') }}</label><input id="br-name" v-model="form.brand_name" maxlength="40" placeholder="AdGuard Admin" /></div>
          <div class="form-row"><label for="br-tag">{{ t('Tagline') }}</label><input id="br-tag" v-model="form.tagline" maxlength="60" :placeholder="t('DNS fleet manager')" /></div>
          <div class="form-row"><label for="br-foot">{{ t('Footer') }}</label><input id="br-foot" v-model="form.footer" maxlength="160" placeholder="© (year) Your name" />
            <div class="hint">{{ t('Shown at the bottom of every page. Write (year) and it always shows the current year.') }}</div></div>
        </div>
        <div class="flex" style="gap:8px;margin-top:8px">
          <button class="btn btn-primary" type="submit" :disabled="busy">{{ t('Save changes') }}</button>
          <button class="btn" type="button" @click="reset('branding')">{{ t('Reset') }}</button>
        </div>
      </form>
    </div>
  </div>
</template>
