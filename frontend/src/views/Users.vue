<script setup>
import { ref, onMounted } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import Modal from '../components/Modal.vue'
import { t, localeTag } from '../i18n'

const auth = useAuth()
const users = ref([])
const showModal = ref(false)
const editing = ref(null)
const form = ref({})
const error = ref('')

const signupOn = ref(false)
const mailReady = ref(false)
const signupError = ref('')
const guestOn = ref(false)
const guestShow = ref({ backends: true, lists: true, sources: true, insights: true })
const PARTS = [['backends', 'Backend status'], ['lists', 'Blocklists and allowlists'], ['sources', 'List sources'], ['insights', 'Insights → Lists']]
const guestBusy = ref(false)
async function load() {
  users.value = (await api.get('/users')).data
  try { const r = (await api.get('/auth/registration-settings')).data; signupOn.value = r.enabled; mailReady.value = r.mail_ready } catch { /* admin only */ }
  try { const g = (await api.get('/auth/guest-settings')).data; guestOn.value = g.enabled; guestShow.value = g.show } catch { /* admin only */ }
}
async function setGuest(on) {
  guestBusy.value = true
  try { guestOn.value = (await api.put('/auth/guest-settings', { enabled: on })).data.enabled } finally { guestBusy.value = false }
}
async function setSignup(on) {
  signupError.value = ''
  try { const r = (await api.put('/auth/registration-settings', { enabled: on })).data; signupOn.value = r.enabled }
  catch (e) { signupError.value = e.response?.data?.detail || t('Save failed') }
}
async function setPart(key, on) {
  guestBusy.value = true
  try { guestShow.value = (await api.put('/auth/guest-settings', { show: { [key]: on } })).data.show } finally { guestBusy.value = false }
}

function openCreate() {
  editing.value = null
  form.value = { username: '', email: '', password: '', role: 'viewer' }
  error.value = ''
  showModal.value = true
}
function openEdit(u) {
  editing.value = u
  form.value = { username: u.username, email: u.email || '', role: u.role, is_active: u.is_active, password: '' }
  error.value = ''
  showModal.value = true
}

async function save() {
  error.value = ''
  try {
    if (editing.value) {
      const payload = { ...form.value }
      if (!payload.password) delete payload.password
      await api.patch(`/users/${editing.value.id}`, payload)
      if (editing.value.id === auth.user?.id) await auth.fetchMe()      // the name in the sidebar
    } else {
      await api.post('/users', form.value)
    }
    showModal.value = false
    await load()
  } catch (e) { error.value = e.response?.data?.detail || t('Save failed') }
}

async function resetTotp() {
  if (!confirm(t('Turn off two-step sign-in for "{name}"?', { name: editing.value.username }))) return
  try { await api.post(`/users/${editing.value.id}/totp-reset`); showModal.value = false; await load() }
  catch (e) { error.value = e.response?.data?.detail || t('Save failed') }
}

async function remove(u) {
  if (!confirm(t('Delete user "{name}"?', { name: u.username }))) return
  try { await api.delete(`/users/${u.id}`); await load() }
  catch (e) { alert(e.response?.data?.detail || t('Delete failed')) }
}

function fmt(d) { return d ? new Date(d).toLocaleDateString(localeTag()) : '—' }

onMounted(load)
</script>

<template>
  <div class="topbar">
    <h1>{{ t('Users') }}</h1>
    <button class="btn btn-primary" @click="openCreate">{{ t('+ Add user') }}</button>
  </div>
  <div class="content">
    <div class="card" style="margin-bottom:18px">
      <div class="card-body flex" style="justify-content:space-between;gap:16px;align-items:center;flex-wrap:wrap">
        <div>
          <strong>{{ t('Account sign-up') }}</strong>
          <div class="muted">{{ t('Shows “Create an account” on the sign-in page. People confirm their email address with a link, then get read-only (Viewer) access. You can change their role here afterwards.') }}</div>
          <div v-if="!mailReady" class="muted">{{ t('Needs an email channel for account emails first:') }} <router-link to="/notifications">{{ t('System → Notifications') }}</router-link></div>
          <div v-if="signupError" class="alert alert-error" style="margin-top:8px">{{ signupError }}</div>
        </div>
        <button class="btn" :class="signupOn ? 'btn-primary' : ''" :disabled="!mailReady && !signupOn" role="switch" :aria-checked="signupOn" @click="setSignup(!signupOn)">
          {{ signupOn ? t('On') : t('Off') }}
        </button>
      </div>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="card-body flex" style="justify-content:space-between;gap:16px;align-items:center;flex-wrap:wrap">
        <div>
          <strong>{{ t('Guest access') }}</strong>
          <div class="muted">{{ t('Adds a “Continue as guest” button to the sign-in page. Guests can only look, never change anything. Their session ends after 4 hours.') }}</div>
        </div>
        <button class="btn" :class="guestOn ? 'btn-primary' : ''" :disabled="guestBusy" role="switch" :aria-checked="guestOn" @click="setGuest(!guestOn)">
          {{ guestOn ? t('On') : t('Off') }}
        </button>
      </div>
      <div class="card-body" style="border-top:1px solid var(--border)">
        <div class="muted" style="margin-bottom:8px">{{ t('What guests can see') }}</div>
        <div class="flex guest-parts" style="gap:8px 22px;flex-wrap:wrap">
          <label v-for="p in PARTS" :key="p[0]">
            <input type="checkbox" :checked="guestShow[p[0]]" :disabled="guestBusy" @change="setPart(p[0], $event.target.checked)" />{{ t(p[1]) }}
          </label>
        </div>
      </div>
    </div>
    <div class="card">
      <table>
        <thead><tr><th>{{ t('Username') }}</th><th>{{ t('Email') }}</th><th>{{ t('Role') }}</th><th>{{ t('Signs in with') }}</th><th>{{ t('Two-step') }}</th><th>{{ t('Status') }}</th><th>{{ t('Created') }}</th><th></th></tr></thead>
        <tbody>
          <tr v-for="u in users" :key="u.id">
            <td><strong>{{ u.username }}</strong><span v-if="u.id === auth.user?.id" class="muted"> ({{ t('you') }})</span><span v-if="u.created_via === 'signup'" class="badge" style="margin-left:8px">{{ t('signed up') }}</span></td>
            <td class="muted">{{ u.email || '—' }}</td>
            <td><span class="badge" :class="`role-${u.role}`">{{ t(u.role) }}</span></td>
            <td class="muted">{{ u.oidc_sub ? t('Single sign-on') : t('Password') }}</td>
            <td><span v-if="u.totp_enabled" class="badge synced">{{ t('On') }}</span><span v-else class="muted">—</span></td>
            <td>
              <span v-if="u.is_active" class="badge synced">{{ t('active') }}</span>
              <span v-else-if="u.pending_activation" class="badge">{{ t('waiting for activation') }}</span>
              <span v-else class="badge offline">{{ t('disabled') }}</span>
            </td>
            <td class="muted">{{ fmt(u.created_at) }}</td>
            <td class="row-actions">
              <button class="btn btn-sm" @click="openEdit(u)">{{ t('Edit') }}</button>
              <button class="btn btn-sm btn-danger" :disabled="u.id === auth.user?.id" @click="remove(u)">{{ t('Delete') }}</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>

  <Modal v-if="showModal" :title="editing ? t('Edit {name}', { name: editing.username }) : t('Add user')" @close="showModal = false">
    <div v-if="error" class="alert alert-error">{{ error }}</div>
    <div class="form-row">
      <label>{{ t('Username') }}</label>
      <input v-model="form.username" autocomplete="off" />
    </div>
    <div class="form-row">
      <label>{{ t('Email') }}</label>
      <input v-model="form.email" type="email" />
    </div>
    <div class="form-row">
      <label>{{ t('Role') }}</label>
      <select v-model="form.role">
        <option value="viewer">{{ t('Viewer — read-only') }}</option>
        <option value="editor">{{ t('Editor — manage zones, servers, records') }}</option>
        <option value="admin">{{ t('Admin — full control incl. users') }}</option>
      </select>
    </div>
    <div class="form-row">
      <label>{{ editing ? t('New password (leave blank to keep)') : t('Password') }}</label>
      <input v-model="form.password" type="password" autocomplete="new-password" />
    </div>
    <div v-if="editing" class="form-row checkbox-row">
      <input type="checkbox" id="active" v-model="form.is_active" />
      <label for="active" style="margin:0">{{ t('Active') }}</label>
    </div>
    <div v-if="editing && editing.totp_enabled" class="form-row">
      <label>{{ t('Two-step sign-in') }}</label>
      <button class="btn btn-sm" type="button" @click="resetTotp">{{ t('Reset two-step sign-in') }}</button>
      <div class="hint">{{ t('For someone who lost their phone and recovery codes. They can set it up again afterwards.') }}</div>
    </div>
    <template #footer>
      <button class="btn" @click="showModal = false">{{ t('Cancel') }}</button>
      <button class="btn btn-primary" @click="save">{{ t('Save') }}</button>
    </template>
  </Modal>
</template>
