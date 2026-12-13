<script setup>
import { computed, ref, onMounted } from 'vue'
import { fmtDate } from '../format'
import api from '../api'
import { useAuth } from '../stores/auth'
import Modal from '../components/Modal.vue'
import { t } from '../i18n'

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
// ---- two-step sign-in for everyone ----
const sec = ref({ require_two_step: false, without_two_step: [], session_hours: 12, session_choices: [1, 4, 12, 24, 168] })
const secBusy = ref(false)
const secError = ref('')
async function loadSecurity() { try { sec.value = (await api.get('/security-settings')).data } catch { /* admin only */ } }
const hoursLabel = (h) => (h === 168 ? t('7 days') : h === 24 ? t('24 hours') : h === 1 ? t('1 hour') : t('{n} hours', { n: h }))
async function setSessionHours(h) {
  secBusy.value = true; secError.value = ''
  try { sec.value = (await api.put('/security-settings', { session_hours: Number(h) })).data }
  catch (e) { secError.value = e.response?.data?.detail || t('Save failed') } finally { secBusy.value = false }
}
async function setRequireTwoStep(on) {
  if (on && !confirm(t('From now on everyone who signs in with a password must set up two-step sign-in before they can use the app. Continue?'))) return
  secBusy.value = true; secError.value = ''
  try { sec.value = (await api.put('/security-settings', { require_two_step: on })).data; await auth.fetchMe() }
  catch (e) { secError.value = e.response?.data?.detail || t('Save failed') } finally { secBusy.value = false }
}

// ---- what each role may do ----
const perm = ref({ caps: [], matrix: { editor: [], viewer: [] }, defaults: {} })
const permBusy = ref(false)
const permMsg = ref('')
const CAP_LABELS = {
  zones: 'Zones and forward zones', servers: 'Servers and agents', load_balancers: 'Load balancers', provision: 'Provision hosts',
  sync: 'Run a sync', updates: 'Run updates', server_ui: 'Open the AdGuard Home UI of a server',
  records: 'DNS records', upstreams: 'Upstreams', filtering: 'Filtering and blocked services', lists: 'Filter lists',
  clients: 'Clients', settings: 'DNS settings', querylog: 'See the query log',
}
const GROUPS = computed(() => {
  const out = []
  for (const c of perm.value.caps) {
    let g = out.find((x) => x.name === c.group)
    if (!g) { g = { name: c.group, caps: [] }; out.push(g) }
    g.caps.push(c.key)
  }
  return out
})
const has = (role, key) => perm.value.matrix[role].includes(key)
async function loadPermissions() { try { perm.value = (await api.get('/permissions')).data } catch { /* admin only */ } }
async function togglePerm(role, key, on) {
  const next = { editor: [...perm.value.matrix.editor], viewer: [...perm.value.matrix.viewer] }
  next[role] = on ? [...next[role], key] : next[role].filter((k) => k !== key)
  permBusy.value = true; permMsg.value = ''
  try { perm.value = (await api.put('/permissions', next)).data; permMsg.value = t('Saved') } finally { permBusy.value = false }
}
async function resetPermissions() {
  if (!confirm(t('Put the permissions of Editors and Viewers back to the defaults?'))) return
  permBusy.value = true
  try { perm.value = (await api.delete('/permissions')).data; permMsg.value = t('Saved') } finally { permBusy.value = false }
}

// ---- activation mail ----
const resent = ref('')
async function resend(u) {
  resent.value = ''
  try { await api.post(`/users/${u.id}/resend-activation`); resent.value = t('Activation email sent to {email}', { email: u.email }) }
  catch (e) { alert(e.response?.data?.detail || t('Save failed')) }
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

function fmt(d) { return d ? fmtDate(d) : '—' }

onMounted(() => { load(); loadSecurity(); loadPermissions() })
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
    <div class="card" style="margin-bottom:18px">
      <div class="card-body flex" style="justify-content:space-between;gap:16px;align-items:center;flex-wrap:wrap">
        <div>
          <strong>{{ t('Two-step sign-in for everyone') }}</strong>
          <div class="muted">{{ t('People who sign in with a password must set up an authenticator app before they can use anything else. Single sign-on users are not asked: their identity provider decides.') }}</div>
          <div v-if="sec.require_two_step && sec.without_two_step.length" class="muted">{{ t('Still to set up: {names}', { names: sec.without_two_step.join(', ') }) }}</div>
          <div v-if="secError" class="alert alert-error" style="margin-top:8px">{{ secError }}</div>
        </div>
        <button class="btn" :class="sec.require_two_step ? 'btn-primary' : ''" :disabled="secBusy" role="switch" :aria-checked="sec.require_two_step" @click="setRequireTwoStep(!sec.require_two_step)">
          {{ sec.require_two_step ? t('On') : t('Off') }}
        </button>
      </div>
    </div>
    <div class="card" style="margin-bottom:18px">
      <div class="card-body flex" style="justify-content:space-between;gap:16px;align-items:center;flex-wrap:wrap">
        <div>
          <strong>{{ t('Stay signed in for') }}</strong>
          <div class="muted">{{ t('How long a new sign-in lasts before the password is asked again. People who are already signed in keep what they had.') }}</div>
        </div>
        <select style="width:auto;min-width:160px" :value="sec.session_hours" :disabled="secBusy" :aria-label="t('Stay signed in for')" @change="setSessionHours($event.target.value)">
          <option v-for="h in sec.session_choices" :key="h" :value="h">{{ hoursLabel(h) }}</option>
        </select>
      </div>
    </div>
    <div v-if="resent" class="alert alert-success" style="margin-bottom:12px">{{ resent }}</div>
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
              <button v-if="!u.is_active && u.email && u.created_via === 'signup'" class="btn btn-sm" @click="resend(u)">{{ t('Resend activation') }}</button>
              <button class="btn btn-sm" @click="openEdit(u)">{{ t('Edit') }}</button>
              <button class="btn btn-sm btn-danger" :disabled="u.id === auth.user?.id" @click="remove(u)">{{ t('Delete') }}</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="card perm-card" style="margin-top:18px">
      <div class="card-header">
        <h2>{{ t('What each role may do') }}</h2>
        <button class="btn btn-sm" :disabled="permBusy" @click="resetPermissions">{{ t('Reset to defaults') }}</button>
      </div>
      <div class="card-body">
        <p class="muted" style="margin-top:0">{{ t('Administrators can always do everything. Choose where Editors and Viewers may make changes. Everyone can look at everything, except where noted.') }}</p>
        <table class="perm-table">
          <thead><tr><th></th><th>{{ t('Administrator') }}</th><th>{{ t('Editor') }}</th><th>{{ t('Viewer') }}</th></tr></thead>
          <tbody>
            <template v-for="g in GROUPS" :key="g.name">
              <tr class="perm-group"><th colspan="4">{{ t(g.name) }}</th></tr>
              <tr v-for="k in g.caps" :key="k">
                <td>{{ t(CAP_LABELS[k] || k) }}</td>
                <td><input type="checkbox" checked disabled :aria-label="t('Administrator')" /></td>
                <td><input type="checkbox" :checked="has('editor', k)" :disabled="permBusy" :aria-label="t('Editor') + ': ' + t(CAP_LABELS[k] || k)" @change="togglePerm('editor', k, $event.target.checked)" /></td>
                <td><input type="checkbox" :checked="has('viewer', k)" :disabled="permBusy" :aria-label="t('Viewer') + ': ' + t(CAP_LABELS[k] || k)" @change="togglePerm('viewer', k, $event.target.checked)" /></td>
              </tr>
            </template>
          </tbody>
        </table>
        <div v-if="permMsg" class="hint" style="margin-top:8px">{{ permMsg }}</div>
        <div class="hint" style="margin-top:8px">{{ t('Users, backups, notifications and the other pages under System always need an administrator.') }}</div>
      </div>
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
