<script setup>
// R6.4.2 Certificate Manager: the public wildcard certificate NPMplus renews, as the manager holds it.
// Inventory, expiry, import sources and explicit host authorization. Nothing is delivered to a host in this
// release, and no private key is ever shown, downloaded or sent to this page.
import { computed, onMounted, ref } from 'vue'
import api from '../api'
import { fmtDateTime } from '../format'
import { useAuth } from '../stores/auth'
import Modal from '../components/Modal.vue'
import CertDelivery from '../components/CertDelivery.vue'
import { t } from '../i18n'
import { expiryBadge, reasonText, errorText, shortFp, namesLabel, splitList, deliveryLabel, canRollback, daysText, genReason, genState, hostState, importerState, importerReason } from '../utils/certificates'

const auth = useAuth()
const isAdmin = computed(() => auth.isAdmin)
const inv = ref(null)
const sources = ref([])
const detail = ref(null)
const eligible = ref([])
const error = ref('')
const msg = ref('')
const busy = ref(false)

const sourceModal = ref(false)
const sourceForm = ref({ name: '', ip_allow: '', name_allow: '', warn_days: 14, critical_days: 5 })
const newToken = ref('')
const assignForm = ref({ server_id: '', adguard_tls: true, doh_gateway: false })
const rollbackTarget = ref(null)
const rollbackConfirm = ref('')

const certs = computed(() => inv.value?.certificates || [])
const worst = computed(() => inv.value?.summary?.worst || 'none')
const fmt = (d) => (d ? fmtDateTime(d, { seconds: false }) : '—')

function fail(e, fallback) {
  const d = e?.response?.data?.detail
  error.value = (errorText(d) && t(errorText(d))) || (reasonText(d) && t(reasonText(d))) || (typeof d === 'string' ? d : '') || fallback
}

async function load() {
  const [i, s] = await Promise.all([api.get('/certificates'), api.get('/certificates/sources')])
  inv.value = i.data
  sources.value = s.data
  if (detail.value) await open(detail.value.id)
}

async function open(id) {
  const [d, e] = await Promise.all([api.get(`/certificates/${id}`), api.get(`/certificates/${id}/eligible-servers`)])
  detail.value = d.data
  eligible.value = e.data
}

async function createSource() {
  error.value = ''
  busy.value = true
  try {
    const f = sourceForm.value
    const { data } = await api.post('/certificates/sources', {
      name: f.name, ip_allow: splitList(f.ip_allow), name_allow: splitList(f.name_allow),
      warn_days: Number(f.warn_days), critical_days: Number(f.critical_days),
    })
    newToken.value = data.token
    sourceModal.value = false
    sourceForm.value = { name: '', ip_allow: '', name_allow: '', warn_days: 14, critical_days: 5 }
    await load()
  } catch (e) { fail(e, t('Could not create the source')) } finally { busy.value = false }
}

async function rotate(s) {
  if (!confirm(t('Create a new import token for {name}? The current token stops working immediately.', { name: s.name }))) return
  try { newToken.value = (await api.post(`/certificates/sources/${s.id}/rotate`)).data.token; await load() } catch (e) { fail(e, t('Could not rotate the token')) }
}

async function revoke(s) {
  if (!confirm(t('Revoke {name}? It can no longer import certificates.', { name: s.name }))) return
  try { await api.post(`/certificates/sources/${s.id}/revoke`); await load() } catch (e) { fail(e, t('Could not revoke the source')) }
}

async function authorise() {
  error.value = ''
  const f = assignForm.value
  const consumers = [f.adguard_tls && 'adguard_tls', f.doh_gateway && 'doh_gateway'].filter(Boolean)
  try {
    await api.post(`/certificates/${detail.value.id}/assignments`, { server_id: Number(f.server_id), consumers })
    msg.value = inv.value.summary.delivery_enabled ? t('Host authorised.') : t('Host authorised. Nothing is delivered in this release.')
    assignForm.value = { server_id: '', adguard_tls: true, doh_gateway: false }
    await load()
  } catch (e) { fail(e, t('Could not authorise the host')) }
}

async function unassign(a) {
  if (!confirm(t('Stop authorising {name}? A key already on the host is not removed.', { name: a.server }))) return
  try { await api.delete(`/certificates/${detail.value.id}/assignments/${a.id}`); await load() } catch (e) { fail(e, t('Could not revoke the authorization')) }
}

async function doRollback() {
  error.value = ''
  try {
    await api.post(`/certificates/${detail.value.id}/rollback`, { generation: rollbackTarget.value.number, confirm_fingerprint: rollbackConfirm.value.trim().toLowerCase() })
    msg.value = t('Rolled back. Generation {n} is current again.', { n: rollbackTarget.value.number })
    rollbackTarget.value = null
    rollbackConfirm.value = ''
    await load()
  } catch (e) { fail(e, t('Could not roll back')) }
}

const freeServers = computed(() => eligible.value.filter((s) => s.eligible && !s.assigned))
onMounted(() => load().catch((e) => fail(e, t('Could not load certificates'))))
</script>

<template>
  <div class="topbar">
    <h1>{{ t('Certificates') }}</h1>
    <div class="flex" style="gap:8px">
      <button v-if="isAdmin" class="btn btn-primary" data-testid="source-add" @click="sourceModal = true">{{ t('+ Add import source') }}</button>
    </div>
  </div>

  <div class="content" v-if="inv" data-testid="cert-root">
    <div v-if="msg" class="alert alert-success" @click="msg = ''">{{ msg }}</div>
    <div v-if="error" class="alert alert-error" @click="error = ''">{{ error }}</div>
    <div v-if="!inv.summary.delivery_enabled" class="alert" data-testid="delivery-notice">{{ t('Certificate delivery to hosts is not enabled in this release. This page records what was imported and which hosts you authorised; nothing is sent to a host.') }}</div>

    <div v-if="newToken" class="alert alert-success" data-testid="token-box">
      <strong>{{ t('Import token (shown once):') }}</strong>
      <div class="mono" style="word-break:break-all;margin:6px 0">{{ newToken }}</div>
      <button class="btn" @click="newToken = ''">{{ t('I have stored it') }}</button>
    </div>

    <div class="stats-grid">
      <div class="stat"><div class="value">{{ inv.summary.certificates }}</div><div class="label">{{ t('Certificates') }}</div></div>
      <div class="stat">
        <div class="value" :class="['critical', 'expired'].includes(worst) ? 'red' : ''">{{ t(expiryBadge(worst)[1]) }}</div>
        <div class="label">{{ t('Worst expiry state') }}</div>
      </div>
      <div class="stat"><div class="value">{{ sources.length }}</div><div class="label">{{ t('Import sources') }}</div></div>
    </div>

    <div class="card" style="margin-bottom:24px">
      <div class="card-header"><h2>{{ t('Certificates') }}</h2></div>
      <table v-if="certs.length">
        <thead><tr>
          <th>{{ t('Names') }}</th><th>{{ t('Generation') }}</th><th>{{ t('Fingerprint') }}</th><th>{{ t('Expires') }}</th>
          <th>{{ t('Days left') }}</th><th>{{ t('Status') }}</th><th>{{ t('Authorised hosts') }}</th><th></th>
        </tr></thead>
        <tbody>
          <tr v-for="c in certs" :key="c.id" data-testid="cert-row">
            <td>{{ namesLabel(c.current?.names) }}<div class="muted">{{ c.source }}</div></td>
            <td>{{ c.current ? c.current.number : '—' }}</td>
            <td class="mono" :title="c.current?.leaf_fingerprint">{{ shortFp(c.current?.leaf_fingerprint) }}</td>
            <td>{{ fmt(c.current?.not_after) }}</td>
            <td>{{ daysText(c.expiry) }}<span v-if="c.expiry.renewal_window" class="muted"> · {{ t('renewal due') }}</span></td>
            <td><span class="badge" data-testid="cert-status" :class="expiryBadge(c.expiry.state)[0]">{{ t(expiryBadge(c.expiry.state)[1]) }}</span>
              <div v-if="c.expiry.thresholds_fit === false" class="muted" data-testid="cert-thresholds">{{ t('The warning days of the import source are longer than this certificate lives. Set lower values there.') }}</div></td>
            <td>{{ c.assignments_active }}</td>
            <td class="row-actions"><button class="btn btn-sm" data-testid="cert-open" @click="open(c.id)">{{ t('Details') }}</button></td>
          </tr>
        </tbody>
      </table>
      <p v-else class="muted" style="padding:16px">{{ t('No certificate has been imported yet. Add an import source, then let the importer push the certificate.') }}</p>
    </div>

    <div class="card">
      <div class="card-header"><h2>{{ t('Import sources') }}</h2></div>
      <table v-if="sources.length">
        <thead><tr><th>{{ t('Name') }}</th><th>{{ t('Allowed networks') }}</th><th>{{ t('Allowed names') }}</th><th>{{ t('Last import') }}</th><th>{{ t('Last result') }}</th><th>{{ t('Importer') }}</th><th></th></tr></thead>
        <tbody>
          <tr v-for="s in sources" :key="s.id" data-testid="source-row">
            <td>{{ s.name }}<div v-if="!s.has_token || !s.enabled" class="muted">{{ t('revoked') }}</div></td>
            <td class="mono">{{ s.ip_allow.join(', ') }}</td>
            <td class="mono">{{ s.name_allow.join(', ') }}</td>
            <td>{{ fmt(s.last_import_at) }}</td>
            <td>{{ s.last_result || '—' }}</td>
            <td data-testid="source-importer"><span class="badge" :class="importerState(s.importer)[0]">{{ t(importerState(s.importer)[1]) }}</span>
              <div v-if="importerReason(s.importer)" class="muted">{{ t(importerReason(s.importer)) }}</div>
              <div v-if="s.importer?.seen_at" class="muted">{{ fmt(s.importer.seen_at) }}</div></td>
            <td class="row-actions" v-if="isAdmin">
              <button class="btn btn-sm" data-testid="source-rotate" @click="rotate(s)">{{ t('New token') }}</button>
              <button class="btn btn-sm btn-danger" @click="revoke(s)">{{ t('Revoke') }}</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="muted" style="padding:16px">{{ t('No import source yet.') }}</p>
    </div>
  </div>

  <Modal v-if="sourceModal" :title="t('Add import source')" @close="sourceModal = false">
    <div v-if="error" class="alert alert-error">{{ error }}</div>
    <div class="form-row"><label>{{ t('Name') }}</label><input v-model="sourceForm.name" data-testid="source-name" autocomplete="off" /></div>
    <div class="form-row">
      <label>{{ t('Networks the import may come from') }}</label>
      <textarea v-model="sourceForm.ip_allow" data-testid="source-ip" rows="2" placeholder="192.0.2.10/32"></textarea>
      <div class="hint">{{ t('Required. A network that covers every address is refused.') }}</div>
    </div>
    <div class="form-row">
      <label>{{ t('Names the certificate may carry') }}</label>
      <textarea v-model="sourceForm.name_allow" data-testid="source-names" rows="2" placeholder="*.example.org example.org"></textarea>
    </div>
    <div class="form-row"><label>{{ t('Warn when fewer days are left') }}</label><input v-model="sourceForm.warn_days" type="number" min="2" max="90" /></div>
    <div class="form-row"><label>{{ t('Critical when fewer days are left') }}</label><input v-model="sourceForm.critical_days" type="number" min="1" max="89" /></div>
    <div class="flex" style="gap:8px;margin-top:12px">
      <button class="btn btn-primary" data-testid="source-create" :disabled="busy" @click="createSource">{{ t('Create source') }}</button>
      <button class="btn" @click="sourceModal = false">{{ t('Cancel') }}</button>
    </div>
  </Modal>

  <Modal v-if="detail" :title="namesLabel(detail.current?.names) || t('Certificate')" size="lg" @close="detail = null">
    <div v-if="error" class="alert alert-error">{{ error }}</div>
    <div v-if="detail.current" class="muted" style="margin-bottom:12px">
      {{ t('Issuer') }}: {{ detail.current.issuer }} · {{ t('Key') }}: {{ detail.current.key_type }} ·
      {{ t('Public key fingerprint') }}: <span class="mono" :title="detail.current.key_fingerprint">{{ shortFp(detail.current.key_fingerprint) }}</span>
    </div>

    <h3>{{ t('Authorised hosts') }}</h3>
    <div v-if="detail.assignments.length" style="overflow-x:auto"><table style="width:100%">
      <thead><tr><th>{{ t('Host') }}</th><th>{{ t('Services') }}</th><th>{{ t('Authorised by') }}</th><th>{{ t('Wanted fingerprint') }}</th><th>{{ t('Delivery') }}</th><th></th></tr></thead>
      <tbody>
        <tr v-for="a in detail.assignments" :key="a.id" data-testid="assign-row" :style="a.active ? '' : 'opacity:.55'">
          <td>{{ a.server }}</td>
          <td>{{ a.consumers.join(', ') }}</td>
          <td>{{ a.authorised_by }}<div class="muted">{{ fmt(a.authorised_at) }}</div></td>
          <td class="mono" :title="a.desired_fingerprint">{{ shortFp(a.desired_fingerprint) }}</td>
          <td><span v-if="detail.delivery_enabled && a.active" class="badge" :class="hostState(a.delivery.state)[0]">{{ t(hostState(a.delivery.state)[1]) }}</span><span v-else class="badge" :class="deliveryLabel(a)[0]">{{ t(deliveryLabel(a)[1]) }}</span></td>
          <td class="row-actions"><button v-if="isAdmin && a.active" class="btn btn-sm btn-danger" @click="unassign(a)">{{ t('Stop') }}</button><span v-else-if="!a.active" class="muted">{{ t('revoked') }}</span></td>
        </tr>
      </tbody>
    </table></div>
    <p v-else class="muted">{{ t('No host is authorised. A host receives nothing until you authorise it here.') }}</p>

    <div v-if="isAdmin" style="margin:12px 0 24px">
      <div class="flex" style="gap:8px;align-items:center;flex-wrap:wrap">
        <select v-model="assignForm.server_id" data-testid="assign-select">
          <option value="">{{ t('Choose a host') }}</option>
          <option v-for="s in freeServers" :key="s.server_id" :value="s.server_id">{{ s.name }}</option>
        </select>
        <label><input type="checkbox" v-model="assignForm.adguard_tls" /> {{ t('AdGuard Home encrypted DNS') }}</label>
        <label><input type="checkbox" v-model="assignForm.doh_gateway" /> {{ t('DoH gateway') }}</label>
        <button class="btn btn-primary" data-testid="assign-submit" :disabled="!assignForm.server_id || !(assignForm.adguard_tls || assignForm.doh_gateway)" @click="authorise">{{ t('Authorise host') }}</button>
      </div>
      <ul class="muted" style="margin-top:8px" data-testid="assign-refused">
        <li v-for="s in eligible.filter((x) => !x.eligible)" :key="s.server_id">{{ s.name }}: {{ t(reasonText(s.reason)) }}</li>
      </ul>
    </div>

    <CertDelivery v-if="detail.delivery_enabled" :key="detail.current?.leaf_fingerprint" :cert-id="detail.id" :admin="isAdmin" @changed="load" />

    <h3>{{ t('Generations') }}</h3>
    <div style="overflow-x:auto"><table style="width:100%">
      <thead><tr><th>#</th><th>{{ t('State') }}</th><th>{{ t('Fingerprint') }}</th><th>{{ t('Chain') }}</th><th>{{ t('Expires') }}</th><th>{{ t('Imported') }}</th><th></th></tr></thead>
      <tbody>
        <tr v-for="g in detail.generations" :key="g.number" data-testid="generation-row">
          <td>{{ g.number }}</td>
          <td><span class="badge" :class="g.current ? 'synced' : g.state === 'withdrawn' ? 'error' : 'unknown'">{{ t(genState(g.current ? 'current' : g.state)) }}</span><div class="muted">{{ t(genReason(g.reason)) }}</div></td>
          <td class="mono" :title="g.leaf_fingerprint">{{ shortFp(g.leaf_fingerprint) }}</td>
          <td class="mono" :title="g.chain_fingerprint">{{ shortFp(g.chain_fingerprint) }}</td>
          <td>{{ fmt(g.not_after) }}</td>
          <td>{{ fmt(g.imported_at) }}</td>
          <td class="row-actions"><button v-if="isAdmin && canRollback(g)" class="btn btn-sm" data-testid="rollback-open" @click="rollbackTarget = g; rollbackConfirm = ''">{{ t('Roll back to this') }}</button></td>
        </tr>
      </tbody>
    </table></div>

    <div v-if="rollbackTarget" class="alert" style="margin-top:12px">
      <p>{{ t('Make generation {n} current again. Newer generations are withdrawn and will not return by themselves. Type its fingerprint to confirm.', { n: rollbackTarget.number }) }}</p>
      <div class="mono" style="word-break:break-all">{{ rollbackTarget.leaf_fingerprint }}</div>
      <input v-model="rollbackConfirm" data-testid="rollback-input" style="width:100%;margin:8px 0" autocomplete="off" />
      <button class="btn btn-primary" data-testid="rollback-submit" :disabled="rollbackConfirm.trim().toLowerCase() !== rollbackTarget.leaf_fingerprint" @click="doRollback">{{ t('Roll back') }}</button>
      <button class="btn" @click="rollbackTarget = null">{{ t('Cancel') }}</button>
    </div>
  </Modal>
</template>
