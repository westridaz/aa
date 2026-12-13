<script setup>
import { ref, onMounted } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import Modal from '../components/Modal.vue'
import ZoneBadge from '../components/ZoneBadge.vue'
import { t } from '../i18n'

const auth = useAuth()
const zones = ref([])
const showModal = ref(false)
const editing = ref(null)
const form = ref({ name: '', slug: '', description: '', vip: '', vip6: '', vrrp_router_id: null })
const error = ref('')

async function load() { zones.value = (await api.get('/zones')).data }

function openCreate() {
  editing.value = null
  form.value = { name: '', slug: '', description: '', vip: '', vip6: '', vrrp_router_id: null }
  error.value = ''
  showModal.value = true
}
function openEdit(z) {
  editing.value = z
  form.value = { name: z.name, slug: z.slug, description: z.description || '',
                 vip: z.vip || '', vip6: z.vip6 || '', vrrp_router_id: z.vrrp_router_id ?? null }
  error.value = ''
  showModal.value = true
}

async function save() {
  error.value = ''
  const payload = { ...form.value }
  // An empty VIP means "no virtual IP for this zone"; send null so the backend clears it.
  payload.vip = (payload.vip || '').trim() || null
  payload.vip6 = (payload.vip6 || '').trim() || null
  if (payload.vrrp_router_id === '' || payload.vrrp_router_id == null) delete payload.vrrp_router_id
  try {
    if (editing.value) await api.patch(`/zones/${editing.value.id}`, payload)
    else await api.post('/zones', payload)
    showModal.value = false
    await load()
  } catch (e) { error.value = e.response?.data?.detail || t('Save failed') }
}

async function remove(z) {
  if (!confirm(t('Delete zone "{name}"?', { name: z.name }))) return
  try { await api.delete(`/zones/${z.id}`); await load() }
  catch (e) { alert(e.response?.data?.detail || t('Delete failed')) }
}

onMounted(load)
</script>

<template>
  <div class="topbar">
    <h1>{{ t('Zones') }}</h1>
    <button v-if="auth.can('zones')" class="btn btn-primary" @click="openCreate">{{ t('+ Add zone') }}</button>
  </div>
  <div class="content">
    <div class="card">
      <table>
        <thead><tr><th>{{ t('Name') }}</th><th>{{ t('Slug') }}</th><th>{{ t('Description') }}</th><th>{{ t('VIP') }}</th><th>{{ t('Servers') }}</th><th>{{ t('Balancers') }}</th><th>{{ t('Records') }}</th><th></th></tr></thead>
        <tbody>
          <tr v-for="z in zones" :key="z.id">
            <td><strong>{{ z.name }}</strong></td>
            <td><ZoneBadge :id="z.id" :label="z.slug" /></td>
            <td class="muted">{{ z.description || '—' }}</td>
            <td>
              <div v-if="z.vip" class="mono">{{ z.vip }}</div>
              <div v-if="z.vip6" class="mono">{{ z.vip6 }}</div>
              <span v-if="!z.vip && !z.vip6" class="muted">—</span>
              <div v-if="(z.vip || z.vip6) && !z.load_balancer_count" class="hint" style="color:var(--amber)">{{ t('no balancer in this zone yet') }}</div>
            </td>
            <td>{{ z.server_count }}</td>
            <td>{{ z.load_balancer_count ?? 0 }}</td>
            <td>{{ z.record_count }}</td>
            <td class="row-actions" v-if="auth.can('zones')">
              <button class="btn btn-sm" @click="openEdit(z)">{{ t('Edit') }}</button>
              <button class="btn btn-sm btn-danger" @click="remove(z)">{{ t('Delete') }}</button>
            </td>
            <td v-else></td>
          </tr>
          <tr v-if="!zones.length"><td colspan="8" class="empty">{{ t('No zones yet. Create on-prem, cloud, iot-vlan…') }}</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <Modal v-if="showModal" :title="editing ? t('Edit zone') : t('Add zone')" @close="showModal = false">
    <div v-if="error" class="alert alert-error">{{ error }}</div>
    <div class="form-row">
      <label>{{ t('Name') }}</label>
      <input v-model="form.name" :placeholder="t('IoT VLAN')" />
    </div>
    <div class="form-row">
      <label>{{ t('Slug') }}</label>
      <input v-model="form.slug" :placeholder="t('auto-generated from name')" />
      <div class="hint">{{ t('Used internally. Leave blank to derive from the name.') }}</div>
    </div>
    <div class="form-row">
      <label>{{ t('Description') }}</label>
      <textarea v-model="form.description" rows="2" :placeholder="t('Optional')"></textarea>
    </div>
    <div class="form-grid">
      <div class="form-row">
        <label>{{ t('Virtual IP (CIDR)') }}</label>
        <input v-model="form.vip" placeholder="10.0.0.53/24" />
      </div>
      <div class="form-row">
        <label>{{ t('IPv6 virtual IP (CIDR)') }}</label>
        <input v-model="form.vip6" placeholder="2001:db8::53/64" />
        <div class="hint">{{ t('Optional, with or without the IPv4 one. Runs as its own VRRP instance over IPv6 multicast and fails over together with the IPv4 VIP. Works with dnsdist and IPVS.') }}</div>
      </div>
      <div class="form-row">
        <label>{{ t('VRRP router id') }}</label>
        <input v-model.number="form.vrrp_router_id" type="number" min="1" max="255" :placeholder="t('auto')" />
      </div>
    </div>
    <div class="hint">
      {{ t("One address clients use for the whole zone. It floats between the zone's load balancers with VRRP, so a VIP needs at least one balancer in this zone (see") }}
      <router-link to="/load-balancers">{{ t('Load Balancers') }}</router-link>).
      {{ t('Leave blank for no VIP. The router id must be unique per LAN segment (1–255); blank picks one.') }}
      {{ t('IPv6 failover needs the balancers on a Layer 2 segment that passes IPv6 multicast.') }}
    </div>
    <template #footer>
      <button class="btn" @click="showModal = false">{{ t('Cancel') }}</button>
      <button class="btn btn-primary" @click="save">{{ t('Save') }}</button>
    </template>
  </Modal>
</template>
