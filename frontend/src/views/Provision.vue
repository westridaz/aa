<script setup>
import { copyText } from '../utils/clipboard'
import { fmtDateTime } from '../format'
import { ref, computed, onMounted } from 'vue'
import api from '../api'
import { syncActivity, refreshSyncStatus } from '../syncActivity'
import { useAuth } from '../stores/auth'
import Modal from '../components/Modal.vue'
import { t } from '../i18n'

const auth = useAuth()
const tokens = ref([])
const zones = ref([])
const showRevoked = ref(true)

const visibleTokens = computed(() =>
  showRevoked.value ? tokens.value : tokens.value.filter((tok) => tok.status !== 'revoked')
)
const showForm = ref(false)
const result = ref(null)         // the created token (shows the command)
const error = ref('')
const copied = ref('')
const form = ref({})

const zoneName = (id) => zones.value.find((z) => z.id === id)?.name || t('Unzoned')
const formZone = computed(() => zones.value.find((z) => z.id === form.value.zone_id))
const rolesOf = (tok) => (Array.isArray(tok.roles) && tok.roles.length ? tok.roles : ['adguard'])
// IPVS direct routing has no address of its own: the zone VIP is the service.
const ipvsMissingVip = computed(() => form.value.role_dnsdist && form.value.lb_mode === 'ipvs' && !formZone.value?.vip && !formZone.value?.vip6)

async function load() {
  const [tk, z] = await Promise.all([api.get('/provision/tokens'), api.get('/zones')])
  tokens.value = tk.data
  zones.value = z.data
}

function openForm() {
  form.value = { name: '', zone_id: null, role_adguard: true, role_dnsdist: false, method: 'docker',
                 connect_address: '', agent_port: 8443, prune: !!syncActivity.status?.settings?.default_prune, auto_update: false,
                 expose_web_ui: false, vrrp_priority: 100, lb_mode: 'dnsdist', admin_password: '',
                 unbound: false, ub_threads: '', ub_port: '', ub_msg: '', ub_rrset: '', ub_ipv6: 'auto' }
  error.value = ''
  result.value = null
  showForm.value = true
}

async function create() {
  error.value = ''
  const f = form.value
  const roles = []
  if (f.role_adguard) roles.push('adguard')
  if (f.role_dnsdist) roles.push('dnsdist')
  if (!roles.length) { error.value = t('Pick at least one role for the host.'); return }
  const payload = {
    name: f.name, zone_id: f.zone_id, roles, method: f.method,
    prune: f.prune, auto_update: f.auto_update, expose_web_ui: f.expose_web_ui,
  }
  if (f.role_adguard && f.admin_password) {
    if (f.admin_password.length < 8) { error.value = t('The AdGuard password needs at least 8 characters.'); return }
    payload.admin_password = f.admin_password
  }
  if (f.unbound && f.role_adguard && !f.role_dnsdist) {
    const n = (v) => (v === '' || v == null ? null : Number(v))
    payload.unbound = { enabled: true, threads: n(f.ub_threads), port: n(f.ub_port), msg_cache_mib: n(f.ub_msg), rrset_cache_mib: n(f.ub_rrset), ipv6: f.ub_ipv6 }
  }
  if (f.connect_address && f.connect_address.trim()) payload.connect_address = f.connect_address.trim()
  if (f.agent_port) payload.agent_port = Number(f.agent_port)
  if (f.role_dnsdist) payload.lb_mode = f.lb_mode || 'dnsdist'
  if (f.role_dnsdist && (formZone.value?.vip || formZone.value?.vip6)) payload.vrrp_priority = Number(f.vrrp_priority) || 100
  try {
    const { data } = await api.post('/provision/tokens', payload)
    result.value = data
    await load()
  } catch (e) { error.value = e.response?.data?.detail || t('Failed to create token') }
}

async function copy(text, id) {
  try {
    await copyText(text)
    copied.value = id
    setTimeout(() => (copied.value = ''), 1500)
  } catch { /* clipboard blocked */ }
}

async function revoke(tok) {
  if (!confirm(t('Revoke the token for "{name}"? The one-line command will stop working.', { name: tok.name }))) return
  await api.post(`/provision/tokens/${tok.id}/revoke`)
  await load()
}

async function remove(tok) {
  if (!confirm(t('Delete the provisioning record for "{name}"?', { name: tok.name }))) return
  await api.delete(`/provision/tokens/${tok.id}`)
  await load()
}

function fmt(d) { return d ? fmtDateTime(d) : '—' }

onMounted(() => {
  load()
  refreshSyncStatus()
})
</script>

<template>
  <div class="topbar">
    <h1>{{ t('Provisioning') }}</h1>
    <button class="btn btn-primary" @click="openForm">{{ t('+ Provision new host') }}</button>
  </div>
  <div class="content">
    <div class="card">
      <div class="card-header">
        <h2>{{ t('Provisioning tokens') }}</h2>
        <label class="checkbox-row" style="font-weight:500">
          <input type="checkbox" v-model="showRevoked" /> {{ t('Show revoked') }}
        </label>
      </div>
      <table>
        <thead><tr><th>{{ t('Name') }}</th><th>{{ t('Zone') }}</th><th>{{ t('Roles') }}</th><th>{{ t('Address') }}</th><th>{{ t('Status') }}</th><th>{{ t('Expires') }}</th><th></th></tr></thead>
        <tbody>
          <tr v-for="tok in visibleTokens" :key="tok.id">
            <td><strong>{{ tok.name }}</strong></td>
            <td>{{ zoneName(tok.zone_id) }}</td>
            <td>
              <div class="badges">
                <span v-for="r in rolesOf(tok)" :key="r" class="badge" :class="'role-' + r">{{ r }}</span>
                <span v-if="rolesOf(tok).includes('dnsdist') && tok.lb_mode" class="badge" :class="'mode-' + tok.lb_mode" :title="t('Load balancer mode')">{{ tok.lb_mode }}</span>
                <span v-if="rolesOf(tok).includes('adguard')" class="badge global" :title="t('AdGuard install method')">{{ tok.method === 'docker' ? 'Docker' : t('Bare-metal') }}</span>
                <span v-if="tok.auto_update" class="badge synced" :title="t('Auto-update enabled')">{{ t('auto-update') }}</span>
                <span v-if="tok.unbound && tok.unbound.enabled" class="badge global" :title="t('Unbound will be offered for installation once the host has enrolled')">Unbound</span>
              </div>
            </td>
            <td class="mono">{{ tok.connect_address || t('auto') }}<span class="muted">:{{ tok.agent_port || 8443 }}</span></td>
            <td>
              <span v-if="tok.status === 'completed'" class="badge synced">{{ t('completed') }}</span>
              <span v-else-if="tok.status === 'pending'" class="badge drift">{{ t('pending') }}</span>
              <span v-else class="badge offline">{{ t('revoked') }}</span>
            </td>
            <td class="muted">{{ fmt(tok.expires_at) }}</td>
            <td class="row-actions">
              <button v-if="tok.status === 'pending'" class="btn btn-sm" @click="copy(tok.command, tok.id)">
                {{ copied === tok.id ? t('Copied!') : t('Copy command') }}
              </button>
              <button v-if="tok.status === 'pending'" class="btn btn-sm" @click="revoke(tok)">{{ t('Revoke') }}</button>
              <span v-if="tok.status === 'completed'" class="muted" style="margin-right:6px">
                <template v-if="tok.agent_id">{{ t('host #{id}', { id: tok.agent_id }) }}</template>
                <template v-if="tok.server_id"> · {{ t('server #{id}', { id: tok.server_id }) }}</template>
                <template v-if="tok.load_balancer_id"> · {{ t('balancer #{id}', { id: tok.load_balancer_id }) }}</template>
              </span>
              <button class="btn btn-sm btn-danger" @click="remove(tok)">{{ t('Delete') }}</button>
            </td>
          </tr>
          <tr v-if="!visibleTokens.length"><td colspan="7" class="empty">{{ t('No provisioning requests to show.') }}</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <!-- Request form / result -->
  <Modal v-if="showForm" :title="result ? t('Run this on the new host') : t('Provision a new host')" @close="showForm = false">
    <template v-if="!result">
      <div v-if="error" class="alert alert-error">{{ error }}</div>
      <div class="form-row">
        <label>{{ t('Host name') }}</label>
        <input v-model="form.name" placeholder="dns-a" />
      </div>
      <div class="form-row">
        <label>{{ t('Zone') }}</label>
        <select v-model="form.zone_id">
          <option :value="null">— {{ t('Unzoned (global records only)') }} —</option>
          <option v-for="z in zones" :key="z.id" :value="z.id">{{ z.name }}</option>
        </select>
      </div>
      <div class="form-row">
        <label>{{ t('Roles on this host') }}</label>
        <div class="checkbox-row" style="margin-top:4px">
          <input type="checkbox" id="role-adguard" v-model="form.role_adguard" />
          <label for="role-adguard" style="margin:0">{{ t('AdGuard Home (resolver)') }}</label>
        </div>
        <div class="checkbox-row" style="margin-top:6px">
          <input type="checkbox" id="role-dnsdist" v-model="form.role_dnsdist" />
          <label for="role-dnsdist" style="margin:0">{{ t('Load balancer') }}</label>
        </div>
        <div class="hint">
          {{ t('A host can run both. Run both roles on each zone server and give the zone a VIP for redundancy.') }}
        </div>
      </div>
      <div class="form-row" v-if="form.role_dnsdist">
        <label>{{ t('Load balancer mode') }}</label>
        <select v-model="form.lb_mode">
          <option value="dnsdist">{{ t("dnsdist proxy — per-query stats, works across VLANs; backends see the balancer's address") }}</option>
          <option value="ipvs">{{ t('IPVS direct routing — kernel L4, backends see the real client; needs a zone VIP and one L2 segment') }}</option>
        </select>
        <div class="hint">
          <template v-if="form.lb_mode === 'ipvs'">
            {{ t("keepalived owns the VIP and programs the kernel's IPVS table; every AdGuard in the zone listens on port 53 on its own address and replies to clients directly. All balancers in a zone must share one mode.") }}
          </template>
          <template v-else>
            {{ t('dnsdist takes port 53 on this host and forwards to every AdGuard server in the zone, including the one on loopback.') }}
          </template>
        </div>
        <div v-if="ipvsMissingVip" class="alert alert-error" style="margin-top:10px">
          {{ t('IPVS mode needs a VIP on the zone. Set one under') }} <router-link to="/zones">{{ t('Zones') }}</router-link> {{ t('first.') }}
        </div>
      </div>
      <div class="form-row" v-if="form.role_adguard || (form.role_dnsdist && form.lb_mode !== 'ipvs')">
        <label>{{ t('Install method') }}</label>
        <select v-model="form.method">
          <option value="docker">{{ t('Docker (recommended)') }}</option>
          <option value="bare_metal">{{ t('Bare-metal (native install / distro package)') }}</option>
        </select>
        <div class="hint">
          {{ t('Applies to {what} on this host. IPVS mode needs neither: keepalived only.', { what: [form.role_adguard && 'AdGuard Home', form.role_dnsdist && form.lb_mode !== 'ipvs' && 'dnsdist'].filter(Boolean).join(' ' + t('and') + ' ') }) }}
        </div>
      </div>
      <div class="form-grid">
        <div class="form-row">
          <label>{{ t('Connect address (optional)') }}</label>
          <input v-model="form.connect_address" :placeholder="t('auto-detected on the box')" />
          <div class="hint">{{ t('FQDN or IP the admin app will use to reach the agent; goes into its certificate.') }}</div>
        </div>
        <div class="form-row">
          <label>{{ t('Agent port') }}</label>
          <input v-model.number="form.agent_port" type="number" min="1" max="65535" placeholder="8443" />
        </div>
      </div>
      <div class="form-row" v-if="form.role_dnsdist && (formZone?.vip || formZone?.vip6)">
        <label>{{ t('VRRP priority for {vips}', { vips: [formZone.vip, formZone.vip6].filter(Boolean).join(' + ') }) }}</label>
        <input v-model.number="form.vrrp_priority" type="number" min="1" max="254" placeholder="100" />
        <div class="hint">{{ t("The balancer with the highest priority holds the zone's VIP; the others stand by.") }}</div>
      </div>
      <div class="hint" v-else-if="form.role_dnsdist && form.zone_id && !formZone?.vip && !formZone?.vip6" style="margin-bottom:12px">
        {{ t('This zone has no VIP yet. Add one under') }} <router-link to="/zones">{{ t('Zones') }}</router-link> {{ t('so clients can use a single address.') }}
      </div>
      <template v-if="form.role_adguard">
        <div class="form-row">
          <label>{{ t('AdGuard admin password (optional)') }}</label>
          <input v-model="form.admin_password" type="password" autocomplete="new-password" :placeholder="t('leave empty to generate a random one')" />
          <div class="hint">{{ t("The login for AdGuard's own web UI (user") }} <strong>admin</strong>). {{ t('You can change it later by editing the server.') }}</div>
        </div>
        <div class="form-row checkbox-row">
          <input type="checkbox" id="prune" v-model="form.prune" />
          <label for="prune" style="margin:0">{{ t('Mirror exactly: also remove entries later added by hand on the server') }}</label>
        </div>
        <div class="form-row checkbox-row">
          <input type="checkbox" id="auto-update" v-model="form.auto_update" />
          <label for="auto-update" style="margin:0">{{ t('Keep AdGuard Home up to date automatically') }}</label>
        </div>
        <div class="form-row checkbox-row">
          <input type="checkbox" id="expose-ui" v-model="form.expose_web_ui" />
          <label for="expose-ui" style="margin:0">{{ t("Expose AdGuard's web UI on the LAN") }}</label>
        </div>
        <div class="form-row" v-if="!form.role_dnsdist" data-testid="prov-unbound">
          <div class="checkbox-row">
            <input type="checkbox" id="ub-on" v-model="form.unbound" data-testid="prov-unbound-on" />
            <label for="ub-on" style="margin:0">{{ t('Also install a local Unbound resolver (optional)') }}</label>
          </div>
          <div class="hint">{{ t('Off by default. Installs the distribution Unbound packages on loopback only (port 5335) after the host has enrolled. Nothing is installed until you approve the exact plan on the server\'s Resolver page. Never on a load balancer, and an existing Unbound is refused.') }}</div>
          <div class="form-grid" v-if="form.unbound" style="margin-top:8px">
            <div class="form-row"><label>{{ t('Worker threads') }}</label><input v-model="form.ub_threads" type="number" min="1" max="16" placeholder="2" data-testid="prov-ub-threads" /></div>
            <div class="form-row"><label>{{ t('Port') }}</label><input v-model="form.ub_port" type="number" min="1024" max="65535" placeholder="5335" /></div>
            <div class="form-row"><label>{{ t('Message cache (MiB)') }}</label><input v-model="form.ub_msg" type="number" min="8" :placeholder="t('from the host\'s memory')" /></div>
            <div class="form-row"><label>{{ t('RRset cache (MiB)') }}</label><input v-model="form.ub_rrset" type="number" min="8" :placeholder="t('from the host\'s memory')" /></div>
            <div class="form-row"><label>{{ t('IPv6 on ::1') }}</label>
              <select v-model="form.ub_ipv6"><option value="auto">{{ t('Automatic') }}</option><option value="on">{{ t('On') }}</option><option value="off">{{ t('Off') }}</option></select></div>
          </div>
        </div>
        <div class="hint">
          {{ t("Off keeps AdGuard's own admin UI on loopback; the agent still lets you open it from here over mutual TLS. Upgrades are driven through the agent, whatever the install method.") }}
        </div>
      </template>
    </template>

    <template v-else>
      <p>{{ t('Copy this one-line command and run it as root on the new host. It installs the') }}
         <strong>{{ t('AdGuard Admin agent') }}</strong>{{ t(", which enrolls here over mutual TLS. From then on the control plane converges the host's roles") }}
         ({{ rolesOf(result).join(' + ') }}): {{ t('installing and configuring the software and keeping it in sync.') }}</p>
      <div style="position:relative">
        <pre style="background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:14px;overflow-x:auto;font-size:13px;white-space:pre-wrap;word-break:break-all">{{ result.command }}</pre>
      </div>
      <button class="btn btn-primary btn-sm" style="margin-top:10px" @click="copy(result.command, 'result')">
        {{ copied === 'result' ? t('Copied!') : t('Copy command') }}
      </button>
      <div class="hint" style="margin-top:14px">
        {{ t('Token expires {date}. The request shows as', { date: fmt(result.expires_at) }) }} <strong>{{ t('pending') }}</strong> {{ t('until the agent enrolls, then') }} <strong>{{ t('completed') }}</strong>{{ t('; the host appears under') }} <router-link to="/hosts">{{ t('Hosts') }}</router-link>
        {{ t('and its roles converge over the next sync passes.') }}
      </div>
    </template>

    <template #footer>
      <template v-if="!result">
        <button class="btn" @click="showForm = false">{{ t('Cancel') }}</button>
        <button class="btn btn-primary" :disabled="ipvsMissingVip" @click="create">{{ t('Generate command') }}</button>
      </template>
      <button v-else class="btn btn-primary" @click="showForm = false">{{ t('Done') }}</button>
    </template>
  </Modal>
</template>
