<script setup>
// R6.3 C1/C2: the Resolver (Unbound) tab. Discovery is read-only and an existing installation is never presented as managed.
// C2 adds the approval-gated installation on a fresh host (UnboundInstall); only an installation made and proven by AdGuard Admin
// is shown as managed. The page is split into sections so it stays short: Overview, Configuration and DNSSEC & TLS.
import { ref, computed, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import UnboundInstall from './UnboundInstall.vue'
import UnboundAdopt from './UnboundAdopt.vue'
import UnboundConfig from './UnboundConfig.vue'
import UnboundDot from './UnboundDot.vue'
import UnboundLifecycle from './UnboundLifecycle.vue'
import UnboundUpstream from './UnboundUpstream.vue'
import api from '../api'
import { fmtDateTime } from '../format'
import { useAuth } from '../stores/auth'
import { t } from '../i18n'
import { stateLabel, MANAGED_LABEL, installPhase, checkRows, checkTone, supportLabel, mib, shortHash, SEVERITY_TONE, CHECK_LABEL, stateHelp, ownershipLines, headerFacts, syncFact, ownershipFact, opOpen } from '../utils/unbound'

const props = defineProps({ serverId: { type: [Number, String], required: true } })
const route = useRoute()
const router = useRouter()
const SUBS = [['overview', 'Overview'], ['configuration', 'Configuration'], ['dnssec', 'DNSSEC & TLS'], ['management', 'Management']]
const sub = computed(() => (SUBS.some(([k]) => k === route.query.section) ? route.query.section : 'overview'))
function pickSub(k) { router.replace({ query: { ...route.query, section: k } }) }
const auth = useAuth()
const data = ref(null)
const dotCard = ref(null)
const upCard = ref(null)
const error = ref('')
const busy = ref(false)
const showFiles = ref(false)

async function load() {
  try { data.value = (await api.get(`/servers/${props.serverId}/unbound`)).data; error.value = '' } catch (e) { error.value = e?.response?.data?.detail || String(e.message || e) }
}
async function discover() {
  busy.value = true
  try { data.value = (await api.post(`/servers/${props.serverId}/unbound/discover`)).data; error.value = '' } catch (e) { error.value = e?.response?.data?.detail || String(e.message || e) } finally { busy.value = false }
}
onMounted(load)

const o = computed(() => data.value?.observation || null)
const latest = computed(() => data.value?.latest || null)
const meta = computed(() => data.value?.observation_meta || null)
const state = computed(() => data.value?.config?.state || 'unknown')
const instPhase = ref('off')
// what the adoption panel last reported (status, level, outcome); null until it has answered
const adopt = ref(null)
const managed = computed(() => state.value === 'managed' || !!data.value?.config?.managed)
// the managed configuration, as the Configuration tab last reported it (null until it has answered, and for a host that is not managed)
const cfgView = ref(null)
function configChanged(v) {
  const previous = cfgView.value?.document?.at
  cfgView.value = v
  // The outcome refreshes discovery on the server. Read that fresh observation, without inventing a discovery time.
  if (v?.document?.at && v.document.at !== previous) load()
}
const facts = computed(() => {
  const cv = cfgView.value
  return headerFacts({
    service: o.value ? o.value.service.active_state : '', ownership: ownershipFact(state.value, managed.value),
    sync: syncFact(cv?.status, opOpen(cv?.open_operation)), agent: data.value?.capability?.status, observedAt: meta.value?.observed_at,
  }).map((f) => ({ ...f, label: t(f.label), text: t(f.text) }))
})
const staleBanner = computed(() => latest.value && latest.value.ok === false)

// While an installation is under way the header says so, instead of repeating what discovery saw before it started.
const IN_FLIGHT = ['installing', 'not_verified', 'retrying', 'failed', 'blocked', 'unavailable']
const stateView = computed(() => {
  const drift = adopt.value && ['drifted', 'host_changed', 'unavailable'].includes(adopt.value.status) && ['observed_only', 'adopted_fragment'].includes(state.value)
  const s = managed.value ? MANAGED_LABEL : drift ? ADOPT_HEADER[adopt.value.status] : IN_FLIGHT.includes(instPhase.value) ? installPhase(instPhase.value) : stateLabel(state.value)
  return [t(s[0]), s[1]]
})
const ADOPT_HEADER = { drifted: ['Adopted — drifted', 'warn'], host_changed: ['Adopted — your files changed', 'warn'], unavailable: ['Adopted — agent unavailable', 'warn'] }
const STATE_HELP = {
  discovered_unmanaged: 'Unbound is installed and running as the operator set it up. It is shown as found; nothing has been adopted or changed.',
  not_installed: 'No Unbound binary, unit or configuration was found on this host.',
  existing_unsupported: 'An Unbound exists, but not in a form this release can manage later (not a distribution package, no systemd, or an operating system outside the support matrix).',
  unreachable: 'The agent on this host could not be reached, so nothing new was observed.',
  unknown: 'This host has not been observed, or the agent could not provide an observation.',
  managed: 'AdGuard Admin installed this Unbound and the agent proved it ready. Its configuration can be changed from the Configuration tab: every change is previewed, approved and verified.',
}

const ownership = computed(() => ownershipLines(state.value, adopt.value))
const checks = computed(() => (o.value ? checkRows(o.value.checks).map((c) => ({ ...c, label: t(c.label), text: t(c.text) })) : []))
const checkTone2 = checkTone
const support = computed(() => data.value?.support || null)
const supportView = computed(() => { const s = supportLabel(support.value?.status); return [t(s[0]), s[1]] })

const yn = (v) => (v === 'yes' ? t('Yes') : v === 'no' ? t('No') : v || '—')
const bool = (v) => (v ? t('Yes') : t('No'))
const ROLE = { plain: 'Plain DNS', tls: 'DNS over TLS', control: 'Control', other: 'Other' }
const listeners = computed(() => (o.value ? o.value.listeners : []))
const cert = computed(() => (o.value && o.value.certificates.length ? o.value.certificates[0] : null))
const sevOrder = SEVERITY_TONE
const SEV = { error: 'Error', warning: 'Warning', info: 'Note' }
const short = shortHash
</script>

<template>
  <section class="ub" data-testid="ub-root" :aria-label="t('Resolver (Unbound)')">
    <div v-if="error" class="ub-alert bad" role="alert" data-testid="ub-error">{{ error }}</div>

    <div class="ub-head">
      <div>
        <h2>{{ t('Resolver (Unbound)') }}</h2>
        <div class="ub-state">
          <span v-if="data" :class="['pill', stateView[1]]" data-testid="ub-state">{{ stateView[0] }}</span>
          <span class="muted" v-if="meta" data-testid="ub-observed">{{ t('Last discovery {time}', { time: fmtDateTime(meta.observed_at) }) }}</span>
          <span class="muted" v-else>{{ t('Not observed yet') }}</span>
          <span v-if="cfgView?.document?.at" class="muted" data-testid="ub-config-checked">{{ t('Configuration checked {time}', { time: fmtDateTime(cfgView.document.at) }) }}</span>
        </div>
      </div>
      <button v-if="auth.can('servers') && data?.actions?.discover" class="btn btn-primary" :disabled="busy" data-testid="ub-discover" @click="discover">
        {{ busy ? t('Discovering…') : t('Discover now') }}
      </button>
    </div>

    <ul class="ub-facts" data-testid="ub-facts" :aria-label="t('Resolver status')">
      <li v-for="f in facts" :key="f.key" :data-testid="`ub-fact-${f.key}`"><span class="hint">{{ f.label }}</span> <span :class="['pill', f.tone]">{{ f.text }}</span></li>
    </ul>

    <p class="hint" data-testid="ub-state-help">{{ t(stateHelp(state, adopt) || STATE_HELP[state] || STATE_HELP.unknown) }}</p>
    <div v-if="managed" class="ub-alert info" data-testid="ub-managed">
      <strong>{{ t('Managed installation.') }}</strong> {{ t('Discovery below is read-only. Its raw classification describes the package found on the host, not ownership. AdGuard Admin ownership is established separately by the installation record. Settings can be changed from the Configuration tab when ownership is verified. Certificates, listeners and upstreams cannot be changed from here.') }}
      <p v-if="meta?.state" class="hint" data-testid="ub-raw-classification">{{ t('Raw discovery classification') }}: <span class="mono">{{ meta.state }}</span> · {{ t('Not an ownership status') }}</p>
    </div>
    <div v-else-if="['observed_only', 'adopted_fragment'].includes(state)" class="ub-alert info" data-testid="ub-adopted-note">
      <strong>{{ t('Adopted.') }}</strong> {{ t('Discovery below is still read-only: it looks at the host and changes nothing. What AdGuard Admin may change is limited to what the Adopted Unbound panel shows.') }}
    </div>
    <div v-else class="ub-alert info" data-testid="ub-readonly">
      <strong>{{ t('Read-only.') }}</strong> {{ t('Discovery looks at the host and changes nothing: no package, configuration, certificate, service, resolver or AdGuard Home setting is touched, and nothing is adopted or managed. Adopting an existing Unbound is optional and separate (Management tab); until then its configuration is read-only.') }}
    </div>

    <div v-if="data && data.capability.status === 'not_listed'" class="ub-alert warn" data-testid="ub-capability">
      {{ t('The agent on this host does not support Unbound discovery yet. Update the agent to observe Unbound.') }}
    </div>
    <div v-if="staleBanner" class="ub-alert warn" data-testid="ub-failed">
      <strong>{{ t('The last attempt did not observe the host.') }}</strong> {{ latest.error }}
      <span v-if="meta"> {{ t('Showing the last successful observation from {time}.', { time: fmtDateTime(meta.observed_at) }) }}</span>
    </div>

    <nav class="seg settings-tabs ub-sections" role="tablist" :aria-label="t('Resolver sections')">
      <button v-for="[k, label] in SUBS" :key="k" type="button" role="tab" class="seg-btn wide" :class="{ on: sub === k }" :aria-selected="sub === k"
              :data-testid="`ub-sec-${k}`" @click="pickSub(k)">{{ t(label) }}</button>
    </nav>

    <!-- installation and adoption stay mounted (they report the header's phase) but are shown in Management, where a finished installation is history -->
    <div v-show="sub === 'management'" v-if="data?.agent_managed" data-testid="ub-management">
      <UnboundInstall :server-id="serverId" :discovery-state="state" @changed="load" @phase="instPhase = $event" />
      <UnboundAdopt :server-id="serverId" :settings="o ? o.settings : null" @changed="load" @view="adopt = $event" />
      <UnboundConfig v-if="sub === 'management'" :server-id="serverId" part="history" @view="configChanged" />
    </div>
    <div v-if="sub === 'management' && data && !data.agent_managed" class="ub-alert info" data-testid="ub-mgmt-none">{{ t('This server is not managed by an agent, so nothing can be installed, adopted or changed from here.') }}</div>

    <div v-if="sub === 'overview' && data?.agent_managed && !managed && !['observed_only', 'adopted_fragment'].includes(state)" class="ub-alert info" data-testid="ub-mgmt-pointer">
      {{ t('To install a new Unbound, or to adopt an existing one, open the Management tab.') }}
      <button class="btn btn-sm" type="button" data-testid="ub-open-management" @click="pickSub('management')">{{ t('Open Management') }}</button>
    </div>

    <UnboundConfig v-if="sub === 'configuration' && data?.agent_managed" :server-id="serverId" part="editor" @view="configChanged" />
    <!-- R6.3 C5: connecting AdGuard Home to this Unbound. Off by default; a separate, previewed, approved action. -->
    <UnboundDot v-if="sub === 'management' && data?.agent_managed" ref="dotCard" :server-id="serverId" @changed="upCard?.reloadDot()" />
    <UnboundUpstream v-if="sub === 'management' && data?.agent_managed" ref="upCard" :server-id="serverId" @changed="dotCard?.reload()" />
    <!-- R6.3 C7: updates, release and removal of the Unbound AdGuard Admin installed. Every action is previewed and approved by hash. -->
    <UnboundLifecycle v-if="sub === 'management' && data?.agent_managed && managed" :server-id="serverId" @changed="load" />

    <template v-if="o">
      <!-- six separate statements: one passing says nothing about the others -->
      <div class="ub-card" v-if="sub === 'overview'">
        <h3>{{ t('What was verified') }}</h3>
        <p class="hint">{{ t('These statements come from read-only discovery. Configured sockets, a TLS handshake, DNS resolution and DNSSEC validation are separate facts: one passing does not establish the others, and a statement that was not tested stays "Not checked".') }}</p>
        <ul class="ub-checks" data-testid="ub-checks">
          <li v-for="c in checks" :key="c.key" :data-testid="`ub-check-${c.key}`">
            <span :class="['pill', checkTone(c.status)]">{{ c.text }}</span>
            <div><strong>{{ c.label }}</strong><div class="hint">{{ c.detail }}</div></div>
          </li>
        </ul>
      </div>

      <div class="ub-grid" v-if="sub === 'configuration'">
        <div class="ub-card">
          <h3>{{ t('Host and package') }}</h3>
          <dl>
            <dt>{{ t('Operating system') }}</dt><dd data-testid="ub-os">{{ o.host.pretty_name || `${o.host.os_id} ${o.host.version_id}` }} · {{ o.host.arch }}</dd>
            <dt>{{ t('Unbound version') }}</dt><dd data-testid="ub-version">{{ o.package.version || '—' }}</dd>
            <dt>{{ t('Package source') }}</dt>
            <dd>{{ o.package.source === 'distribution_package' ? t('Distribution package') : o.package.source === 'binary_without_package' ? t('Binary without a distribution package') : t('None') }}</dd>
            <dt>{{ t('Packages') }}</dt><dd>{{ (o.package.packages || []).map((p) => `${p.name} ${p.version}`).join(', ') || '—' }}</dd>
            <dt>{{ t('Support level') }}</dt>
            <dd v-if="support"><span :class="['pill', supportView[1]]" data-testid="ub-support">{{ supportView[0] }}</span>
              <div class="hint" v-if="support.arch_status !== 'tested'">{{ t('Architecture {arch} has not been tested.', { arch: support.arch }) }}</div></dd>
          </dl>
          <details v-if="support && support.unverified.length" class="ub-details">
            <summary>{{ t('Not verified on this platform') }}</summary>
            <ul><li v-for="u in support.unverified" :key="u">{{ u }}</li></ul>
          </details>
        </div>

        <div class="ub-card">
          <h3>{{ t('Service') }}</h3>
          <dl>
            <dt>{{ t('Status') }}</dt><dd data-testid="ub-service">{{ o.service.active_state }}{{ o.service.sub_state ? ` (${o.service.sub_state})` : '' }}</dd>
            <dt>{{ t('Starts at boot') }}</dt><dd>{{ o.service.unit_file_state || '—' }}</dd>
            <dt>{{ t('Running since') }}</dt><dd>{{ o.service.active_enter_timestamp || '—' }}</dd>
            <dt>{{ t('Unit file') }}</dt><dd class="mono">{{ o.service.fragment_path || '—' }}</dd>
            <dt>{{ t('Unit overrides') }}</dt><dd>{{ o.service.drop_ins?.length ? o.service.drop_ins.join(', ') : t('None') }}</dd>
            <dt>{{ t('Control interface') }}</dt>
            <dd data-testid="ub-control">{{ o.control.enabled ? (o.control.reachable ? t('Available') : t('Not answering')) : t('Not enabled') }}<span v-if="o.control.interface" class="mono"> · {{ o.control.interface }}</span></dd>
          </dl>
        </div>
      </div>

      <div class="ub-card" v-if="sub === 'configuration'">
        <h3>{{ t('Listening sockets') }}</h3>
        <div class="table-wrap">
          <table class="ub-table" data-testid="ub-listeners">
            <thead><tr><th>{{ t('Address') }}</th><th>{{ t('Port') }}</th><th>{{ t('Transport') }}</th><th>{{ t('Use') }}</th><th>{{ t('Sockets') }}</th></tr></thead>
            <tbody>
              <tr v-for="l in listeners" :key="`${l.address}|${l.port}|${l.proto}`">
                <td :data-label="t('Address')" class="mono">{{ l.address }}<span v-if="!l.loopback" class="pill warn" style="margin-left:6px">{{ t('not loopback') }}</span></td>
                <td :data-label="t('Port')">{{ l.port }}</td>
                <td :data-label="t('Transport')">{{ l.proto.toUpperCase() }}</td>
                <td :data-label="t('Use')">{{ t(ROLE[l.role] || 'Other') }}</td>
                <td :data-label="t('Sockets')">{{ l.sockets }}</td>
              </tr>
              <tr v-if="!listeners.length"><td colspan="5" class="muted">{{ t('No Unbound sockets were found.') }}</td></tr>
            </tbody>
          </table>
        </div>
        <p class="hint" v-if="o.settings.so_reuseport === 'yes' && o.settings.threads > 1">{{ t('Several sockets per address are expected: {n} worker threads with reuseport.', { n: o.settings.threads }) }}</p>
      </div>

      <div class="ub-grid" v-if="sub === 'configuration' || sub === 'dnssec'">
        <div class="ub-card" v-if="sub === 'configuration'">
          <h3>{{ t('Resolver settings (as found)') }}</h3>
          <dl data-testid="ub-settings">
            <dt>{{ t('Plain DNS ports') }}</dt><dd>{{ (o.settings.plain_ports || []).join(', ') || '—' }}</dd>
            <dt>{{ t('TLS ports') }}</dt><dd>{{ (o.settings.tls_ports || []).join(', ') || '—' }}</dd>
            <dt>{{ t('Worker threads') }}</dt><dd>{{ o.settings.threads || '—' }}</dd>
            <dt>{{ t('Message cache') }}</dt><dd>{{ mib(o.settings.msg_cache_bytes) }}</dd>
            <dt>{{ t('RRset cache') }}</dt><dd>{{ mib(o.settings.rrset_cache_bytes) }}</dd>
            <dt>{{ t('Prefetch') }}</dt><dd>{{ yn(o.settings.prefetch) }}<span v-if="o.settings.prefetch_key"> · {{ t('keys') }}: {{ yn(o.settings.prefetch_key) }}</span></dd>
            <dt>{{ t('Serve expired') }}</dt><dd>{{ yn(o.settings.serve_expired) }}</dd>
            <dt>{{ t('QNAME minimisation') }}</dt><dd>{{ yn(o.settings.qname_minimisation) }}</dd>
            <dt>{{ t('Cache TTL (min / max)') }}</dt><dd>{{ o.settings.cache_min_ttl || '—' }} / {{ o.settings.cache_max_ttl || '—' }}</dd>
            <dt>{{ t('Query logging') }}</dt><dd>{{ yn(o.settings.log_queries) }}</dd>
          </dl>
          <p class="hint">{{ t('These are the values found on the host. They are not compared with any default.') }}</p>
        </div>

        <div class="ub-card" v-if="sub === 'dnssec'">
          <h3>{{ t('DNSSEC') }}</h3>
          <dl data-testid="ub-dnssec">
            <dt>{{ t('Validator module') }}</dt><dd>{{ o.settings.dnssec.validator_module === 'present' ? t('Loaded') : o.settings.dnssec.validator_module === 'absent' ? t('Not loaded') : t('Unknown') }}</dd>
            <dt>{{ t('Trust anchor file') }}</dt>
            <dd class="mono">{{ o.settings.dnssec.auto_trust_anchor.path || o.settings.dnssec.trust_anchor_file || '—' }}
              <div class="hint" v-if="o.settings.dnssec.auto_trust_anchor.path">{{ o.settings.dnssec.auto_trust_anchor.exists ? t('Present') : t('Missing') }} · {{ o.settings.dnssec.auto_trust_anchor.owner }}:{{ o.settings.dnssec.auto_trust_anchor.group }} {{ o.settings.dnssec.auto_trust_anchor.mode }} · {{ o.settings.dnssec.auto_trust_anchor.writable_by_unbound ? t('Unbound can update it (RFC 5011)') : t('Unbound may not be able to update it') }}</div></dd>
            <dt>{{ t('Root hints') }}</dt>
            <dd class="mono">{{ o.settings.dnssec.root_hints.path || t('Built in') }}<div class="hint" v-if="o.settings.dnssec.root_hints.path">{{ o.settings.dnssec.root_hints.exists ? t('Present') : t('Missing') }}</div></dd>
          </dl>
          <p class="hint">{{ t('A loaded validator and a trust anchor do not show that validation works. Discovery sends no DNS queries, so validation is not demonstrated here.') }}</p>
        </div>
      </div>

      <div class="ub-card" v-if="cert && sub === 'dnssec'" data-testid="ub-cert">
        <h3>{{ t('TLS certificate (public metadata)') }}</h3>
        <dl>
          <dt>{{ t('Subject') }}</dt><dd class="mono">{{ cert.subject || '—' }}</dd>
          <dt>{{ t('Issuer') }}</dt><dd class="mono">{{ cert.issuer || '—' }}<span v-if="cert.self_signed" class="pill neutral" style="margin-left:6px">{{ t('self-signed') }}</span></dd>
          <dt>{{ t('Valid until') }}</dt>
          <dd>{{ cert.parsed ? fmtDateTime(cert.not_after) : '—' }}
            <span v-if="cert.parsed" :class="['pill', cert.expired ? 'bad' : cert.days_remaining < 30 ? 'warn' : 'ok']" data-testid="ub-cert-expiry">{{ cert.expired ? t('Expired') : t('{n} days left', { n: cert.days_remaining }) }}</span></dd>
          <dt>{{ t('Names covered') }}</dt>
          <dd data-testid="ub-cert-san">{{ [...(cert.dns_names || []).map((d) => 'DNS:' + d), ...(cert.ip_addresses || []).map((i) => 'IP:' + i)].join(', ') || '—' }}
            <span v-if="cert.parsed" :class="['pill', cert.covers_loopback ? 'ok' : 'warn']">{{ cert.covers_loopback ? t('Covers 127.0.0.1 and ::1') : t('Does not list both loopback addresses') }}</span></dd>
          <dt>{{ t('Fingerprint (SHA-256)') }}</dt><dd class="mono ub-fp">{{ cert.sha256_fingerprint || '—' }}</dd>
          <dt>{{ t('Certificate file') }}</dt><dd class="mono">{{ cert.path }} · {{ cert.owner }}:{{ cert.group }} {{ cert.mode }}</dd>
          <dt>{{ t('Key file') }}</dt>
          <dd class="mono" data-testid="ub-key">{{ cert.key.path || '—' }}<span v-if="cert.key.exists"> · {{ cert.key.owner }}:{{ cert.key.group }} {{ cert.key.mode }}</span>
            <span v-if="cert.key.exists" :class="['pill', cert.key.readable_by_unbound ? 'ok' : 'bad']" style="margin-left:6px">{{ cert.key.readable_by_unbound ? t('Readable by the unbound user') : t('Not readable by the unbound user') }}</span></dd>
        </dl>
        <p class="hint">{{ t('The private key is never opened or hashed, so whether it matches the certificate is not verified here. Only its file owner, mode and size are shown.') }}</p>
        <div v-if="cert.problem" class="ub-alert warn">{{ cert.problem }}</div>
        <div class="table-wrap" v-if="cert.tls.length">
          <table class="ub-table" data-testid="ub-tls">
            <thead><tr><th>{{ t('Probe') }}</th><th>{{ t('Result') }}</th><th>{{ t('Detail') }}</th></tr></thead>
            <tbody>
              <tr v-for="p in cert.tls" :key="p.address + p.port">
                <td :data-label="t('Probe')" class="mono">{{ p.address }}:{{ p.port }}</td>
                <td :data-label="t('Result')"><span :class="['pill', checkTone(p.status)]">{{ t(CHECK_LABEL[p.status] || 'Not checked') }}</span></td>
                <td :data-label="t('Detail')">{{ p.detail }}<span v-if="p.tls_version"> · {{ p.tls_version }}</span><span v-if="p.status === 'pass' && p.served_matches_file"> · {{ t('the served certificate is the one on disk') }}</span></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="hint">{{ t('A passed probe shows that the agent could verify the certificate chain and the address against the system roots and the issuer found next to the certificate. It does not show that AdGuard Home trusts that issuer.') }}</p>
      </div>

      <div class="ub-card" v-if="sub === 'overview'" data-testid="ub-boundaries">
        <h3>{{ t('Ownership boundaries') }}</h3>
        <ul class="ub-plain">
          <li v-if="managed">{{ t('This Unbound was installed by AdGuard Admin. Its agent-owned file is /etc/unbound/unbound.conf.d/90-adguard-admin.conf; nothing else on this host was changed.') }}</li>
          <li v-else-if="ownership" data-testid="ub-ownership">{{ t(ownership[0]) }}</li>
          <li v-else>{{ t('Everything on this page belongs to the operator. Nothing is managed by AdGuard Admin.') }}</li>
          <li>{{ t('System resolver') }}: /etc/resolv.conf {{ o.system.resolv_conf === 'symlink' ? t('is a symlink to {target}', { target: o.system.resolv_conf_target }) : o.system.resolv_conf === 'file' ? t('is a regular file') : t('is missing') }}; systemd-resolved {{ o.system.systemd_resolved || '—' }}.</li>
          <li v-if="o.system.policy_rc_d.exists">{{ t('A policy-rc.d file exists and would be preserved by any later installation step.') }}</li>
        </ul>
      </div>

      <div class="ub-card" v-if="sub === 'overview'" data-testid="ub-conflicts">
        <h3>{{ t('Detected conflicts and notes') }}</h3>
        <ul class="ub-plain" v-if="o.conflicts.length">
          <li v-for="c in o.conflicts" :key="c.code + c.detail"><span :class="['pill', sevOrder[c.severity] || 'neutral']">{{ t(SEV[c.severity] || 'Note') }}</span> {{ c.detail }}</li>
        </ul>
        <p class="muted" v-else>{{ t('None found.') }}</p>
      </div>

      <div class="ub-card" v-if="sub === 'configuration'">
        <h3>{{ t('Observed configuration') }}</h3>
        <div class="ub-two">
          <div><strong>{{ t('Observed (from the host)') }}</strong><div class="hint">{{ t('Discovery hash') }}: <span class="mono" data-testid="ub-hash">{{ short(o.discovery_hash) }}</span></div></div>
          <div><strong>{{ t('Managed by AdGuard Admin') }}</strong><div class="hint" data-testid="ub-desired">{{ managed || state === 'adopted_fragment' ? t('See the editor above for the managed values and their revision.') : t('Nothing is managed. This Unbound is read-only until it is installed or adopted by AdGuard Admin.') }}</div></div>
        </div>
      </div>

      <div class="ub-card" v-if="sub === 'configuration'">
        <h3>{{ t('Configuration files') }}</h3>
        <button class="btn btn-sm" type="button" :aria-expanded="showFiles" @click="showFiles = !showFiles">{{ showFiles ? t('Hide files') : t('Show {n} files', { n: o.config.files.length }) }}</button>
        <div class="table-wrap" v-if="showFiles">
          <table class="ub-table" data-testid="ub-files">
            <thead><tr><th>{{ t('File') }}</th><th>{{ t('Owner') }}</th><th>{{ t('Mode') }}</th><th>{{ t('Size') }}</th><th>{{ t('Content hash') }}</th></tr></thead>
            <tbody>
              <tr v-for="f in o.config.files" :key="f.path">
                <td :data-label="t('File')" class="mono">{{ f.path }}<div class="hint" v-if="f.note">{{ f.note }}</div></td>
                <td :data-label="t('Owner')">{{ f.owner }}:{{ f.group }}</td><td :data-label="t('Mode')">{{ f.mode }}</td><td :data-label="t('Size')">{{ f.size }}</td>
                <td :data-label="t('Content hash')" class="mono">{{ short(f.sha256) }}</td>
              </tr>
            </tbody>
          </table>
        </div>
        <p class="hint">{{ t('Only file facts and a hash are shown, never the content of a configuration file.') }}</p>
        <ul class="ub-plain" v-if="o.config.include_issues.length"><li v-for="i in o.config.include_issues" :key="i">{{ i }}</li></ul>
      </div>
    </template>
    <p v-else-if="data && !error" class="muted" data-testid="ub-empty">{{ t('No observation yet. Use "Discover now" to look at this host.') }}</p>
  </section>
</template>

<style scoped>
.ub { display: flex; flex-direction: column; gap: 12px; }
.ub-facts { overflow-wrap: anywhere; list-style: none; margin: 0; padding: 0; display: flex; gap: 8px 18px; flex-wrap: wrap; font-size: 13px; }
.ub-facts li { min-width: 0; display: flex; gap: 6px; align-items: center; }
.ub-sections { align-self: flex-start; max-width: 100%; overflow-x: auto; }
.ub-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
.ub-head h2 { font-size: 18px; margin-bottom: 6px; }
.ub-state { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.ub-card { min-width: 0; overflow-wrap: anywhere; border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 16px; background: var(--surface, transparent); }
.ub-card h3 { font-size: 14px; margin: 0 0 6px; }
.ub-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 320px), 1fr)); gap: 12px; }
.ub-two { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 240px), 1fr)); gap: 12px; }
dl { display: grid; grid-template-columns: minmax(130px, 38%) 1fr; gap: 5px 12px; margin: 6px 0; font-size: 13.5px; }
dt { color: var(--text-muted); }
dd { margin: 0; overflow-wrap: anywhere; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
.ub-fp { font-size: 11.5px; }
.ub-checks { list-style: none; margin: 8px 0 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 300px), 1fr)); gap: 10px 16px; }
.ub-checks li { display: flex; gap: 10px; align-items: flex-start; }
.ub-checks .pill { flex: none; min-width: 86px; text-align: center; }
.ub-plain { margin: 6px 0 0; padding-left: 18px; font-size: 13.5px; }
.ub-plain li { margin: 3px 0; }
.ub-details { margin-top: 6px; font-size: 13px; }
.ub-alert { border-radius: var(--radius); padding: 9px 13px; font-size: 13.5px; border: 1px solid var(--border); }
.ub-alert.info { background: var(--hover); }
.ub-alert.warn { background: var(--amber-bg, var(--hover)); color: var(--amber-text, inherit); }
.ub-alert.bad { background: var(--red-light); color: var(--red); }
.pill { display: inline-block; padding: 2px 9px; border-radius: 20px; font-size: 12px; font-weight: 600; background: var(--hover); color: var(--text-muted); white-space: nowrap; }
.pill.ok { background: var(--green-light); color: var(--green-dark); }
.pill.bad { background: var(--red-light); color: var(--red); }
.pill.warn { background: var(--amber-bg, var(--hover)); color: var(--amber-text, var(--text-muted)); }
.pill.neutral { background: var(--hover); color: var(--text); border: 1px solid var(--border); }
.ub-table th, .ub-table td { padding: 6px 10px; }
@media (max-width: 720px) {
  dl { grid-template-columns: 1fr; gap: 0; }
  dt { margin-top: 6px; }
  .ub-table thead { display: none; }
  .ub-table, .ub-table tbody, .ub-table tr, .ub-table td { display: block; }
  .ub-table tr { border-top: 1px solid var(--border); padding: 6px 0; }
  .ub-table td { border: 0; padding: 3px 4px; }
  .ub-table td::before { content: attr(data-label) ': '; color: var(--text-muted); font-size: 12px; }
}
@media (max-width: 720px) { .ub .pill { white-space: normal; } .ub { min-width: 0; overflow-wrap: anywhere; } }
</style>
