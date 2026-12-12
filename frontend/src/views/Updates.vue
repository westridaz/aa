<script setup>
import { copyText } from '../utils/clipboard'
import { fmtDateTime } from '../format'
import { ref, computed, onMounted } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import ZoneBadge from '../components/ZoneBadge.vue'
import { t, tn } from '../i18n'

const auth = useAuth()
const data = ref(null)
const zones = ref([])
const serverRows = ref([])   // /servers, for agent_id (the updates view has no host context of its own)
const busy = ref('')          // '' | 'check' | 'run' | server id
const msg = ref('')
const error = ref('')
const copied = ref(false)

const servers = computed(() => data.value?.servers || [])
const outdated = computed(() => servers.value.filter((s) => s.update_available))
const managed = computed(() => servers.value.filter((s) => s.auto_update))
const failed = computed(() => servers.value.filter((s) => s.update_state === 'failed'))
// A server whose own version check is off never reports a new release, so it
// looks up to date forever. Worth calling out — but only where the operator can
// actually do something about it. The official AdGuard Docker image bakes
// --no-check-update into its command, which overrides the config setting and
// leaves it absent from the UI, so for containers this is the expected state and
// the on-box updater is what keeps them current.
const checksOff = computed(() =>
  servers.value.filter((s) => s.update_check_disabled && s.install_method !== 'docker')
)
// Agent-managed Docker hosts: the agent pulls the image and recreates the
// container on request, so they are upgradeable from here like any other.
const agentManaged = (s) => !!(s.agent_id ?? serverRows.value.find((r) => r.id === s.id)?.agent_id)
const agentDocker = (s) => agentManaged(s) && s.install_method === 'docker'
// Boxes this app cannot upgrade itself — they need the on-box updater.
const delegated = computed(() =>
  servers.value.filter((s) => !agentManaged(s) && (s.install_method === 'docker' || s.update_state === 'delegated'))
)

const zoneName = (id) => zones.value.find((z) => z.id === id)?.name || t('Unzoned')

async function load() {
  const [u, z, sv] = await Promise.allSettled([api.get('/updates'), api.get('/zones'), api.get('/servers')])
  if (u.status !== 'fulfilled') throw u.reason
  data.value = u.value.data
  zones.value = z.status === 'fulfilled' ? z.value.data : []
  serverRows.value = sv.status === 'fulfilled' ? sv.value.data : []
}

async function checkAll() {
  busy.value = 'check'
  error.value = ''
  try {
    const { data: rows } = await api.post('/updates/check')
    const n = rows.filter((r) => r.update_available).length
    msg.value = n
      ? t('{n} of {total} server(s) have an update available.', { n, total: rows.length })
      : t('All {total} server(s) are up to date.', { total: rows.length })
    await load()
  } catch (e) {
    error.value = e.response?.data?.detail || t('Version check failed')
  } finally {
    busy.value = ''
  }
}

async function runAll() {
  if (!confirm(t('Update every eligible server now? Each one restarts AdGuard Home, briefly interrupting DNS.'))) return
  busy.value = 'run'
  error.value = ''
  try {
    const { data: outcomes } = await api.post('/updates/run', null, { params: { force: true } })
    msg.value = outcomes.length ? summarise(outcomes) : t('Nothing to update.')
    await load()
  } catch (e) {
    error.value = e.response?.data?.detail || t('Update run failed')
  } finally {
    busy.value = ''
  }
}

async function runOne(s) {
  const what = agentDocker(s) && !s.latest_version
    ? t('Pull the latest AdGuard Home image on {name} and recreate the container?', { name: s.name })
    : t('Update {name} to {version} now?', { name: s.name, version: s.latest_version })
  if (!confirm(`${what} ${t('AdGuard Home restarts, briefly interrupting DNS on this server.')}`)) return
  busy.value = s.id
  error.value = ''
  try {
    const { data: outcome } = await api.post(`/updates/${s.id}/run`)
    msg.value = `${outcome.server_name}: ${outcome.message}`
    await load()
  } catch (e) {
    error.value = e.response?.data?.detail || t('Update failed')
  } finally {
    busy.value = ''
  }
}

function summarise(outcomes) {
  const by = (state) => outcomes.filter((o) => o.state === state).length
  const parts = []
  if (by('succeeded')) parts.push(t('{n} updated', { n: by('succeeded') }))
  if (by('delegated')) parts.push(t('{n} left to their on-box updater', { n: by('delegated') }))
  if (by('failed')) parts.push(t('{n} failed', { n: by('failed') }))
  if (by('idle')) parts.push(t('{n} already current', { n: by('idle') }))
  return parts.join(', ') + '.'
}

async function toggleAuto(s) {
  await api.patch(`/servers/${s.id}`, { auto_update: !s.auto_update })
  await load()
}

async function copyCommand() {
  try {
    await copyText(data.value.docker_agent_command)
    copied.value = true
    setTimeout(() => (copied.value = false), 1500)
  } catch { /* clipboard blocked */ }
}

function stateBadge(s) {
  if (s.update_state === 'succeeded') return { cls: 'synced', text: t('updated') }
  if (s.update_state === 'failed') return { cls: 'error', text: t('failed') }
  if (s.update_state === 'delegated') return agentManaged(s) ? { cls: 'global', text: t('via agent') } : { cls: 'global', text: t('on-box updater') }
  if (s.update_state === 'running') return { cls: 'drift', text: t('updating…') }
  return null
}

function fmt(d) { return d ? fmtDateTime(d) : '—' }

onMounted(load)
</script>

<template>
  <div class="topbar">
    <h1>{{ t('Updates') }}</h1>
    <div class="flex" style="gap:8px">
      <button v-if="auth.can('updates')" class="btn" :disabled="busy === 'check'" @click="checkAll">
        <span v-if="busy === 'check'" class="spinner"></span><span>{{ t('Check for updates') }}</span>
      </button>
      <button v-if="auth.can('updates')" class="btn btn-primary" :disabled="busy === 'run' || !outdated.length" @click="runAll">
        <span v-if="busy === 'run'" class="spinner"></span><span>{{ t('Update all eligible') }}</span>
      </button>
    </div>
  </div>

  <div class="content" v-if="data">
    <div v-if="msg" class="alert alert-success" @click="msg = ''">{{ msg }}</div>
    <div v-if="error" class="alert alert-error" @click="error = ''">{{ error }}</div>

    <div class="stats-grid">
      <div class="stat"><div class="value">{{ servers.length }}</div><div class="label">{{ t('Servers') }}</div></div>
      <div class="stat">
        <div class="value" :class="outdated.length ? 'red' : 'green'">{{ outdated.length }}</div>
        <div class="label">{{ t('Updates available') }}</div>
      </div>
      <div class="stat"><div class="value">{{ managed.length }}</div><div class="label">{{ t('Auto-update on') }}</div></div>
      <div class="stat">
        <div class="value" :class="failed.length ? 'red' : ''">{{ failed.length }}</div>
        <div class="label">{{ t('Failed attempts') }}</div>
      </div>
      <div class="stat">
        <div class="value" :class="checksOff.length ? 'red' : ''">{{ checksOff.length }}</div>
        <div class="label">{{ t('Update checks off') }}</div>
        <div class="hint">{{ t('excluding Docker') }}</div>
      </div>
    </div>

    <div v-if="checksOff.length" class="alert alert-error">
      {{ t("{n} server(s) have AdGuard's own update check switched off, so they will never report a new release:", { n: checksOff.length }) }} {{ checksOff.map((s) => s.name).join(', ') }}. {{ t('Turn on') }}
      <strong>{{ t('Automatically check for updates') }}</strong> {{ t("in each one's AdGuard Home settings (Settings → General settings), or remove") }} <span class="mono">--no-check-update</span> {{ t('from how it is started. Docker servers are excluded — see below.') }}
    </div>

    <div v-if="!data.enabled" class="alert alert-error">
      {{ t('Automatic updates are switched off for the whole app') }} (<span class="mono">AUTO_UPDATE_ENABLED=false</span>).
      {{ t('You can still update servers by hand from this page.') }}
    </div>

    <div class="card" style="margin-bottom:24px">
      <div class="card-header">
        <h2>{{ t('Schedule') }}</h2>
        <span class="muted">{{ t('last run: {date}', { date: fmt(data.last_run) }) }}</span>
      </div>
      <div style="padding:16px">
        <p style="margin-top:0">
          {{ t('Eligible servers are checked every') }}
          <strong>{{ Math.round(data.interval_seconds / 60) }} min</strong>
          <template v-if="data.window">
            {{ t('and upgraded only between') }} <strong>{{ data.window }} UTC</strong>
            (<span :class="data.in_window ? 'badge synced' : 'badge offline'">
              {{ data.in_window ? t('in window now') : t('outside the window now') }}
            </span>).
          </template>
          <template v-else>, {{ t('at') }} <strong>{{ t('any time of day') }}</strong>.</template>
          {{ t('A failed attempt is retried after {n}h.', { n: data.retry_hours }) }}
        </p>
        <div class="hint">
          {{ t('Upgrading restarts AdGuard Home, which briefly stops DNS resolution on that server. Set') }} <span class="mono">AUTO_UPDATE_WINDOW</span> {{ t('to confine it to a maintenance window, and keep at least one server per zone on a different schedule.') }}
        </div>
      </div>
    </div>

    <div class="card" style="margin-bottom:24px">
      <div class="card-header"><h2>{{ t('Servers') }}</h2></div>
      <table>
        <thead><tr>
          <th>{{ t('Server') }}</th><th>{{ t('Zone') }}</th><th>{{ t('Installed') }}</th><th>{{ t('Current') }}</th><th>{{ t('Available') }}</th>
          <th>{{ t('Auto-update') }}</th><th>{{ t('Last attempt') }}</th><th></th>
        </tr></thead>
        <tbody>
          <tr v-for="s in servers" :key="s.id">
            <td>
              <strong>{{ s.name }}</strong>
              <span v-if="!s.enabled" class="badge offline" style="margin-left:6px">{{ t('disabled') }}</span>
              <div v-if="s.update_error" class="hint" style="color:var(--red)">{{ s.update_error }}</div>
              <div v-else-if="s.skip_reason && s.auto_update" class="hint">{{ s.skip_reason }}</div>
            </td>
            <td><ZoneBadge :id="s.zone_id" :label="zoneName(s.zone_id)" /></td>
            <td>
              <span v-if="s.install_method" class="badge global">
                {{ s.install_method === 'docker' ? 'Docker' : t('Bare-metal') }}
              </span>
              <span v-else class="muted">{{ t('unknown') }}</span>
            </td>
            <td class="mono">{{ s.version || '—' }}</td>
            <td>
              <span v-if="s.update_available" class="badge drift">↑ {{ s.latest_version }}</span>
              <span v-else-if="agentDocker(s)" class="badge global"
:title="t('The AdGuard Docker image runs with --no-check-update, so it cannot report releases. The agent on this host pulls the image and recreates the container when asked, or on the schedule when auto-update is on.')">
                {{ t('via agent') }}
              </span>
              <span v-else-if="s.update_check_disabled && s.install_method === 'docker'"
                    class="badge global"
:title="t('The AdGuard Docker image runs with --no-check-update, so it cannot report releases. The on-box updater keeps it current.')">
                {{ t('on-box updater') }}
              </span>
              <span v-else-if="s.update_check_disabled" class="badge offline"
:title="t('AdGuard Home → Settings → General settings → Automatically check for updates (or a --no-check-update flag)')">
                {{ t('checks disabled') }}
              </span>
              <span v-else class="muted">{{ t('up to date') }}</span>
            </td>
            <td>
              <label class="checkbox-row" style="margin:0">
                <input type="checkbox" :checked="s.auto_update" :disabled="!auth.can('updates')"
                       @change="toggleAuto(s)" />
              </label>
            </td>
            <td class="muted">
              <span v-if="stateBadge(s)" class="badge" :class="stateBadge(s).cls">{{ stateBadge(s).text }}</span>
              <div class="hint">{{ fmt(s.update_attempted_at) }}</div>
            </td>
            <td class="row-actions">
              <button v-if="auth.can('updates')" class="btn btn-sm"
                      :disabled="(!s.update_available && !agentDocker(s)) || busy === s.id"
                      :title="agentDocker(s) ? t('Pull the image and recreate the container through the agent') : ''"
                      @click="runOne(s)">
                <span v-if="busy === s.id" class="spinner"></span><span>{{ agentDocker(s) && !s.update_available ? t('Pull & recreate') : t('Update now') }}</span>
              </button>
            </td>
          </tr>
          <tr v-if="!servers.length"><td colspan="8" class="empty">{{ t('No servers yet.') }}</td></tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <div class="card-header"><h2>{{ t('Docker servers without an agent') }}</h2></div>
      <div style="padding:16px">
        <p style="margin-top:0">
          {{ t('Hosts enrolled through') }} <router-link to="/provision">{{ t('Provisioning') }}</router-link> {{ t('need none of this: their agent pulls the image and recreates the container when you press') }} <strong>{{ t('Pull & recreate') }}</strong>
          {{ t('above, or on the schedule when auto-update is on. The rest of this card is for servers added by URL.') }}
        </p>
        <p>
          {{ t('A container cannot replace the image it is running from, so AdGuard Home in Docker reports that it cannot update itself and this app will not try. Run the on-box updater on those hosts instead — it pulls the image and recreates the container (keeping its volumes, ports and settings) on a daily timer.') }}
        </p>
        <p>
          {{ t('The official image also starts AdGuard with') }} <span class="mono">--no-check-update</span>, {{ t('which overrides the config setting, so these servers report no version information at all and have no') }} <em>{{ t('Automatically check for updates') }}</em> {{ t('box in their own UI. Nothing to fix: the updater below is what keeps them current, and their new version shows up here on the next sync after it runs.') }}
        </p>
        <pre class="mono" style="background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:14px;overflow-x:auto;font-size:13px;white-space:pre-wrap;word-break:break-all">{{ data.docker_agent_command }}</pre>
        <button class="btn btn-sm" style="margin-top:10px" @click="copyCommand">
          {{ copied ? t('Copied!') : t('Copy command') }}
        </button>
        <div class="hint" style="margin-top:12px">
          {{ t('Servers provisioned with') }} <strong>auto-update</strong> {{ t('already have it. Pass') }} <span class="mono">CONTAINER=&lt;name&gt;</span> {{ t("if the container isn't called") }}
          <span class="mono">adguardhome</span>, {{ t('or') }} <span class="mono">UNINSTALL=true</span> {{ t('to remove it.') }}
        </div>
        <div v-if="delegated.length" class="hint" style="margin-top:12px">
          {{ t('Needs it on:') }} {{ delegated.map((s) => s.name).join(', ') }}.
        </div>
      </div>
    </div>
  </div>

  <div class="content" v-else><div class="card"><div class="empty">{{ t('Loading…') }}</div></div></div>
</template>
