<script setup>
// Server settings: choose what to enforce on every AdGuard Home, per level.
// A setting only counts once its "Sync" box is ticked; unticked means "leave
// whatever the server has". Zones and single servers can override the global
// choice for the settings they tick, and inherit the rest.
import { computed, onMounted, reactive, ref, watch } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import Icon from '../components/Icon.vue'
import { t } from '../i18n'

const auth = useAuth()
const sections = ref([])
const profiles = ref([])
const zones = ref([])
const servers = ref([])
const loading = ref(true)

const scope = ref('global')
const zoneId = ref(null)
const serverId = ref(null)

const enabled = reactive({})   // key -> ticked?
const ui = reactive({})        // key -> value as the form holds it
const snapshot = ref('')
const saving = ref(false)
const msg = ref('')
const error = ref('')
const problems = ref([])

const fields = computed(() => sections.value.flatMap((s) => s.fields))
const fieldByKey = computed(() => Object.fromEntries(fields.value.map((f) => [f.key, f])))

const target = computed(() => {
  if (scope.value === 'zone') return zoneId.value
  if (scope.value === 'server') return serverId.value
  return 0
})
const hasTarget = computed(() => scope.value === 'global' || target.value != null)

function profileFor(sc, zid, sid) {
  return profiles.value.find((p) => p.scope === sc && (sc === 'global'
    || (sc === 'zone' ? p.zone_id === zid : p.server_id === sid)))
}
const current = computed(() => profileFor(scope.value, zoneId.value, serverId.value))

// What this level inherits: the profiles above it, lowest priority first.
const inheritedValues = computed(() => {
  const out = {}
  const add = (p, source) => { if (p) for (const [k, v] of Object.entries(p.values || {})) out[k] = { value: v, source } }
  if (scope.value === 'global') return out
  add(profileFor('global'), 'global')
  if (scope.value === 'server') {
    const zid = servers.value.find((s) => s.id === serverId.value)?.zone_id
    if (zid != null) add(profileFor('zone', zid), 'zone')
  }
  return out
})

// ---- converting between stored values and form values -----------------------
function toUi(f, v) {
  if (f.kind === 'lines' || f.kind === 'ips') return (v || []).join('\n')
  if (f.kind === 'leases') return (v || []).map((l) => `${l.mac} ${l.ip} ${l.hostname || ''}`.trim()).join('\n')
  return v
}
function blankFor(f) {
  if (f.kind === 'bool') return true
  if (f.kind === 'enum') return f.choices[0]?.value
  if (f.kind === 'int') return f.min ?? 0
  return ''
}
function show(f, v) {
  if (f.kind === 'bool') return v ? t('On') : t('Off')
  if (f.kind === 'enum') { const c = f.choices.find((x) => x.value === v); return c ? t(c.label) : String(v) }
  if (f.kind === 'lines' || f.kind === 'ips' || f.kind === 'leases') return t((v || []).length === 1 ? '{n} entry' : '{n} entries', { n: (v || []).length })
  return v === '' ? t('empty') : String(v)
}
function build() {
  const out = {}
  for (const f of fields.value) {
    if (!enabled[f.key]) continue
    const v = ui[f.key]
    out[f.key] = f.kind === 'int' ? Number(v) : (typeof v === 'string' && !['lines', 'ips', 'leases'].includes(f.kind) ? v.trim() : v)
  }
  return out
}
const sorted = (o) => JSON.stringify(Object.keys(o).sort().map((k) => [k, o[k]]))

function loadDraft() {
  const values = current.value?.values || {}
  for (const f of fields.value) {
    const set = f.key in values
    enabled[f.key] = set
    const inh = inheritedValues.value[f.key]
    ui[f.key] = toUi(f, set ? values[f.key] : (inh ? inh.value : blankFor(f)))
  }
  snapshot.value = sorted(build())
  msg.value = ''
  error.value = ''
  problems.value = []
}
const dirty = computed(() => sorted(build()) !== snapshot.value)

async function load() {
  try {
    const [sc, pr, z, sv] = await Promise.all([
      api.get('/settings/schema'), api.get('/settings/profiles'), api.get('/zones'), api.get('/servers'),
    ])
    sections.value = sc.data
    profiles.value = pr.data
    zones.value = z.data
    servers.value = sv.data
    if (zoneId.value == null && z.data.length) zoneId.value = z.data[0].id
    if (serverId.value == null && sv.data.length) serverId.value = sv.data[0].id
    loadDraft()
  } finally { loading.value = false }
}

let lastKey = ''
watch([scope, zoneId, serverId], () => {
  const key = `${scope.value}:${target.value}`
  if (key === lastKey) return
  if (dirty.value && !confirm(t('Discard your unsaved changes?'))) {
    // Put the pickers back where they were.
    const [sc, tg] = lastKey.split(':')
    scope.value = sc
    if (sc === 'zone') zoneId.value = Number(tg)
    if (sc === 'server') serverId.value = Number(tg)
    return
  }
  lastKey = key
  if (hasTarget.value) loadDraft()
})

async function save() {
  error.value = ''
  msg.value = ''
  saving.value = true
  try {
    await api.put('/settings/profiles', {
      scope: scope.value,
      zone_id: scope.value === 'zone' ? zoneId.value : null,
      server_id: scope.value === 'server' ? serverId.value : null,
      values: build(),
    })
    profiles.value = (await api.get('/settings/profiles')).data
    loadDraft()
    msg.value = Object.keys(build()).length
      ? t('Saved. Servers with settings sync on are updated within a few seconds.')
      : t('Saved. Nothing is enforced at this level now.')
  } catch (e) {
    error.value = e.response?.data?.detail || t('Save failed')
  } finally { saving.value = false }
}

// Start from a server that is already set up the way you want.
const readFrom = ref(null)
const reading = ref(false)
async function readServer() {
  if (readFrom.value == null) return
  reading.value = true
  error.value = ''
  msg.value = ''
  try {
    const { data } = await api.post(`/settings/read/${readFrom.value}`)
    for (const [k, v] of Object.entries(data.values)) {
      const f = fieldByKey.value[k]
      if (!f) continue
      enabled[k] = true
      ui[k] = toUi(f, v)
    }
    problems.value = data.problems || []
    const name = servers.value.find((s) => s.id === readFrom.value)?.name
    msg.value = t('Filled in {n} settings from {name}. Review them, untick any you do not want enforced, then save.', { n: Object.keys(data.values).length, name })
  } catch (e) {
    error.value = e.response?.data?.detail || t('Could not read that server')
  } finally { reading.value = false }
}

function untickAll() { for (const f of fields.value) enabled[f.key] = false }

const syncing = computed(() => ({
  settings: servers.value.filter((s) => s.manage_settings).length,
  dhcp: servers.value.filter((s) => s.manage_dhcp).length,
  total: servers.value.length,
}))
// One section at a time: the full list is long to scroll.
const tab = ref(null)
const activeTab = computed(() => (sections.value.some((x) => x.id === tab.value) ? tab.value : sections.value[0]?.id))

const countSet = (sec) => sec.fields.filter((f) => enabled[f.key]).length

onMounted(load)
</script>

<template>
  <div class="topbar">
    <div>
      <h1>{{ t('Server settings') }}</h1>
      <div class="subtitle">{{ t('What every AdGuard Home should be set to, held in place by sync.') }}</div>
    </div>
    <div v-if="auth.can('settings') && hasTarget" class="flex" style="gap:10px">
      <button class="btn" :disabled="!dirty || saving" @click="loadDraft">{{ t('Discard') }}</button>
      <button class="btn btn-primary" :disabled="!dirty || saving" @click="save">
        <span v-if="saving" class="spinner"></span><span>{{ t('Save settings') }}</span>
      </button>
    </div>
  </div>

  <div class="content settings-page" v-if="!loading">
    <div v-if="msg" class="alert alert-success">{{ msg }}</div>
    <div v-if="error" class="alert alert-error">{{ error }}</div>
    <div v-for="pr in problems" :key="pr" class="alert alert-error">{{ t('Could not read {name}', { name: pr }) }}</div>
    <div v-if="!syncing.settings" class="alert alert-info">
      {{ t('No server has') }} <strong>{{ t('Server settings') }}</strong> {{ t("switched on yet, so nothing is enforced. Turn it on in a server's edit form on the") }} <router-link to="/servers">{{ t('Servers') }}</router-link> {{ t('page.') }}
    </div>

    <section class="card scope-card">
      <div class="scope-row">
        <div class="seg scope-seg" role="group" :aria-label="t('Level')">
          <button v-for="o in [['global', t('Whole fleet')], ['zone', t('A zone')], ['server', t('One server')]]" :key="o[0]"
                  type="button" class="seg-btn wide" :class="{ on: scope === o[0] }" @click="scope = o[0]">{{ o[1] }}</button>
        </div>
        <select v-if="scope === 'zone'" v-model="zoneId" :aria-label="t('Zone')">
          <option v-if="!zones.length" :value="null" disabled>{{ t('No zones yet') }}</option>
          <option v-for="z in zones" :key="z.id" :value="z.id">{{ z.name }}</option>
        </select>
        <select v-if="scope === 'server'" v-model="serverId" :aria-label="t('Server')">
          <option v-if="!servers.length" :value="null" disabled>{{ t('No servers yet') }}</option>
          <option v-for="s in servers" :key="s.id" :value="s.id">{{ s.name }}</option>
        </select>
      </div>
      <p class="hint" style="margin:10px 0 0">
        <template v-if="scope === 'global'">{{ t('These apply to every server that has settings sync on.') }}</template>
        <template v-else-if="scope === 'zone'">{{ t('Applies to servers in this zone. Settings you tick here replace the fleet-wide choice; the rest are inherited.') }}</template>
        <template v-else>{{ t('Applies to this server only. Settings you tick here replace the zone and fleet-wide choices.') }}</template>
      </p>
      <div v-if="auth.can('settings') && servers.length" class="scope-row" style="margin-top:12px">
        <select v-model="readFrom" :aria-label="t('Server to copy from')">
          <option :value="null" disabled>{{ t('Copy from a server…') }}</option>
          <option v-for="s in servers" :key="s.id" :value="s.id">{{ s.name }}</option>
        </select>
        <button class="btn" :disabled="readFrom == null || reading || !hasTarget" @click="readServer">
          <span v-if="reading" class="spinner"></span><span>{{ t('Read its settings') }}</span>
        </button>
        <button class="btn" :disabled="!hasTarget" @click="untickAll">{{ t('Untick all') }}</button>
      </div>
    </section>

    <nav class="seg settings-tabs" role="tablist" :aria-label="t('Settings sections')">
      <button v-for="sec in sections" :key="sec.id" type="button" role="tab" class="seg-btn wide"
              :class="{ on: activeTab === sec.id }" :aria-selected="activeTab === sec.id" @click="tab = sec.id">
        {{ t(sec.title) }}<span v-if="countSet(sec)" class="tab-count">{{ countSet(sec) }}</span>
      </button>
    </nav>

    <section v-for="sec in sections" v-show="activeTab === sec.id" :key="sec.id" class="card settings-card">
      <div class="card-header">
        <div>
          <h2>{{ t(sec.title) }}</h2>
          <div class="hint">{{ t(sec.hint) }}</div>
        </div>
        <span class="muted">{{ t('{n} of {total} synced', { n: countSet(sec), total: sec.fields.length }) }}</span>
      </div>
      <div v-if="sec.id === 'dhcp' && !syncing.dhcp" class="alert alert-info" style="margin:12px 20px 0">
        {{ t('No server has') }} <strong>{{ t('DHCP server') }}</strong> {{ t('switched on, so these are not enforced anywhere yet.') }}
      </div>
      <div class="setting-list">
        <div v-for="f in sec.fields" :key="f.key" class="setting-row" :class="{ off: !enabled[f.key] }">
          <input type="checkbox" :id="'sync-' + f.key" v-model="enabled[f.key]" :disabled="!auth.can('settings') || !hasTarget"
                 :aria-label="t('Sync {name}', { name: t(f.label) })" />
          <div class="setting-text">
            <label :for="'sync-' + f.key" class="setting-label">{{ t(f.label) }}</label>
            <div v-if="f.hint" class="hint">{{ t(f.hint) }}</div>
            <div v-if="!enabled[f.key] && inheritedValues[f.key]" class="inherit">
              {{ t('Inherited from {source}: {value}', { source: t(inheritedValues[f.key].source === 'global' ? 'the whole fleet' : 'the zone'), value: show(f, inheritedValues[f.key].value) }) }}
            </div>
          </div>
          <div class="setting-control">
            <select v-if="f.kind === 'bool'" v-model="ui[f.key]" :disabled="!enabled[f.key] || !auth.can('settings')" :aria-label="t(f.label)">
              <option :value="true">{{ t('On') }}</option>
              <option :value="false">{{ t('Off') }}</option>
            </select>
            <select v-else-if="f.kind === 'enum'" v-model="ui[f.key]" :disabled="!enabled[f.key] || !auth.can('settings')" :aria-label="t(f.label)">
              <option v-for="c in f.choices" :key="String(c.value)" :value="c.value">{{ t(c.label) }}</option>
            </select>
            <input v-else-if="f.kind === 'int'" type="number" v-model="ui[f.key]" :min="f.min" :max="f.max"
                   :disabled="!enabled[f.key] || !auth.can('settings')" :aria-label="t(f.label)" />
            <textarea v-else-if="['lines', 'ips', 'leases'].includes(f.kind)" v-model="ui[f.key]" rows="4" spellcheck="false"
                      :placeholder="f.kind === 'leases' ? 'aa:bb:cc:dd:ee:ff 192.168.1.20 printer' : ''"
                      :disabled="!enabled[f.key] || !auth.can('settings')" :aria-label="t(f.label)"></textarea>
            <input v-else v-model="ui[f.key]" :disabled="!enabled[f.key] || !auth.can('settings')" :aria-label="t(f.label)" />
          </div>
        </div>
      </div>
    </section>
  </div>
  <div v-else class="content"><div class="empty">{{ t('Loading…') }}</div></div>
</template>
