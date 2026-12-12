<script setup>
import { copyText } from '../utils/clipboard'
import ListsNav from '../components/ListsNav.vue'
import TableSearch from '../components/TableSearch.vue'
import TablePager from '../components/TablePager.vue'
import { usePaged } from '../utils/paged'
// Blocklists / Allowlists: the lists this app builds from its sources, and
// where each one applies (all servers, some zones, or one server).
import { ref, computed, onMounted, watch } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import Modal from '../components/Modal.vue'
import ZonePicker from '../components/ZonePicker.vue'
import ZoneBadge from '../components/ZoneBadge.vue'
import Icon from '../components/Icon.vue'
import { t, tn, localeTag } from '../i18n'

const props = defineProps({ kind: { type: String, default: 'blocklist' } })
const auth = useAuth()
const isAllow = computed(() => props.kind === 'allowlist')
const noun = computed(() => (isAllow.value ? t('allowlist') : t('blocklist')))
const nouns = computed(() => (isAllow.value ? t('allowlists') : t('blocklists')))

const lists = ref([])
const sources = ref([])
const paged = usePaged(lists, (l) => `${l.name} ${l.description || ''} ${l.slug} ${l.source_ids.map((id) => sourceById(id)?.name || '').join(' ')}`)
const zones = ref([])
const servers = ref([])
const local = ref([])
const error = ref('')
const loading = ref(true)

const zoneName = (id) => zones.value.find((z) => z.id === id)?.name || `#${id}`
const serverName = (id) => servers.value.find((s) => s.id === id)?.name || '—'
const num = (n) => (n == null ? '—' : Number(n).toLocaleString(localeTag()))
const sourcesOfKind = computed(() => sources.value.filter((s) => s.role === props.kind))
const sourceQuery = ref('')
const shownSources = computed(() => {
  const q = sourceQuery.value.trim().toLowerCase()
  return q ? sourcesOfKind.value.filter((s) => s.name.toLowerCase().includes(q)) : sourcesOfKind.value
})
const sourceById = (id) => sources.value.find((s) => s.id === id)

async function load() {
  try {
    const [l, s] = await Promise.all([api.get('/lists', { params: { kind: props.kind } }), api.get('/lists/sources')])
    lists.value = l.data; sources.value = s.data
    if (!auth.isGuest) {                // guests do not see where a list is used or the hand-added domains
      const [z, v, e] = await Promise.all([api.get('/zones'), api.get('/servers'), api.get('/lists/local', { params: { kind: props.kind } })])
      zones.value = z.data; servers.value = v.data; local.value = e.data
    }
    error.value = ''
  } catch (e) { error.value = e.response?.data?.detail || t('Could not load lists') } finally { loading.value = false }
}
onMounted(load)
watch(() => props.kind, () => { loading.value = true; load() })

// ---- where it applies ----
const where = (l) => (!l.enabled ? 'off' : l.scope === 'global' ? 'global' : l.scope)

// ---- edit / create drawer ----
const show = ref(false)
const editing = ref(null)
const form = ref({})
const formError = ref('')
const saving = ref(false)
const copied = ref(false)

function open(l) {
  editing.value = l
  sourceQuery.value = ''
  copied.value = false
  formError.value = ''
  form.value = l
    ? { name: l.name, slug: l.slug, description: l.description, note: l.note || '', important: l.important || '', warning: l.warning || '', caution: l.caution || '', source_ids: [...l.source_ids], include_local: l.include_local,
        where: where(l), zone_ids: [...(l.zone_ids || [])], server_id: l.server_id, show_on_login: !!l.show_on_login }
    : { name: '', slug: '', description: '', note: '', important: '', warning: '', caution: '', source_ids: [], include_local: isAllow.value, where: 'off', zone_ids: [], server_id: null, show_on_login: false }
  show.value = true
}
function toggleSource(id) {
  const set = new Set(form.value.source_ids)
  set.has(id) ? set.delete(id) : set.add(id)
  form.value.source_ids = [...set]
}
function body() {
  const w = form.value.where
  return {
    name: form.value.name, description: form.value.description, note: form.value.note, important: form.value.important, warning: form.value.warning, caution: form.value.caution, source_ids: form.value.source_ids,
    include_local: form.value.include_local,
    show_on_login: !!form.value.show_on_login,
    enabled: w !== 'off',
    scope: w === 'zone' ? 'zone' : w === 'server' ? 'server' : 'global',
    zone_ids: w === 'zone' ? form.value.zone_ids : [],
    server_id: w === 'server' ? form.value.server_id : null,
  }
}
async function save() {
  formError.value = ''
  if (form.value.where === 'zone' && !form.value.zone_ids.length) { formError.value = t('Pick at least one zone.'); return }
  if (form.value.where === 'server' && !form.value.server_id) { formError.value = t('Pick a server.'); return }
  saving.value = true
  try {
    if (editing.value) {
      const b = body()
      if (form.value.slug.trim() && form.value.slug.trim() !== editing.value.slug) b.slug = form.value.slug.trim()
      await api.patch(`/lists/${editing.value.id}`, b)
    }
    else await api.post('/lists', { ...body(), kind: props.kind, slug: form.value.slug.trim() || null })
    show.value = false
    await load()
  } catch (e) { formError.value = e.response?.data?.detail || t('Save failed') } finally { saving.value = false }
}
async function remove(l) {
  if (!confirm(t('Delete {noun} "{name}"? Servers stop using it.', { noun: noun.value, name: l.name }))) return
  try { await api.delete(`/lists/${l.id}`); show.value = false; await load() }
  catch (e) { error.value = e.response?.data?.detail || t('Delete failed') }
}
async function toggle(l) {
  try { await api.patch(`/lists/${l.id}`, { enabled: !l.enabled }); await load() }
  catch (e) { error.value = e.response?.data?.detail || t('Could not change the list') }
}
const copiedId = ref(null)
const utcMs = (d) => new Date(d.endsWith('Z') || d.includes('+') ? d : d + 'Z').getTime()
const fmt = (d) => (d ? new Date(utcMs(d)).toLocaleString(localeTag()) : '—')
function ago(d) {
  const s = Math.max(0, (Date.now() - utcMs(d)) / 1000)
  return s < 90 ? t('just now') : s < 5400 ? t('{n} min ago', { n: Math.round(s / 60) }) : s < 129600 ? t('{n} h ago', { n: Math.round(s / 3600) }) : t('{n} d ago', { n: Math.round(s / 86400) })
}
const details = ref(null)
const SHOW = 5
const expanded = ref(new Set())
const chipIds = (l) => (expanded.value.has(l.id) ? l.source_ids : l.source_ids.slice(0, SHOW))
function toggleChips(l) {
  const n = new Set(expanded.value)
  n.has(l.id) ? n.delete(l.id) : n.add(l.id)
  expanded.value = n
}
async function copyRow(l) {
  try { await copyText(l.url); copiedId.value = l.id; setTimeout(() => { copiedId.value = null }, 1500) } catch { /* clipboard blocked */ }
}
async function copyUrl(url) {
  try { await copyText(url); copied.value = true; setTimeout(() => { copied.value = false }, 1500) } catch { /* clipboard blocked */ }
}

// ---- own domains ----
const newDomain = ref('')
const newNote = ref('')
const localError = ref('')
async function addLocal() {
  localError.value = ''
  if (!newDomain.value.trim()) return
  try {
    await api.post('/lists/local', { kind: props.kind, domain: newDomain.value, note: newNote.value })
    newDomain.value = ''; newNote.value = ''
    await load()
  } catch (e) { localError.value = e.response?.data?.detail || t('Could not add the domain') }
}
async function delLocal(e) { await api.delete(`/lists/local/${e.id}`); await load() }
</script>

<template>
  <ListsNav />
  <div class="topbar">
    <h1>{{ isAllow ? t('Allowlists') : t('Blocklists') }}</h1>
    <button v-if="auth.isEditor" class="btn btn-primary" @click="open(null)">{{ t('+ New {noun}', { noun }) }}</button>
  </div>
  <div class="content">
    <div v-if="error" class="alert alert-error" @click="error = ''">{{ error }}</div>
    <p v-if="!auth.isGuest" class="muted" style="margin-top:0">
      {{ isAllow
        ? t('Allowlists exempt domains from blocking.')
        : t('Blocklists are built from the sources on the Sources tab.') }}
      {{ t('Choose where each one applies: every server, some zones, or one server. Switching a list on adds it to those servers on the next sync.') }}
    </p>

    <div class="card" style="margin-bottom:24px">
      <table class="stack lists-table">
        <thead><tr><th>{{ t('List') }}</th><th>{{ t('Sources') }}</th><th>{{ t('Last refresh') }}</th><th>{{ t('Domains') }}</th><th>{{ t('Applies to') }}</th><th></th></tr></thead>
        <tbody>
          <tr v-for="l in paged.shown.value" :key="l.id">
            <td class="c-host" :data-label="t('List')">
              <strong>{{ l.name }}</strong>
              <div v-if="l.description" class="muted">{{ l.description }}</div>
              <div class="list-url">
                <button class="btn btn-sm" type="button" :title="t('Copy address')" @click="copyRow(l)">
                  <Icon :name="copiedId === l.id ? 'check' : 'copy'" :size="14" />{{ copiedId === l.id ? t('Copied!') : t('Copy') }}
                </button>
                <a class="btn btn-sm" :href="l.url" target="_blank" rel="noopener" :title="t('Open in a new tab')">
                  <Icon name="external" :size="14" />{{ t('Open') }}
                </a>
                <button class="btn btn-sm" type="button" @click="details = l">
                  <Icon name="info" :size="14" />{{ t('Details') }}
                </button>
              </div>
            </td>
            <td :data-label="t('Sources')">
              <div class="badges">
                <template v-for="(id, i) in chipIds(l)" :key="id">
                  <span class="chip" :class="{ off: !sourceById(id)?.enabled }"
                        :title="sourceById(id)?.enabled ? '' : t('This source is switched off')">{{ sourceById(id)?.name || '—' }}</span>
                  <span v-if="(i + 1) % 3 === 0 && i + 1 < chipIds(l).length" class="chip-break"></span>
                </template>
                <button v-if="l.source_ids.length > SHOW" type="button" class="chip more" @click="toggleChips(l)">
                  {{ expanded.has(l.id) ? t('Show less') : t('+{n} more', { n: l.source_ids.length - SHOW }) }}
                </button>
                <span v-if="l.include_local" class="chip mine">{{ t('my domains') }}</span>
                <span v-if="!l.source_ids.length && !l.include_local" class="muted">{{ t('none') }}</span>
              </div>
            </td>
            <td :data-label="t('Last refresh')">
              <template v-if="l.last_refresh">
                <span :title="fmt(l.last_refresh)">{{ ago(l.last_refresh) }}</span>
                <div v-if="l.added != null" class="delta"><span class="delta-add">+{{ num(l.added) }}</span> / <span class="delta-rem">−{{ num(l.removed) }}</span></div>
              </template>
              <span v-else class="muted">—</span>
            </td>
            <td :data-label="t('Domains')">{{ num(l.domains) }}</td>
            <td :data-label="t('Applies to')">
              <span v-if="!l.enabled" class="muted">{{ t('Not used') }}</span>
              <span v-else-if="auth.isGuest">{{ t('In use') }}</span>
              <span v-else-if="l.scope === 'global'">{{ t('All servers') }}</span>
              <span v-else-if="l.scope === 'server'">{{ serverName(l.server_id) }}</span>
              <span v-else class="zone-pills"><ZoneBadge v-for="id in l.zone_ids" :key="id" :id="id" :label="zoneName(id)" /></span>
            </td>
            <td class="row-actions">
              <button v-if="auth.isEditor" class="badge" :class="l.enabled ? 'synced' : 'offline'" style="cursor:pointer;border:none"
                      :title="l.enabled ? t('Stop using this list') : t('Use this list on all servers')" @click="toggle(l)">{{ l.enabled ? t('on') : t('off') }}</button>
              <button class="btn btn-sm" @click="open(l)">{{ auth.isEditor ? t('Edit') : t('View') }}</button>
            </td>
          </tr>
          <tr v-if="lists.length && !paged.filtered.value.length"><td colspan="6" class="empty">{{ t('Nothing matches “{query}”.', { query: paged.query.value }) }}</td></tr>
          <tr v-if="!lists.length && !loading"><td colspan="5" class="empty">
            {{ t('No {nouns} yet.', { nouns }) }} {{ sources.length ? t('Create one and choose which sources it is built from.') : t('Add a source on the Sources tab first, then create a list from it.') }}
          </td></tr>
        </tbody>
      </table>
    </div>
    <TablePager v-model:page="paged.page.value" :pages="paged.pages.value" :total="paged.filtered.value.length" :size="paged.size" />

    <div v-if="!auth.isGuest" class="card">
      <div class="card-header">
        <h2>{{ isAllow ? t('Domains I always allow') : t('Domains I always block') }}</h2>
        <span class="muted">{{ t('Added to every {noun} that includes “my domains”.', { noun }) }}</span>
      </div>
      <div class="card-body">
        <div v-if="localError" class="alert alert-error">{{ localError }}</div>
        <form v-if="auth.isEditor" class="flex" style="gap:8px;margin-bottom:14px;flex-wrap:wrap" @submit.prevent="addLocal">
          <input v-model="newDomain" placeholder="example.com" style="flex:1 1 220px" :aria-label="t('Domain')" />
          <input v-model="newNote" :placeholder="t('Note (optional)')" style="flex:1 1 220px" :aria-label="t('Note')" />
          <button class="btn btn-primary" type="submit">{{ t('Add') }}</button>
        </form>
        <table v-if="local.length">
          <thead><tr><th>{{ t('Domain') }}</th><th>{{ t('Note') }}</th><th></th></tr></thead>
          <tbody>
            <tr v-for="e in local" :key="e.id">
              <td class="mono">{{ e.domain }}</td><td class="muted">{{ e.note || '—' }}</td>
              <td class="row-actions"><button v-if="auth.isEditor" class="btn btn-sm btn-danger" @click="delLocal(e)">{{ t('Remove') }}</button></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="muted" style="margin:0">{{ t('Nothing added yet.') }}</p>
      </div>
    </div>
  </div>

  <Modal v-if="show" :title="editing ? editing.name : t('New {noun}', { noun })" @close="show = false">
    <div v-if="formError" class="alert alert-error">{{ formError }}</div>
    <div class="form-row"><label>{{ t('Name') }}</label><input v-model="form.name" :disabled="!auth.isEditor" /></div>
    <div class="form-row"><label>{{ t('Description') }}</label><input v-model="form.description" :placeholder="t('Optional')" :disabled="!auth.isEditor" /></div>
    <div class="form-row"><label>{{ t('Note') }}</label><textarea v-model="form.note" rows="3" maxlength="1000" :placeholder="t('Optional')" :disabled="!auth.isEditor"></textarea>
      <div class="hint">{{ t('Added to the top of the list file as a "Note:" line, wrapped to a readable width. Use a new line for a new paragraph.') }}</div></div>
    <div class="form-row"><label>{{ t('Important') }}</label><textarea v-model="form.important" rows="2" maxlength="1000" :placeholder="t('Optional')" :disabled="!auth.isEditor"></textarea></div>
    <div class="form-row"><label>{{ t('Warning') }}</label><textarea v-model="form.warning" rows="2" maxlength="1000" :placeholder="t('Optional')" :disabled="!auth.isEditor"></textarea></div>
    <div class="form-row"><label>{{ t('Caution') }}</label><textarea v-model="form.caution" rows="2" maxlength="1000" :placeholder="t('Optional')" :disabled="!auth.isEditor"></textarea>
      <div class="hint">{{ t('Like the note, each one is added to the file header only when it is filled in.') }}</div></div>
    <div class="form-row"><label>{{ editing ? t('Address name') : t('Address name (optional)') }}</label>
      <input v-model="form.slug" :placeholder="editing ? '' : t('made from the name')" class="mono" :disabled="!auth.isEditor" />
      <div class="hint">{{ t('The list is served at /lists/<this>.txt. Left empty, it is made from the name.') }}
        <template v-if="editing">{{ t('If you change it, servers get the new address on the next sync and the old address stops working.') }}</template>
        <template v-else>{{ t('Use the old name, for example fraude-all, to keep an address your servers already use.') }}</template></div></div>

    <div v-if="!auth.isGuest" class="form-row">
      <label>{{ t('Where it applies') }}</label>
      <div class="segmented" role="radiogroup" :aria-label="t('Where it applies')">
        <button v-for="o in [['off', t('Not used')], ['global', t('All servers')], ['zone', t('Zones')], ['server', t('One server')]]" :key="o[0]"
                type="button" role="radio" :aria-checked="form.where === o[0]" :class="{ on: form.where === o[0] }"
                :disabled="!auth.isEditor" @click="form.where = o[0]">{{ o[1] }}</button>
      </div>
    </div>
    <div class="form-row" v-if="form.where === 'zone'">
      <label>{{ t('Zones') }}</label>
      <ZonePicker v-model="form.zone_ids" :zones="zones" />
    </div>
    <div class="form-row" v-if="form.where === 'server'">
      <label>{{ t('Server') }}</label>
      <select v-model="form.server_id" :disabled="!auth.isEditor">
        <option :value="null" disabled>{{ t('Select a server…') }}</option>
        <option v-for="s in servers" :key="s.id" :value="s.id">{{ s.name }}</option>
      </select>
    </div>

    <div class="form-row checkbox-row">
      <input type="checkbox" id="show-login" v-model="form.show_on_login" :disabled="!auth.isEditor" />
      <label for="show-login" style="margin:0">{{ t('Show on the sign-in page, so anyone who can open this app can copy its address') }}</label>
    </div>

    <div class="form-row">
      <label>{{ t('Built from') }}</label>
      <input v-if="sourcesOfKind.length > 5" v-model="sourceQuery" type="search" :placeholder="t('Search sources')" style="margin-bottom:8px" />
      <div class="hint" style="margin:0 0 6px">{{ t('{n} selected', { n: form.source_ids.length }) }}<template v-if="sourceQuery.trim()"> · {{ t('showing {n} of {total}', { n: shownSources.length, total: sourcesOfKind.length }) }}</template></div>
      <div class="source-pick">
        <label v-for="s in shownSources" :key="s.id" class="zone-opt">
          <input type="checkbox" :checked="form.source_ids.includes(s.id)" :disabled="!auth.isEditor" @change="toggleSource(s.id)" />
          <span class="source-name">{{ s.name }}</span>
          <span class="muted">{{ s.enabled ? t('{n} domains', { n: num(s.domain_count) }) : t('off') }}</span>
        </label>
        <div v-if="sourcesOfKind.length && !shownSources.length" class="hint" style="padding:6px">{{ t('No source matches.') }}</div>
        <div v-if="!sourcesOfKind.length" class="hint" style="padding:6px">{{ t('No {noun} sources yet. Add one on the Sources tab.', { noun }) }}</div>
      </div>
    </div>
    <div class="form-row checkbox-row">
      <input type="checkbox" id="l-local" v-model="form.include_local" :disabled="!auth.isEditor" />
      <label for="l-local" style="margin:0">{{ t('Include my own domains') }}</label>
    </div>

    <p v-if="!editing" class="hint" style="margin-top:0">{{ t('The address servers fetch appears in the list as soon as you save.') }}</p>
    <div v-if="editing" class="form-row">
      <label>{{ t('Address servers fetch') }}</label>
      <div class="flex" style="gap:8px">
        <input :value="editing.url" readonly class="mono" style="flex:1;font-size:12px" @focus="$event.target.select()" />
        <button class="btn btn-sm" type="button" @click="copyUrl(editing.url)">{{ copied ? t('Copied') : t('Copy') }}</button>
      </div>
      <div class="hint">{{ t('Anyone who can reach this app can read the list. It contains domains only.') }}</div>
    </div>
    <template #footer>
      <button v-if="editing && auth.isEditor" class="btn btn-danger" style="margin-right:auto" @click="remove(editing)">{{ t('Delete') }}</button>
      <button class="btn" @click="show = false">{{ auth.isEditor ? t('Cancel') : t('Close') }}</button>
      <button v-if="auth.isEditor" class="btn btn-primary" :disabled="saving" @click="save">{{ saving ? t('Saving…') : t('Save') }}</button>
    </template>
  </Modal>

  <Modal v-if="details" :title="details.name" @close="details = null">
    <div class="form-row"><label>{{ t('Description') }}</label><div>{{ details.description || '—' }}</div></div>
    <div v-for="f in ['note', 'important', 'warning', 'caution']" :key="f">
      <div v-if="details[f]" class="form-row"><label>{{ t(f.charAt(0).toUpperCase() + f.slice(1)) }}</label><div style="white-space:pre-line">{{ details[f] }}</div></div>
    </div>
    <div class="form-row"><label>{{ t('Rules') }}</label><div>{{ num(details.domains) }}</div></div>
    <div class="form-row"><label>{{ t('Feed URL') }}</label><div class="mono" style="overflow-wrap:anywhere">{{ details.url }}</div></div>
    <template #footer>
      <button class="btn btn-sm" type="button" @click="copyRow(details)">
        <Icon :name="copiedId === details.id ? 'check' : 'copy'" :size="14" />{{ copiedId === details.id ? t('Copied!') : t('Copy') }}
      </button>
      <button class="btn btn-primary" @click="details = null">{{ t('Close') }}</button>
    </template>
  </Modal>
</template>
