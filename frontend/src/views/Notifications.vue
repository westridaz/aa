<script setup>
// System → Notifications: channels that receive alerts (email or webhooks), and the outgoing mail server.
import { onMounted, ref } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import { t, localeTag } from '../i18n'
import Modal from '../components/Modal.vue'
import Icon from '../components/Icon.vue'

const auth = useAuth()
const f = ref({ host: '', port: 587, security: 'starttls', username: '', password: '', from_address: '', from_name: 'AdGuard Admin', link_base: '' })
const hasPassword = ref(false)
const configured = ref(false)
const loading = ref(true)
const saving = ref(false)
const msg = ref('')
const error = ref('')

async function load() {
  try {
    const d = (await api.get('/notifications/mail')).data
    f.value = { host: d.host, port: d.port, security: d.security, username: d.username, password: '', from_address: d.from_address, from_name: d.from_name, link_base: d.link_base }
    hasPassword.value = d.has_password; configured.value = d.configured
  } catch (e) { error.value = e.response?.data?.detail || t('Could not load the mail settings') } finally { loading.value = false }
}
onMounted(() => { load(); loadChannels() })

function onSecurity() { f.value.port = { starttls: 587, ssl: 465, none: 25 }[f.value.security] || f.value.port }

async function save() {
  error.value = ''; msg.value = ''; saving.value = true
  try {
    const body = { ...f.value, port: Number(f.value.port) }
    if (!body.password) body.password = null          // empty keeps the saved password
    const d = (await api.put('/notifications/mail', body)).data
    hasPassword.value = d.has_password; configured.value = d.configured; f.value.password = ''
    await auth.loadConfig()
    msg.value = t('Mail settings saved')
  } catch (e) { error.value = e.response?.data?.detail || t('Save failed') } finally { saving.value = false }
}

// ---- channels ----
const ov = ref({ channels: [], mail_ready: false, admin_emails: [], event_labels: {}, event_groups: [], change_percent: 10, log: [] })
const chMsg = ref('')
const chError = ref('')
const busy = ref(false)
const pct = ref(10)
async function loadChannels() {
  try { take((await api.get('/notifications/channels')).data) } catch (e) { chError.value = e.response?.data?.detail || t('Could not load the channels') }
}
function take(d) { ov.value = d; pct.value = d.change_percent }
const utcMs = (d) => new Date(d.endsWith('Z') || d.includes('+') ? d : d + 'Z')
const when = (d) => utcMs(d).toLocaleString(localeTag(), { dateStyle: 'short', timeStyle: 'short' })

const editing = ref(null)          // the channel object being edited, or {} for a new one
const tab = ref('channel')
const form = ref({})
const formError = ref('')
const formMsg = ref('')
const allEvents = () => Object.keys(ov.value.event_labels)
const defaultEvents = () => Object.fromEntries(allEvents().map((k) => [k, k !== 'backup_done']))
function openChannel(c) {
  editing.value = c || {}
  tab.value = 'channel'; formError.value = ''; formMsg.value = ''
  form.value = c
    ? { name: c.name, kind: c.kind, enabled: c.enabled, recipients: c.recipients, urls: c.urls, events: { ...c.events } }
    : { name: '', kind: ov.value.mail_ready ? 'email' : 'webhook', enabled: true, recipients: '', urls: '', events: defaultEvents() }
}
const closeChannel = () => { editing.value = null }
const eventCount = (c) => Object.values(c.events).filter(Boolean).length
function setGroup(g, on) { g.events.forEach((k) => { form.value.events[k] = on }) }
async function saveChannel() {
  formError.value = ''; busy.value = true
  try {
    const r = editing.value.id ? await api.put(`/notifications/channels/${editing.value.id}`, form.value) : await api.post('/notifications/channels', form.value)
    take(r.data); closeChannel(); chMsg.value = t('Channel saved')
  } catch (e) { formError.value = e.response?.data?.detail || t('Save failed'); tab.value = 'channel' } finally { busy.value = false }
}
async function testForm() {
  formError.value = ''; formMsg.value = ''; busy.value = true
  try { await api.post('/notifications/channels/test', form.value); formMsg.value = t('Test message sent') }
  catch (e) { formError.value = e.response?.data?.detail || t('Could not send') } finally { busy.value = false }
}
async function testSaved(c) {
  chError.value = ''; chMsg.value = ''; busy.value = true
  try { await api.post(`/notifications/channels/${c.id}/test`); chMsg.value = t('Test message sent to “{name}”', { name: c.name }) }
  catch (e) { chError.value = e.response?.data?.detail || t('Could not send') } finally { busy.value = false }
}
async function removeChannel(c) {
  if (!confirm(t('Delete the channel "{name}"?', { name: c.name }))) return
  chError.value = ''; chMsg.value = ''
  try { take((await api.delete(`/notifications/channels/${c.id}`)).data) } catch (e) { chError.value = e.response?.data?.detail || t('Something went wrong') }
}
async function toggle(c) {
  chError.value = ''; chMsg.value = ''
  try { take((await api.put(`/notifications/channels/${c.id}`, { ...c, enabled: !c.enabled })).data) } catch (e) { chError.value = e.response?.data?.detail || t('Something went wrong') }
}
async function saveThreshold() {
  chError.value = ''; chMsg.value = ''
  try { take((await api.put('/notifications/alert-settings', { change_percent: Number(pct.value) })).data); chMsg.value = t('Saved') } catch (e) { chError.value = e.response?.data?.detail || t('Save failed') }
}

const to = ref(auth.user?.email || '')
const testing = ref(false)
const testMsg = ref('')
const testError = ref('')
async function sendTest() {
  testMsg.value = ''; testError.value = ''; testing.value = true
  try { await api.post('/notifications/test', { to: to.value }); testMsg.value = t('Test email sent to {to}', { to: to.value }) }
  catch (e) { testError.value = e.response?.data?.detail || t('Could not send') } finally { testing.value = false }
}
</script>

<template>
  <div class="topbar"><h1>{{ t('Notifications') }}</h1></div>
  <div class="content notif-page">
    <div class="card channels-intro">
      <div class="channels-intro-text">
        <h2><Icon name="bell" :size="18" /> {{ t('Notification channels') }}</h2>
        <p class="muted">{{ t('Choose where alerts go: an email list, or webhooks for Discord, Slack, Telegram, ntfy, Gotify and more. Each channel picks the events it wants. A problem is sent once, with another message when it is fixed, and short blips are ignored.') }}</p>
      </div>
      <button class="btn btn-primary" @click="openChannel(null)">{{ t('Add channel') }}</button>
    </div>
    <div v-if="chError" class="alert alert-error">{{ chError }}</div>
    <div v-if="chMsg" class="alert alert-success">{{ chMsg }}</div>

    <div v-if="ov.channels.length" class="channel-grid">
      <div v-for="c in ov.channels" :key="c.id" class="card channel-card" :class="{ 'is-off': !c.enabled }">
        <div class="channel-top">
          <strong>{{ c.name }}</strong>
          <button class="chip" :class="c.enabled ? 'chip-on' : 'chip-off'" :title="t('Switch on or off')" @click="toggle(c)">{{ c.enabled ? t('ON') : t('OFF') }}</button>
        </div>
        <div class="muted channel-sum">
          <template v-if="c.kind === 'email'">{{ c.recipients ? t('Email: {to}', { to: c.recipients }) : t('Email: every administrator with an address') }}</template>
          <template v-else>{{ t('Webhook: {n} URL(s)', { n: c.url_count }) }}</template>
        </div>
        <div class="muted channel-sum">{{ t('{n} of {total} events', { n: eventCount(c), total: Object.keys(c.events).length }) }}</div>
        <div class="channel-actions">
          <button class="btn btn-sm" :disabled="busy" @click="testSaved(c)">{{ t('Test') }}</button>
          <button class="btn btn-sm" @click="openChannel(c)">{{ t('Edit') }}</button>
          <button class="btn btn-sm btn-danger" @click="removeChannel(c)">{{ t('Delete') }}</button>
        </div>
      </div>
    </div>
    <div v-else class="card"><p class="muted" style="margin:0;padding:18px 20px">{{ t('No channels yet. Add one to get alerts when a backend stops answering, a list source fails, a backup fails and more.') }}</p></div>

    <div class="notif-two">
      <div class="card">
        <div class="card-header"><h2>{{ t('Alert settings') }}</h2></div>
        <form class="card-body" @submit.prevent="saveThreshold">
          <div class="form-row"><label for="al-pct">{{ t('A list change counts as big from (%)') }}</label>
            <input id="al-pct" v-model="pct" type="number" min="1" max="100" style="max-width:120px" /></div>
          <button class="btn btn-primary" type="submit">{{ t('Save') }}</button>
        </form>
      </div>
      <div class="card">
        <div class="card-header"><h2>{{ t('Recently sent') }}</h2></div>
        <div class="card-body">
          <p v-if="!ov.log.length" class="muted" style="margin:0">{{ t('Nothing sent yet.') }}</p>
          <div v-for="(l, i) in ov.log" :key="i" class="alert-log-row"><span class="dot" :class="l.level"></span><span class="muted">{{ when(l.at) }}</span><span>{{ l.text }}</span></div>
        </div>
      </div>
    </div>

    <h2 class="notif-sub">{{ t('Mail server') }}</h2>
    <div class="profile-wrap" style="padding:0">
    <div class="card">
      <div class="card-header"><h2>{{ t('Outgoing mail') }}</h2></div>
      <form class="card-body" @submit.prevent="save">
        <p class="muted" style="margin-top:0">{{ t('Used for account activation links, password resets and email channels. Certificates are always checked.') }}</p>
        <div v-if="error" class="alert alert-error">{{ error }}</div>
        <div v-if="msg" class="alert alert-success">{{ msg }}</div>
        <div class="form-row"><label for="m-host">{{ t('Mail server') }}</label><input id="m-host" v-model="f.host" placeholder="smtp.example.com" autocomplete="off" /></div>
        <div class="form-row"><label for="m-sec">{{ t('Connection') }}</label>
          <select id="m-sec" v-model="f.security" @change="onSecurity">
            <option value="starttls">STARTTLS (587)</option><option value="ssl">SSL/TLS (465)</option><option value="none">{{ t('None, plain (25)') }}</option>
          </select></div>
        <div class="form-row"><label for="m-port">{{ t('Port') }}</label><input id="m-port" v-model="f.port" type="number" min="1" max="65535" /></div>
        <div class="form-row"><label for="m-user">{{ t('Username') }}</label><input id="m-user" v-model="f.username" autocomplete="off" /></div>
        <div class="form-row"><label for="m-pw">{{ t('Password') }}</label>
          <input id="m-pw" v-model="f.password" type="password" autocomplete="new-password" :placeholder="hasPassword ? t('Saved. Type to replace it.') : ''" /></div>
        <div class="form-row"><label for="m-from">{{ t('From address') }}</label><input id="m-from" v-model="f.from_address" type="email" placeholder="adguard@example.com" /></div>
        <div class="form-row"><label for="m-name">{{ t('From name') }}</label><input id="m-name" v-model="f.from_name" maxlength="60" /></div>
        <div class="form-row"><label for="m-link">{{ t('Address used in email links') }}</label><input id="m-link" v-model="f.link_base" placeholder="https://aa.example.com" />
          <div class="hint">{{ t('Where the buttons in emails point to. Leave empty to use the address set when the app was installed.') }}</div></div>
        <button class="btn btn-primary" type="submit" :disabled="saving">{{ saving ? t('Saving…') : t('Save') }}</button>
      </form>
    </div>

    <div class="profile-col">
      <div class="card">
        <div class="card-header"><h2>{{ t('Send a test email') }}</h2></div>
        <form class="card-body" @submit.prevent="sendTest">
          <div v-if="testError" class="alert alert-error">{{ testError }}</div>
          <div v-if="testMsg" class="alert alert-success">{{ testMsg }}</div>
          <p v-if="!configured" class="muted" style="margin-top:0">{{ t('Save the settings first.') }}</p>
          <div class="form-row"><label for="t-to">{{ t('Send to') }}</label><input id="t-to" v-model="to" type="email" required /></div>
          <button class="btn" type="submit" :disabled="testing || !configured || !to">{{ testing ? t('Sending…') : t('Send test email') }}</button>
        </form>
      </div>
    </div>
    </div>
  </div>

  <Modal v-if="editing" :title="editing.id ? t('Edit channel') : t('Add notification channel')" @close="closeChannel">
    <div class="seg-tabs">
      <button type="button" :class="{ active: tab === 'channel' }" @click="tab = 'channel'">{{ t('Channel') }}</button>
      <button type="button" :class="{ active: tab === 'events' }" @click="tab = 'events'">{{ t('Events') }}</button>
    </div>
    <div v-if="formError" class="alert alert-error">{{ formError }}</div>
    <div v-if="formMsg" class="alert alert-success">{{ formMsg }}</div>

    <template v-if="tab === 'channel'">
      <div class="form-row"><label for="c-name">{{ t('Name') }}</label><input id="c-name" v-model="form.name" maxlength="60" :placeholder="t('My notification channel')" /></div>
      <div class="form-row"><label for="c-kind">{{ t('Type') }}</label>
        <select id="c-kind" v-model="form.kind"><option value="email">{{ t('Email') }}</option><option value="webhook">{{ t('Webhooks') }}</option></select></div>
      <label class="alert-switch"><input type="checkbox" v-model="form.enabled" /> {{ t('Enabled') }}</label>

      <template v-if="form.kind === 'email'">
        <div v-if="!ov.mail_ready" class="alert alert-info">{{ t('Set up the mail server below first.') }}</div>
        <div class="form-row"><label for="c-to">{{ t('Recipients (comma-separated)') }}</label>
          <textarea id="c-to" v-model="form.recipients" rows="2" placeholder="admin@example.com, ops@example.com"></textarea>
          <div class="hint">{{ t('Leave empty to use every active administrator with an email address.') }}</div></div>
      </template>
      <template v-else>
        <div class="form-row"><label for="c-urls">{{ t('Webhook URLs (one per line)') }}</label>
          <textarea id="c-urls" v-model="form.urls" rows="6" spellcheck="false" placeholder="discord://webhook_id/webhook_token&#10;ntfy://my-topic&#10;gotify://hostname/app-token"></textarea>
          <div class="hint">{{ t('Examples: discord://id/token, slack://a/b/c, tgram://bot_token/chat_id, ntfy://topic, ntfys://host/topic, gotify://host/token, pover://user@token, mmost://host/token, json://host/path (plain JSON). Any other service works through an Apprise server: apprise://host/key.') }}</div>
          <div class="hint">{{ t('The URLs contain access tokens, so they are stored encrypted and only administrators can see them.') }}</div></div>
      </template>
    </template>

    <template v-else>
      <p class="muted" style="margin-top:0">{{ t('Pick what this channel is told about.') }}</p>
      <div v-for="g in ov.event_groups" :key="g.title" class="event-group">
        <div class="event-group-head"><strong>{{ t(g.title) }}</strong>
          <span><a href="#" @click.prevent="setGroup(g, true)">{{ t('all') }}</a> · <a href="#" @click.prevent="setGroup(g, false)">{{ t('none') }}</a></span></div>
        <label v-for="k in g.events" :key="k" class="event-row"><input type="checkbox" v-model="form.events[k]" /> {{ t(ov.event_labels[k]) }}</label>
      </div>
    </template>

    <template #footer>
      <button class="btn" type="button" :disabled="busy" @click="testForm">{{ t('Test') }}</button>
      <span style="flex:1"></span>
      <button class="btn" type="button" @click="closeChannel">{{ t('Cancel') }}</button>
      <button class="btn btn-primary" type="button" :disabled="busy" @click="saveChannel">{{ editing.id ? t('Save') : t('Add') }}</button>
    </template>
  </Modal>
</template>
