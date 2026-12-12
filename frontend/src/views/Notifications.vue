<script setup>
// System → Notifications: the channels that receive alerts (email or webhooks), each with the events it wants.
import { onMounted, ref } from 'vue'
import api from '../api'
import { useAuth } from '../stores/auth'
import { t, localeTag } from '../i18n'
import Modal from '../components/Modal.vue'
import Icon from '../components/Icon.vue'

const auth = useAuth()
// ---- channels ----
const ov = ref({ channels: [], admin_emails: [], event_labels: {}, event_groups: [], change_percent: 10, log: [] })
const chMsg = ref('')
const chError = ref('')
const busy = ref(false)
const pct = ref(10)
async function loadChannels() {
  try { take((await api.get('/notifications/channels')).data) } catch (e) { chError.value = e.response?.data?.detail || t('Could not load the channels') }
}
onMounted(loadChannels)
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
  const mail = { host: '', port: 587, security: 'starttls', username: '', password: '', from_address: '', from_name: 'AdGuard Admin', link_base: '', account_mail: !ov.value.channels.some((x) => x.account_mail) }
  hasPassword.value = !!(c && c.has_password)
  form.value = c
    ? { id: c.id, name: c.name, kind: c.kind, enabled: c.enabled, recipients: c.recipients, urls: c.urls, events: { ...c.events },
        host: c.host, port: c.port, security: c.security, username: c.username, password: '', from_address: c.from_address, from_name: c.from_name, link_base: c.link_base, account_mail: c.account_mail }
    : { name: '', kind: 'email', enabled: true, recipients: '', urls: '', events: defaultEvents(), ...mail }
}
const hasPassword = ref(false)
function onSecurity() { form.value.port = { starttls: 587, ssl: 465, none: 25 }[form.value.security] || form.value.port }
const payload = () => ({ ...form.value, port: Number(form.value.port), password: form.value.password ? form.value.password : null })
const closeChannel = () => { editing.value = null }
const eventCount = (c) => Object.values(c.events).filter(Boolean).length
function setGroup(g, on) { g.events.forEach((k) => { form.value.events[k] = on }) }
async function saveChannel() {
  formError.value = ''; busy.value = true
  try {
    const r = editing.value.id ? await api.put(`/notifications/channels/${editing.value.id}`, payload()) : await api.post('/notifications/channels', payload())
    take(r.data); closeChannel(); chMsg.value = t('Channel saved'); auth.loadConfig()
  } catch (e) { formError.value = e.response?.data?.detail || t('Save failed'); tab.value = 'channel' } finally { busy.value = false }
}
async function testForm() {
  formError.value = ''; formMsg.value = ''; busy.value = true
  try { await api.post('/notifications/channels/test', payload()); formMsg.value = t('Test message sent') }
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
          <button class="state-pill" :class="c.enabled ? 'is-on' : 'is-off'" :title="t('Switch on or off')" @click="toggle(c)">{{ c.enabled ? t('ON') : t('OFF') }}</button>
        </div>
        <div class="muted channel-sum">
          <template v-if="c.kind === 'email'">{{ c.recipients ? t('Email: {to}', { to: c.recipients }) : t('Email: every administrator with an address') }}</template>
          <template v-else>{{ t('Webhook: {n} URL(s)', { n: c.url_count }) }}</template>
        </div>
        <div v-if="c.kind === 'email'" class="muted channel-sum">{{ t('Server: {host}', { host: c.host }) }}<span v-if="c.account_mail" class="badge" style="margin-left:8px">{{ t('account emails') }}</span></div>
        <div class="muted channel-sum">{{ t('{n} of {total} events', { n: eventCount(c), total: Object.keys(c.events).length }) }}</div>
        <div class="channel-actions">
          <button class="btn btn-sm" :disabled="busy" @click="testSaved(c)">{{ t('Test') }}</button>
          <button class="btn btn-sm" @click="openChannel(c)">{{ t('Edit') }}</button>
          <button class="btn btn-sm btn-danger" @click="removeChannel(c)">{{ t('Delete') }}</button>
        </div>
      </div>
    </div>
    <div v-else class="card"><p class="muted" style="margin:0;padding:18px 20px">{{ t('No channels yet. Add one to get alerts when a backend stops answering, a list source fails, a backup fails and more. To let people sign up and reset their password by email, add an email channel and tick the account emails option.') }}</p></div>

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
        <div class="form-grid2">
          <div class="form-row"><label for="c-host">{{ t('Mail server (SMTP host)') }}</label><input id="c-host" v-model="form.host" placeholder="smtp.example.com" autocomplete="off" /></div>
          <div class="form-row"><label for="c-port">{{ t('Port') }}</label><input id="c-port" v-model="form.port" type="number" min="1" max="65535" /></div>
        </div>
        <div class="form-row"><label for="c-sec">{{ t('Connection') }}</label>
          <select id="c-sec" v-model="form.security" @change="onSecurity">
            <option value="starttls">STARTTLS (587)</option><option value="ssl">SSL/TLS (465)</option><option value="none">{{ t('None, plain (25)') }}</option>
          </select>
          <div class="hint">{{ t('Certificates are always checked.') }}</div></div>
        <div class="form-grid2">
          <div class="form-row"><label for="c-user">{{ t('Username') }}</label><input id="c-user" v-model="form.username" autocomplete="off" placeholder="user@example.com" /></div>
          <div class="form-row"><label for="c-pw">{{ t('Password') }}</label>
            <input id="c-pw" v-model="form.password" type="password" autocomplete="new-password" :placeholder="hasPassword ? t('Saved. Type to replace it.') : t('App password or token')" /></div>
        </div>
        <div class="form-grid2">
          <div class="form-row"><label for="c-from">{{ t('From address') }}</label><input id="c-from" v-model="form.from_address" type="email" placeholder="alerts@example.com" /></div>
          <div class="form-row"><label for="c-fname">{{ t('From name') }}</label><input id="c-fname" v-model="form.from_name" maxlength="60" /></div>
        </div>
        <div class="form-row"><label for="c-to">{{ t('Recipients (comma-separated)') }}</label>
          <textarea id="c-to" v-model="form.recipients" rows="2" placeholder="admin@example.com, ops@example.com"></textarea>
          <div class="hint">{{ t('Leave empty to use every active administrator with an email address.') }}</div></div>
        <div class="form-row"><label for="c-link">{{ t('Address used in email links') }}</label><input id="c-link" v-model="form.link_base" placeholder="https://aa.example.com" />
          <div class="hint">{{ t('Where the buttons in emails point to. Leave empty to use the address set when the app was installed.') }}</div></div>
        <label class="alert-switch"><input type="checkbox" v-model="form.account_mail" /> {{ t('Also send account emails through this server (sign-up links and password resets)') }}</label>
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
