<script setup>
// R6.3 C7: updating, releasing and uninstalling the Unbound that AdGuard Admin installed. Every action is previewed first and approved against the
// preview's hash. Nothing here runs by itself: no scheduled update, no general upgrade, no change to the host's own update policy. Whether a package
// can be rolled back is shown exactly as the host found out, and is never promised.
import { ref, computed, onMounted, onBeforeUnmount } from 'vue'
import { useUnboundLife } from '../utils/useUnboundLife'
import { useAuth } from '../stores/auth'
import { fmtDateTime } from '../format'
import { t } from '../i18n'
import { LIFE_KINDS, LIFE_ENDING, LIFE_CONFIRM, lifeOutcome, lifePackageRows, lifeRefusals, lifeCanApprove } from '../utils/unbound'

const props = defineProps({ serverId: { type: [Number, String], required: true } })
const emit = defineEmits(['changed'])
const auth = useAuth()
const { view, error, busy, loaded, load, poll, refresh, check, preview, cancelPreview, withdraw, resume, apply } = useUnboundLife(props.serverId)
const isAdmin = computed(() => auth.can('servers'))
const typed = ref('')
const refreshIndex = ref(false)
const pv = computed(() => view.value?.preview?.response || null)
const rows = computed(() => lifePackageRows(pv.value))
const refusals = computed(() => lifeRefusals(pv.value))
const open = computed(() => view.value?.open_operation || null)
const facts = computed(() => view.value?.facts || null)
const canApprove = computed(() => isAdmin.value && !busy.value && !open.value && lifeCanApprove(pv.value, typed.value))
const kindLabel = (k) => (LIFE_KINDS.find(([x]) => x === k) || [k, k])[1]
let timer = null
onMounted(async () => { await load(); if (isAdmin.value && view.value?.available && !view.value.facts) await refresh(); timer = setInterval(() => { if (open.value) poll(open.value.id) }, 4000) })
onBeforeUnmount(() => clearInterval(timer))
const doCheck = async () => { await check(refreshIndex.value) }
const doApply = async () => { await apply(pv.value.hash, pv.value.kind === 'uninstall' ? typed.value : undefined); typed.value = ''; emit('changed') }
defineExpose({ reload: load })
</script>

<template>
  <section class="life" data-testid="life-root" :aria-label="t('Unbound updates and removal')">
    <div class="life-card">
      <h3>{{ t('Updates, release and removal') }}</h3>
      <p class="hint">{{ t('Every action here is shown to you first and runs only after you approve exactly that preview. Nothing runs by itself: there is no scheduled update, no general system upgrade, and this page never changes the update settings of the host.') }}</p>
      <div v-if="error" class="life-alert bad" role="alert" data-testid="life-error">{{ error }}</div>
      <div v-if="loaded && view && !view.available" class="life-alert info" data-testid="life-refused">{{ t(view.refusal_text || '') }}</div>

      <template v-if="view && view.available">
        <div class="life-block" data-testid="life-packages">
          <div class="life-bar">
            <strong>{{ t('Installed Unbound packages') }}</strong>
            <label class="life-check"><input v-model="refreshIndex" type="checkbox" data-testid="life-refresh-index" :disabled="busy || !isAdmin" /> {{ t('Refresh the package list first') }}</label>
            <button class="btn btn-sm" type="button" data-testid="life-check" :disabled="busy || !isAdmin" @click="doCheck">{{ t('Check for updates') }}</button>
          </div>
          <p v-if="view.check" class="hint" data-testid="life-check-note">{{ view.check.note }}</p>
          <p v-if="!facts" class="hint" data-testid="life-no-facts">{{ t('The package state of this host has not been read yet.') }}</p>
          <table v-if="facts && (facts.packages || []).length" class="life-table">
            <thead><tr><th>{{ t('Package') }}</th><th>{{ t('Installed') }}</th><th>{{ t('Offered') }}</th><th></th></tr></thead>
            <tbody>
              <tr v-for="p in (facts.packages || [])" :key="p.name" :data-testid="`life-pkg-${p.name}`">
                <td class="mono">{{ p.name }}</td><td class="mono">{{ p.installed }}</td><td class="mono">{{ p.candidate }}</td>
                <td>
                  <span v-if="p.held" class="pill warn">{{ t('On hold') }}</span>
                  <span v-else-if="p.installed !== p.candidate" :class="['pill', p.security ? 'bad' : 'neutral']">{{ p.security ? t('Security update') : t('Update available') }}</span>
                  <span v-else class="pill ok">{{ t('Up to date') }}</span>
                </td>
              </tr>
            </tbody>
          </table>
          <div v-if="facts" class="life-policy hint" data-testid="life-policy">
            <div v-if="facts.policy.unattended_upgrades_installed">{{ t('unattended-upgrades is installed on this host. AdGuard Admin neither enables nor disables it; it can still upgrade Unbound by the host\'s own policy.') }}</div>
            <div v-else>{{ t('unattended-upgrades is not installed on this host.') }}</div>
            <div v-if="(facts.policy.held || []).length">{{ t('Packages on hold on this host (never changed here):') }} <span class="mono">{{ (facts.policy.held || []).join(', ') }}</span></div>
          </div>
        </div>

        <div v-if="open" class="life-alert warn" data-testid="life-open">
          {{ t('Running') }}: {{ t(kindLabel(open.kind)) }} — <span class="mono">{{ open.phase }}</span>. {{ t('The outcome is read from the host; this page updates by itself.') }}
        </div>

        <div v-if="isAdmin && !open" class="life-bar" data-testid="life-actions">
          <button v-for="[k, label] in LIFE_KINDS" :key="k" class="btn btn-sm" type="button" :data-testid="`life-preview-${k}`" :disabled="busy" @click="preview(k); typed = ''">{{ t(label) }}…</button>
        </div>

        <div v-if="view.withdrawal_requested && !view.withdrawn" class="life-alert warn" data-testid="life-withdrawal-unconfirmed">
          {{ t('Turning the managed Unbound off was requested, but the agent has not confirmed it. AdGuard Admin no longer sends the managed settings; nothing can be ended until the agent confirms.') }}
          <button class="btn btn-sm" type="button" data-testid="life-withdraw-retry" :disabled="busy || !isAdmin || !!open" @click="withdraw">{{ t('Ask the agent again') }}</button>
          <button class="btn btn-sm" type="button" data-testid="life-resume-unconfirmed" :disabled="busy || !isAdmin || !!open" @click="resume">{{ t('Turn it on again') }}</button>
        </div>
        <div v-if="view.withdrawn" class="life-alert info" data-testid="life-withdrawn">
          {{ t('The managed Unbound is turned off in the desired state. Nothing was removed; Unbound is still running.') }}
          <button class="btn btn-sm" type="button" data-testid="life-resume" :disabled="busy || !isAdmin || !!open" @click="resume">{{ t('Turn it on again') }}</button>
        </div>

        <div v-if="pv" class="life-preview" data-testid="life-preview">
          <h4>{{ t(kindLabel(pv.kind)) }}</h4>
          <ul v-if="refusals.length" class="life-refusals" data-testid="life-refusals"><li v-for="r in refusals" :key="r">{{ r }}</li></ul>
          <ol class="life-steps" data-testid="life-steps"><li v-for="s in (pv.steps || [])" :key="s">{{ s }}</li></ol>
          <table v-if="rows.length" class="life-table" data-testid="life-plan">
            <thead><tr><th>{{ t('Package') }}</th><th>{{ t('From') }}</th><th>{{ t('To') }}</th><th>{{ t('Going back') }}</th></tr></thead>
            <tbody>
              <tr v-for="r in rows" :key="r.name" :data-testid="`life-plan-${r.name}`">
                <td class="mono">{{ r.name }}</td><td class="mono">{{ r.from }}</td><td class="mono">{{ r.to }}</td>
                <td><span :class="['pill', r.rollbackOk ? 'ok' : 'warn']" :title="r.detail">{{ t(r.rollback) }}</span></td>
              </tr>
            </tbody>
          </table>
          <p v-if="pv.package_rollback" class="hint" data-testid="life-package-rollback">{{ pv.package_rollback }}</p>
          <p v-if="pv.config_rollback" class="hint">{{ pv.config_rollback }}</p>
          <p v-if="pv.remove && pv.remove.length" data-testid="life-remove">{{ t('Packages that would be removed:') }} <span class="mono">{{ pv.remove.join(', ') }}</span></p>
          <ul v-if="(pv.warnings || []).length" class="life-warnings" data-testid="life-warnings"><li v-for="w in (pv.warnings || [])" :key="w">{{ w }}</li></ul>

          <div v-if="isAdmin && LIFE_ENDING.includes(pv.kind) && !view.withdrawn" class="life-alert info" data-testid="life-needs-withdraw">
            {{ t('Before this can run, turn the managed Unbound off in the desired state. That removes nothing; it only stops AdGuard Admin from installing it again.') }}
            <button class="btn btn-sm" type="button" data-testid="life-withdraw" :disabled="busy || (view.blockers || []).length > 0" @click="withdraw().then(() => preview(pv.kind))">{{ t('Turn it off in the desired state') }}</button>
          </div>
          <ul v-if="(view.blockers || []).length" class="life-refusals" data-testid="life-blockers"><li v-for="b in view.blockers" :key="b">{{ b }}</li></ul>

          <label v-if="pv.kind === 'uninstall'" class="life-confirm">{{ t('Type the phrase to confirm:') }} <span class="mono">{{ LIFE_CONFIRM }}</span>
            <input v-model="typed" data-testid="life-confirm" autocomplete="off" spellcheck="false" :disabled="busy" />
          </label>
          <div class="life-bar">
            <button class="btn btn-sm primary" type="button" data-testid="life-approve" :disabled="!canApprove" @click="doApply">{{ t('Approve and run') }}</button>
            <button class="btn btn-sm" type="button" data-testid="life-cancel" :disabled="busy" @click="cancelPreview">{{ t('Discard preview') }}</button>
          </div>
        </div>

        <div v-if="view.operations.length" class="life-block" data-testid="life-history">
          <strong>{{ t('Recent actions') }}</strong>
          <ul class="life-ops">
            <li v-for="o in view.operations" :key="o.id" :data-testid="`life-op-${o.id}`" :data-outcome="o.outcome">
              <span :class="['pill', lifeOutcome(o)[1]]">{{ t(lifeOutcome(o)[0]) }}</span>
              {{ t(kindLabel(o.kind)) }} · {{ fmtDateTime(o.approved_at) }} · {{ o.approved_by }}
              <div v-if="o.detail" class="hint" data-testid="life-op-detail">{{ o.detail }}</div>
              <div v-if="o.rollback" class="hint" data-testid="life-op-rollback">{{ o.rollback.detail }}</div>
              <div v-if="o.late_start_possible" class="hint" data-testid="life-op-late">{{ t('A late start cannot be excluded: check the installed package versions on the host.') }}</div>
              <div v-if="o.record_problem" class="hint" data-testid="life-op-record">{{ o.record_problem }}</div>
              <div v-if="o.inventory && (o.inventory.unexpected || []).length" class="life-alert warn" data-testid="life-op-unexpected">{{ t('Package changes nobody approved:') }} <span class="mono">{{ o.inventory.unexpected.map((c) => c.name).join(', ') }}</span></div>
            </li>
          </ul>
        </div>
      </template>
    </div>
  </section>
</template>

<style scoped>
.life { min-width: 0; overflow-wrap: anywhere; }
.life-card { border: 1px solid var(--border); border-radius: var(--radius); padding: 12px 16px; display: flex; flex-direction: column; gap: 8px; }
.life-card h3 { font-size: 14px; margin: 0 0 4px; }
.life-card h4 { font-size: 13.5px; margin: 0; }
.life-alert { border-radius: var(--radius); padding: 8px 12px; font-size: 13.5px; border: 1px solid var(--border); background: var(--hover); margin: 0; }
.life-alert.bad { background: var(--red-light); color: var(--red); }
.life-bar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.life-check { display: flex; gap: 4px; align-items: center; font-size: 13px; }
.life-table { width: 100%; font-size: 13.5px; border-collapse: collapse; }
.life-table th, .life-table td { text-align: left; padding: 3px 8px 3px 0; vertical-align: baseline; }
.life-preview { border: 1px solid var(--border); border-radius: var(--radius); padding: 10px 14px; display: flex; flex-direction: column; gap: 8px; }
.life-refusals { color: var(--red); margin: 0; padding-left: 18px; font-size: 13.5px; }
.life-warnings { margin: 0; padding-left: 18px; font-size: 13.5px; }
.life-steps { margin: 0; padding-left: 20px; font-size: 13.5px; }
.life-confirm { display: flex; flex-direction: column; gap: 3px; font-size: 13.5px; max-width: 360px; }
.life-ops { list-style: none; padding: 0; margin: 4px 0 0; display: grid; gap: 6px; font-size: 13.5px; }
</style>
