<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { brand } from './prefs'
import { useRoute, useRouter } from 'vue-router'
import { useAuth } from './stores/auth'
import { fleet, startFleetPolling, stopFleetPolling } from './fleetStatus'
import { syncActivity, dismissSummary } from './syncActivity'
import Icon from './components/Icon.vue'
import ThemeSwitch from './components/ThemeSwitch.vue'
import LangPicker from './components/LangPicker.vue'
import { t, tn } from './i18n'
import CommandPalette from './components/CommandPalette.vue'

const route = useRoute()
const router = useRouter()
const auth = useAuth()

const showShell = computed(() => !route.meta.public && auth.isAuthenticated)
const navOpen = ref(false)
// Close the mobile drawer on navigation.
watch(() => route.fullPath, () => { navOpen.value = false })

// Five sections in the menu. Each section's pages show as tabs above the page,
// so the sidebar stays short however many pages the app has.
const allSections = computed(() => [
  { id: 'overview', label: t('Overview'), icon: 'dashboard', items: [
    { to: '/', label: t('Overview') },
  ] },
  { id: 'insights', label: t('Insights'), icon: 'traffic', items: [
    { to: '/insights/lists', label: t('Lists') },
    { to: '/traffic', label: t('Traffic') },
    ...(auth.can('querylog') ? [{ to: '/query-log', label: t('Query Log') }] : []),
  ] },
  { id: 'fleet', label: t('Fleet'), icon: 'zones', items: [
    { to: '/zones', label: t('Zones') },
    { to: '/hosts', label: t('Hosts') },
    { to: '/servers', label: t('Servers') },
    { to: '/load-balancers', label: t('Load Balancers') },
    { to: '/encrypted-dns', label: t('Encrypted DNS') },
    { to: '/certificates', label: t('Certificates') },
  ] },
  { id: 'dns', label: t('DNS'), icon: 'servers', items: [
    { to: '/clients', label: t('Clients') },
    { to: '/filtering', label: t('Filtering') },
    { to: '/lists', label: t('Filter lists') },
    { to: '/records', label: t('Records') },
    { to: '/settings', label: t('Settings') },
    { to: '/dns-settings', label: t('Upstreams') },
  ] },
  { id: 'system', label: t('System'), icon: 'settings', items: [
    ...(auth.isAdmin ? [{ to: '/general', label: t('General') }, { to: '/backup', label: t('Backup & Recovery') }, { to: '/notifications', label: t('Notifications') }] : []),
    ...(auth.can('provision') ? [{ to: '/provision', label: t('Provisioning') }] : []),
    { to: '/updates', label: t('Updates') },
    ...(auth.isAdmin ? [{ to: '/users', label: t('Users') }, { to: '/audit', label: t('Audit log') }] : []),
  ] },
])
// A guest sees the Overview, the list pages and the list insights, nothing else.
const guestPages = computed(() => ['/',
  ...(auth.guestShow.insights ? ['/insights/lists'] : []),
  ...(auth.guestShow.lists || auth.guestShow.sources ? ['/lists'] : [])])
const sections = computed(() => (auth.isGuest
  ? allSections.value.map((sec) => ({ ...sec, items: sec.items.filter((i) => guestPages.value.includes(i.to)) })).filter((sec) => sec.items.length)
  : allSections.value))
const isActive = (item) => (item.to === '/' ? route.path === '/' : route.path === item.to || route.path.startsWith(item.to + '/'))
const current = computed(() => sections.value.find((sec) => sec.items.some(isActive)) || null)
const currentItem = computed(() => current.value?.items.find(isActive) || null)
const paletteItems = computed(() => sections.value.flatMap((sec) => sec.items.map((i) => ({ ...i, section: sec.label }))))

// Sidebar can fold to an icon rail on wide screens.
let savedCollapsed = false
try { savedCollapsed = localStorage.getItem('nav-collapsed') === '1' } catch { /* ignore */ }
const collapsed = ref(savedCollapsed)
function toggleCollapsed() {
  collapsed.value = !collapsed.value
  try { localStorage.setItem('nav-collapsed', collapsed.value ? '1' : '0') } catch { /* ignore */ }
}

// Status pill and bell come from the same attention list as the Overview page.
const critical = computed(() => fleet.attention.filter((i) => i.severity === 'critical').length)
const warnings = computed(() => fleet.attention.filter((i) => i.severity === 'warning').length)
const status = computed(() => {
  if (critical.value) return { kind: 'critical', text: tn('{n} critical issue', '{n} critical issues', critical.value) }
  if (warnings.value) return { kind: 'warning', text: tn('{n} warning', '{n} warnings', warnings.value) }
  return { kind: 'ok', text: t('Operational') }
})

const paletteOpen = ref(false)
const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform || '')
function onGlobalKey(e) {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && showShell.value) {
    e.preventDefault()
    paletteOpen.value = !paletteOpen.value
  }
}

const roleLabel = computed(() => {
  const r = auth.user?.role
  return { admin: t('Administrator'), editor: t('Editor'), viewer: t('Viewer'), guest: t('Read-only') }[r] || r
})
const shownName = computed(() => (auth.isGuest ? t('Guest') : auth.user?.display_name || auth.user?.username || ''))
const userMenu = ref(false)
const userBox = ref(null)
function onDocClick(e) {
  if (userMenu.value && userBox.value && !userBox.value.contains(e.target)) userMenu.value = false
}
function onUserKey(e) { if (e.key === 'Escape') userMenu.value = false }
onMounted(() => {
  auth.loadConfig()                       // the look and branding are public, so they apply on every page

  document.addEventListener('keydown', onGlobalKey)
  document.addEventListener('click', onDocClick)
})
onBeforeUnmount(() => {
  document.removeEventListener('keydown', onGlobalKey)
  document.removeEventListener('click', onDocClick)
  stopFleetPolling()
})
watch([showShell, () => auth.isGuest], ([on, guest]) => { if (on && !guest) startFleetPolling(); else stopFleetPolling() }, { immediate: true })
watch(() => route.path, () => { userMenu.value = false })

// The "pushing changes" toast. Success fades on its own; a failure stays until
// dismissed, because it means a server did not get the change.
const syncToast = computed(() => {
  const s = syncActivity
  if (s.busy) {
    const n = (s.status?.running?.length || 0) + (s.status?.queued?.length || 0)
    return { kind: 'busy', text: n ? tn('Pushing changes to {n} server…', 'Pushing changes to {n} servers…', n) : t('Pushing changes…') }
  }
  const sum = s.summary
  if (!sum) return null
  if (sum.failed.length) {
    const first = sum.failed[0]
    const more = sum.failed.length > 1 ? ' ' + t('(+{n} more)', { n: sum.failed.length - 1 }) : ''
    const head = sum.count === 1
      ? t('{failed} of {n} server not fully updated', { failed: sum.failed.length, n: sum.count })
      : t('{failed} of {n} servers not fully updated', { failed: sum.failed.length, n: sum.count })
    return { kind: 'failed', text: `${head} — ${first.name}: ${first.error}${more}` }
  }
  return { kind: 'ok', text: tn('Changes pushed to {n} server', 'Changes pushed to {n} servers', sum.count) }
})
let fadeTimer = null
watch(() => syncActivity.summary, (sum) => {
  clearTimeout(fadeTimer)
  if (sum && !sum.failed.length) fadeTimer = setTimeout(dismissSummary, 4000)
})
function openFailed() {
  dismissSummary()
  router.push('/servers')
}

function openProfile() {
  userMenu.value = false
  router.push('/profile')
}

function logout() {
  auth.logout()
  router.push('/login')
}
</script>

<template>
  <div v-if="showShell" class="layout" :class="{ collapsed }">
    <!-- Mobile top bar with hamburger -->
    <header class="mobile-topbar">
      <button class="hamburger" :aria-label="t('Menu')" :aria-expanded="navOpen" @click="navOpen = !navOpen"><Icon name="menu" :size="22" /></button>
      <img src="/icon.svg" class="brand-icon" alt="" />
      <span style="font-weight:700">{{ brand.name }}</span>
      <button class="topbar-exit" type="button" :title="auth.isGuest ? t('Leave guest session') : t('Sign out')" :aria-label="auth.isGuest ? t('Leave guest session') : t('Sign out')" @click="logout">
        <Icon name="logout" :size="18" /><span v-if="auth.isGuest">{{ t('Sign in') }}</span>
      </button>
    </header>
    <div v-if="navOpen" class="nav-overlay" @click="navOpen = false"></div>

    <aside class="sidebar" :class="{ open: navOpen }">
      <div class="brand">
        <img src="/icon.svg" class="brand-icon" alt="" />
        <div class="brand-text">
          <span class="brand-name">{{ brand.name }}</span>
          <span class="brand-sub">{{ brand.tagline || t('DNS fleet manager') }}</span>
        </div>
        <button class="icon-btn collapse-btn" type="button" :aria-label="collapsed ? t('Expand menu') : t('Collapse menu')"
                :title="collapsed ? t('Expand menu') : t('Collapse menu')" @click="toggleCollapsed">
          <Icon name="panel" :size="18" />
        </button>
      </div>
      <nav class="nav" :aria-label="t('Main')">
        <router-link v-for="sec in sections" :key="sec.id" :to="sec.items[0].to" class="nav-item"
                     :class="{ active: current?.id === sec.id }" :title="sec.label"
                     :aria-current="current?.id === sec.id ? 'page' : null">
          <Icon :name="sec.icon" :size="20" /><span class="nav-label">{{ sec.label }}</span>
        </router-link>
      </nav>
      <div class="sidebar-footer" ref="userBox" @keydown="onUserKey">
        <div v-if="userMenu" class="user-menu" role="menu">
          <template v-if="auth.isGuest">
            <button class="menu-item" type="button" role="menuitem" @click="logout"><Icon name="users" :size="16" /> {{ t('Sign in') }}</button>
            <button class="menu-item" type="button" role="menuitem" @click="logout"><Icon name="logout" :size="16" /> {{ t('Leave guest session') }}</button>
          </template>
          <template v-else>
            <button class="menu-item" type="button" role="menuitem" @click="openProfile"><Icon name="users" :size="16" /> {{ t('Profile') }}</button>
            <button class="menu-item" type="button" role="menuitem" @click="logout"><Icon name="logout" :size="16" /> {{ t('Sign out') }}</button>
          </template>
        </div>
        <button class="user-card" type="button" :aria-expanded="userMenu" aria-haspopup="menu" @click="userMenu = !userMenu">
          <span class="avatar" :class="'av-' + (auth.user?.avatar_color || 'green')">{{ (shownName || '?').slice(0, 1).toUpperCase() }}</span>
          <span class="user-text">
            <span class="user">{{ shownName }}</span>
            <span class="role">{{ roleLabel }}</span>
          </span>
          <Icon name="chevron" :size="14" class="chev" />
        </button>
      </div>
    </aside>
    <div class="main" :class="{ collapsed }">
      <header class="shell-top">
        <nav class="crumbs" :aria-label="t('Breadcrumb')">
          <span class="crumb-root">{{ brand.name }}</span>
          <template v-if="current">
            <Icon name="chevron" :size="14" class="crumb-sep" />
            <span :class="{ 'crumb-current': current.items.length === 1 }">{{ current.label }}</span>
            <template v-if="current.items.length > 1 && currentItem">
              <Icon name="chevron" :size="14" class="crumb-sep" />
              <span class="crumb-current">{{ currentItem.label }}</span>
            </template>
          </template>
        </nav>
        <div class="shell-tools">
          <router-link v-if="!auth.isGuest" to="/" class="status-pill" :class="status.kind" :title="t('Open the Overview')">
            <span class="status-dot" aria-hidden="true"></span>{{ status.text }}
          </router-link>
          <button v-if="!auth.isGuest" class="search-btn" type="button" @click="paletteOpen = true" :aria-label="t('Search pages')">
            <Icon name="search" :size="16" /><span>{{ t('Search') }}</span><kbd>{{ isMac ? '⌘K' : 'Ctrl+K' }}</kbd>
          </button>
          <ThemeSwitch />
          <LangPicker />
          <router-link v-if="!auth.isGuest" to="/" class="bell" :aria-label="fleet.attention.length ? t('{n} items need attention', { n: fleet.attention.length }) : t('No alerts')" :title="t('Needs attention')">
            <Icon name="bell" :size="18" />
            <span v-if="fleet.attention.length" class="bell-count" :class="{ crit: critical }">{{ fleet.attention.length }}</span>
          </router-link>
        </div>
      </header>
      <nav v-if="current && current.items.length > 1" class="tabs" :aria-label="t('Section pages')">
        <router-link v-for="item in current.items" :key="item.to" :to="item.to" class="tab" :class="{ active: isActive(item) }">{{ item.label }}</router-link>
      </nav>
      <router-view />
      <footer v-if="brand.footer" class="site-footer">{{ brand.footer }}</footer>
    </div>
    <CommandPalette :open="paletteOpen" :items="paletteItems" @close="paletteOpen = false" />
    <div v-if="syncToast" class="sync-toast" :class="syncToast.kind" role="status" aria-live="polite">
      <span v-if="syncToast.kind === 'busy'" class="spinner dark"></span>
      <span v-else-if="syncToast.kind === 'ok'" aria-hidden="true">✓</span>
      <span v-else>⚠</span>
      <span class="sync-toast-text" :title="syncToast.text">{{ syncToast.text }}</span>
      <button v-if="syncToast.kind === 'failed'" class="btn btn-sm" @click="openFailed">{{ t('Servers') }}</button>
      <button v-if="syncToast.kind !== 'busy'" class="btn btn-sm btn-icon" :aria-label="t('Dismiss')" @click="dismissSummary">×</button>
    </div>
  </div>
  <router-view v-else />
</template>
