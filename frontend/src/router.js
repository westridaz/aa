import { createRouter, createWebHistory } from 'vue-router'
import { useAuth } from './stores/auth'

import Login from './views/Login.vue'
import ListDomains from './views/ListDomains.vue'
import Traffic from './views/Traffic.vue'
import InsightsLists from './views/InsightsLists.vue'
import ListGuide from './views/ListGuide.vue'
import Zones from './views/Zones.vue'
import Hosts from './views/Hosts.vue'
import Servers from './views/Servers.vue'
import LoadBalancers from './views/LoadBalancers.vue'
import EncryptedDns from './views/EncryptedDns.vue'
import Certificates from './views/Certificates.vue'
import Records from './views/Records.vue'
import DnsSettings from './views/DnsSettings.vue'
import Filtering from './views/Filtering.vue'
import Lists from './views/Lists.vue'
import ListSources from './views/ListSources.vue'
import ServerSettings from './views/ServerSettings.vue'
import ServerDetail from './views/ServerDetail.vue'
import Clients from './views/Clients.vue'
import QueryLog from './views/QueryLog.vue'
import Provision from './views/Provision.vue'
import Updates from './views/Updates.vue'
import Users from './views/Users.vue'
import Home from './views/Home.vue'
import Register from './views/Register.vue'
import ForgotPassword from './views/ForgotPassword.vue'
import ResetPassword from './views/ResetPassword.vue'
import Activate from './views/Activate.vue'
import Notifications from './views/Notifications.vue'
import Backup from './views/Backup.vue'
import Audit from './views/Audit.vue'
import Profile from './views/Profile.vue'
import General from './views/General.vue'
import NotFound from './views/NotFound.vue'

const routes = [
  { path: '/login', name: 'login', component: Login, meta: { public: true } },
  { path: '/register', name: 'register', component: Register, meta: { public: true } },
  { path: '/forgot', name: 'forgot', component: ForgotPassword, meta: { public: true } },
  { path: '/reset', name: 'reset', component: ResetPassword, meta: { public: true } },
  { path: '/activate', name: 'activate', component: Activate, meta: { public: true } },
  { path: '/notifications', name: 'notifications', component: Notifications, meta: { admin: true } },
  { path: '/general', name: 'general', component: General, meta: { admin: true } },
  { path: '/backup', name: 'backup', component: Backup, meta: { admin: true } },
  { path: '/audit', name: 'audit', component: Audit, meta: { admin: true } },
  { path: '/', name: 'dashboard', component: Home, meta: { guest: true } },
  { path: '/traffic', name: 'traffic', component: Traffic },
  { path: '/zones', name: 'zones', component: Zones },
  { path: '/hosts', name: 'hosts', component: Hosts },
  { path: '/servers', name: 'servers', component: Servers },
  { path: '/servers/:id(\\d+)', name: 'server-detail', component: ServerDetail },
  { path: '/load-balancers', name: 'load-balancers', component: LoadBalancers },
  { path: '/encrypted-dns', name: 'encrypted-dns', component: EncryptedDns },
  { path: '/certificates', name: 'certificates', component: Certificates },
  { path: '/records', name: 'records', component: Records },
  { path: '/dns-settings', name: 'dns-settings', component: DnsSettings },
  { path: '/filtering', name: 'filtering', component: Filtering },
  { path: '/lists', redirect: '/lists/blocklists' },
  { path: '/lists/blocklists', name: 'lists-blocklists', component: Lists, props: { kind: 'blocklist' }, meta: { guest: true } },
  { path: '/lists/allowlists', name: 'lists-allowlists', component: Lists, props: { kind: 'allowlist' }, meta: { guest: true } },
  { path: '/lists/domains', name: 'lists-domains', component: ListDomains },
  { path: '/lists/guide', name: 'lists-guide', component: ListGuide },
  { path: '/lists/sources', name: 'lists-sources', component: ListSources, meta: { guest: true } },
  { path: '/settings', name: 'settings', component: ServerSettings },
  { path: '/clients', name: 'clients', component: Clients },
  { path: '/insights/lists', name: 'insights-lists', component: InsightsLists, meta: { guest: true } },
  { path: '/query-log', name: 'query-log', component: QueryLog, meta: { cap: 'querylog' } },
  { path: '/updates', name: 'updates', component: Updates },
  { path: '/provision', name: 'provision', component: Provision, meta: { cap: 'provision' } },
  { path: '/profile', name: 'profile', component: Profile },
  { path: '/users', name: 'users', component: Users, meta: { admin: true } },
  // Anything else is an unknown address: say so, instead of an empty layout. Authentication still applies (the guard below).
  { path: '/:pathMatch(.*)*', name: 'not-found', component: NotFound },
]

const router = createRouter({ history: createWebHistory(), routes })

router.beforeEach(async (to) => {
  const auth = useAuth()
  if (to.meta.public) return true
  if (!auth.token) return { name: 'login' }
  if (!auth.user) {
    try { await auth.fetchMe() } catch { return { name: 'login' } }
  }
  if (auth.isGuest) {
    const g = auth.guestShow
    const ok = to.meta.guest && !(to.path.startsWith('/lists/sources') && !g.sources) && !(/^\/lists\/(block|allow)lists/.test(to.path) && !g.lists) && !(to.path === '/insights/lists' && !g.insights)
    if (!ok) return { name: 'dashboard' }
  }
  if (to.meta.admin && !auth.isAdmin) return { name: 'dashboard' }
  if (to.meta.editor && !auth.isEditor) return { name: 'dashboard' }
  if (to.meta.cap && !auth.can(to.meta.cap)) return { name: 'dashboard' }
  // The admin asked for two-step sign-in and this person has not set it up yet: only the profile is open.
  if (auth.user?.two_step_required && to.name !== 'profile') return { name: 'profile' }
  return true
})

export default router
