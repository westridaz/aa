import { defineStore } from 'pinia'
import api from '../api'
import { setDefaults } from '../prefs'

export const useAuth = defineStore('auth', {
  state: () => ({
    token: localStorage.getItem('token') || null,
    user: null,
    oidcEnabled: false,
    oidcLabel: 'Sign in with OIDC',
    guestEnabled: false,
    signupEnabled: false,
    resetEnabled: false,
    guestShow: { backends: true, lists: true, sources: true, insights: true },
  }),
  getters: {
    isAuthenticated: (s) => !!s.token,
    isGuest: (s) => s.user?.role === 'guest',
    isAdmin: (s) => s.user?.role === 'admin',
    isEditor: (s) => s.user?.role === 'admin' || s.user?.role === 'editor',
    // May this person change things in an area? Admins always; editors and viewers as the admin set it up.
    can: (s) => (cap) => s.user?.role === 'admin' || (Array.isArray(s.user?.permissions) && s.user.permissions.includes(cap)),
  },
  actions: {
    async loadConfig() {
      try {
        const { data } = await api.get('/auth/config')
        this.oidcEnabled = data.oidc_enabled
        this.oidcLabel = data.oidc_label || this.oidcLabel
        this.guestEnabled = !!data.guest_enabled
        this.signupEnabled = !!data.signup_enabled
        this.resetEnabled = !!data.reset_enabled
        setDefaults(data.appearance)
      } catch { /* ignore */ }
    },
    setToken(token) {
      this.token = token
      localStorage.setItem('token', token)
    },
    async login(username, password, otp) {
      const body = new URLSearchParams({ username, password })
      if (otp) body.set('otp', otp)
      const { data } = await api.post('/auth/token', body)
      this.setToken(data.access_token)
      await this.fetchMe()
    },
    async loginAsGuest() {
      const { data } = await api.post('/auth/guest')
      this.setToken(data.access_token)
      await this.fetchMe()
    },
    async fetchMe() {
      const { data } = await api.get('/auth/me')
      this.user = data
      if (data.role === 'guest') {
        try { this.guestShow = (await api.get('/auth/guest-access')).data } catch { /* keep defaults */ }
      }
      return data
    },
    logout() {
      this.token = null
      this.user = null
      localStorage.removeItem('token')
    },
  },
})
