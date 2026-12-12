import axios from 'axios'

const api = axios.create({ baseURL: '/api' })

// Attach the JWT to every request.
api.interceptors.request.use((config) => {
  const token = localStorage.getItem('token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

// Callbacks run after every successful non-GET request (see syncActivity.js).
const mutationHooks = new Set()
export function onMutation(fn) {
  mutationHooks.add(fn)
  return () => mutationHooks.delete(fn)
}

// The backend stores UTC and sends timestamps without a zone ("2026-12-12T16:21:35").
// The browser would read those as local time, so mark them UTC once, here.
const NAIVE_TS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$/
function markUtc(v) {
  if (typeof v === 'string') return NAIVE_TS.test(v) ? v + 'Z' : v
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = markUtc(v[i]); return v }
  if (v && typeof v === 'object') { for (const k of Object.keys(v)) v[k] = markUtc(v[k]); return v }
  return v
}

// Bounce to login on 401.
api.interceptors.response.use(
  (r) => {
    r.data = markUtc(r.data)
    const method = (r.config?.method || 'get').toLowerCase()
    if (method !== 'get' && method !== 'head') {
      mutationHooks.forEach((fn) => { try { fn(r.config) } catch { /* never break the caller */ } })
    }
    return r
  },
  (error) => {
    if (error.response?.status === 401 && !location.pathname.startsWith('/login')) {
      localStorage.removeItem('token')
      location.href = '/login'
    }
    return Promise.reject(error)
  }
)

export default api
