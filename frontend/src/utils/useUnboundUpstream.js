// R6.3 C5: the AdGuard Home upstream integration of one server. Every change is previewed, then approved against that preview's hash.
import { reactive, toRefs } from 'vue'
import api from '../api'

export function useUnboundUpstream(serverId) {
  const base = `/servers/${serverId}/unbound/upstream`
  const s = reactive({ view: null, error: '', busy: false, loaded: false })
  const fail = (e) => { s.error = e?.response?.data?.detail || String(e?.message || e) }
  async function load() {
    try { s.view = (await api.get(base)).data; s.error = '' } catch (e) { fail(e) } finally { s.loaded = true }
  }
  async function act(fn) {
    s.busy = true
    try { await fn(); s.error = '' } catch (e) { fail(e); const keep = s.error; await load(); s.error = keep; s.busy = false; return }
    await load()
    s.busy = false
  }
  return {
    ...toRefs(s), load,
    preview: (req) => act(() => api.post(`${base}/preview`, req)),
    cancel: () => act(() => api.post(`${base}/preview/cancel`, { preview_hash: s.view.preview.hash })),
    apply: () => act(() => api.post(`${base}/apply`, { preview_hash: s.view.preview.hash })),
  }
}
