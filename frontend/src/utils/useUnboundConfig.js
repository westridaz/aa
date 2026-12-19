// R6.3 C4: one shared, reactive view of a server's managed Unbound configuration, so the Configuration tab and the Management tab show the
// same facts. Every change is previewed, approved against its hash, started with a 202 and then READ (GET) until it has an outcome.
import { reactive, toRefs } from 'vue'
import api from '../api'
import { opOpen } from './unbound'

const stores = new Map()
const POLL_MS = 2500

function make(id) {
  const s = reactive({ view: null, error: '', busy: false, loaded: false })
  let timer = null
  let active = false
  let epoch = 0
  const base = `/servers/${id}/unbound/config`
  const fail = (e) => { s.error = e?.response?.data?.detail || String(e?.message || e) }

  async function load() {
    const own = ++epoch
    try {
      const result = await api.get(base)
      if (own === epoch) { s.view = result.data; s.error = ''; s.loaded = true }
    } catch (e) { if (own === epoch) fail(e) }
    schedule()
  }
  // While an operation is open, ask the agent about THAT operation (a GET). Never a second apply.
  async function settle() {
    const op = s.view?.open_operation
    if (!op) return
    try { await api.get(`${base}/operations/${op.id}`) } catch (e) { fail(e) }
    await load()
  }
  function schedule() {
    clearTimeout(timer)
    timer = null
    if (active && !s.busy) timer = opOpen(s.view?.open_operation) ? setTimeout(settle, POLL_MS) : setTimeout(load, 30000)
  }
  async function act(fn) {
    s.busy = true
    ++epoch // invalidate a read started before this action
    clearTimeout(timer)
    try { const r = await fn(); if (r?.data?.server_id) s.view = r.data; s.error = '' } catch (e) { fail(e); const keep = s.error; await load(); s.error = keep } finally { s.busy = false; schedule() }
  }
  return {
    state: s, load: () => { active = true; return load() }, settle,
    refresh: () => act(() => api.post(`${base}/refresh`)),
    preview: (req) => act(() => api.post(`${base}/preview`, req)),
    cancelPreview: (hash) => act(() => api.post(`${base}/preview/cancel`, { preview_hash: hash })),
    approve: () => act(() => api.post(`${base}/apply`, { preview_hash: s.view.preview.response.preview_hash })),
    stop: () => { active = false; clearTimeout(timer); timer = null },
  }
}

export function useUnboundConfig(serverId) {
  const id = String(serverId)
  if (!stores.has(id)) stores.set(id, make(id))
  const st = stores.get(id)
  return { ...toRefs(st.state), load: st.load, refresh: st.refresh, preview: st.preview, cancelPreview: st.cancelPreview, approve: st.approve, stop: st.stop }
}
