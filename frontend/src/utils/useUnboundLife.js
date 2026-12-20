// R6.3 C7: the lifecycle of one server's managed Unbound. Reading never changes anything; every action is previewed and approved by hash.
import { reactive, toRefs } from 'vue'
import api from '../api'

export function useUnboundLife(serverId) {
  const base = `/servers/${serverId}/unbound/lifecycle`
  const s = reactive({ view: null, error: '', busy: false, loaded: false })
  const fail = (e) => { s.error = e?.response?.data?.detail || String(e?.message || e) }
  async function load() {
    try { s.view = (await api.get(base)).data; s.error = '' } catch (e) { fail(e) } finally { s.loaded = true }
  }
  async function act(method, tail, body) {
    s.busy = true
    try { s.view = (await api[method](base + tail, body)).data; s.error = '' } catch (e) { fail(e); const keep = s.error; await load(); s.error = keep }
    s.busy = false
  }
  async function poll(id) {
    try { await api.get(`${base}/operations/${id}`); await load() } catch (e) { fail(e) }
  }
  return { ...toRefs(s), load, poll,
    refresh: () => act('post', '/refresh'),
    check: (refreshIndex) => act('post', '/check-updates', { refresh_index: !!refreshIndex }),
    preview: (kind) => act('post', '/preview', { kind }),
    cancelPreview: () => act('post', '/preview/cancel'),
    withdraw: () => act('post', '/withdraw'),
    resume: () => act('post', '/resume'),
    apply: (hash, confirm) => act('post', '/apply', confirm ? { preview_hash: hash, confirm } : { preview_hash: hash }) }
}
