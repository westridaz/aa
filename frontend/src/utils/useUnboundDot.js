// R6.3 C6: the local DNS-over-TLS listener of one server's Unbound. Reading never changes anything; a live read measures on the host now.
import { reactive, toRefs } from 'vue'
import api from '../api'

export function useUnboundDot(serverId) {
  const base = `/servers/${serverId}/unbound/dot`
  const s = reactive({ view: null, error: '', busy: false, loaded: false })
  const fail = (e) => { s.error = e?.response?.data?.detail || String(e?.message || e) }
  async function load(live = false) {
    try { s.view = (await api.get(base, { params: live ? { live: true } : {} })).data; s.error = '' } catch (e) { fail(e) } finally { s.loaded = true }
  }
  async function save(req) {
    s.busy = true
    try { s.view = (await api.put(base, req)).data; s.error = '' } catch (e) { fail(e); const keep = s.error; await load(); s.error = keep }
    s.busy = false
  }
  // R6.4.4: AdGuard Home's trust in the private CA. A preview changes nothing; applying restarts AdGuard Home on this one host.
  async function trust(step, body) {
    s.busy = true
    s.error = ''
    try { return (await api.post(`${base}/trust/${step}`, body)).data } catch (e) { fail(e); return null } finally { s.busy = false }
  }
  return { ...toRefs(s), load, save, trust }
}
