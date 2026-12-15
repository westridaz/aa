// A read-only status poller (R6.2.2).
//
// Rules, each of them tested in poll.test.js:
//  - one request in flight at a time: a tick or a refresh while one is running waits for it, it never overlaps;
//  - a response is applied only if it is still the newest request that was started and the poller is running,
//    so an obsolete response (or one that arrives after leaving the page) can never overwrite newer data;
//  - the next request is scheduled when the previous one finished (never setInterval): ~5 s while something is
//    in progress, slower when idle, and suspended while the tab is hidden, with an immediate refresh when it
//    becomes visible again;
//  - a network error backs off (5 s, 10 s, 20 s ... capped at 60 s) and recovery resets it; 401/403 stops polling
//    and reports it, because retrying an expired session helps nobody;
//  - it only calls the supplied read function. It never triggers reconciliation, an agent restart or a write.

export const ACTIVE_MS = 5000
export const IDLE_MS = 30000
export const BACKOFF_START_MS = 5000
export const BACKOFF_MAX_MS = 60000

export function createPoller({
  read,                              // () => Promise<data>
  isActive = () => false,            // something is in progress: poll fast
  onData = () => {},
  onError = () => {},                // (err, { kind: 'network' | 'auth', retryInMs })
  activeMs = ACTIVE_MS, idleMs = IDLE_MS,
  doc = typeof document !== 'undefined' ? document : null,
  setTimer = (fn, ms) => setTimeout(fn, ms),
  clearTimer = (h) => clearTimeout(h),
  now = () => Date.now(),
  makeState = (o) => o,              // the view passes Vue's reactive() so state.paused re-renders
} = {}) {
  let running = false
  let timer = null
  let cycle = null
  let seq = 0                        // the newest request that was started
  let again = false                  // a refresh was asked for while one was in flight
  let failures = 0
  const hidden = () => !!(doc && doc.hidden)
  const state = makeState({ lastStartedAt: null, lastAppliedAt: null, requests: 0, discarded: 0, paused: false })

  function clear() { if (timer !== null) { clearTimer(timer); timer = null } }
  function delay() {
    if (failures > 0) return Math.min(BACKOFF_MAX_MS, BACKOFF_START_MS * 2 ** (failures - 1))
    return isActive() ? activeMs : idleMs
  }
  function schedule() {
    clear()
    if (!running || hidden()) { state.paused = running && hidden(); return }
    state.paused = false
    timer = setTimer(() => { timer = null; tick() }, delay())
  }

  // One cycle = one or more requests run back to back (a refresh asked for while one is in flight makes the
  // in-flight answer obsolete and runs another), then the next tick is scheduled. `cycle` is that whole
  // promise, so `await refresh()` resolves only when the newest answer has been applied.
  function tick() {
    if (!running) return Promise.resolve()
    if (cycle) { again = true; return cycle }
    cycle = (async () => {
      let stopAfter = false
      do {
        again = false
        const mine = ++seq
        state.requests += 1
        state.lastStartedAt = now()
        try {
          const data = await read()
          if (!running || mine !== seq) { state.discarded += 1; continue }
          failures = 0
          state.lastAppliedAt = now()
          onData(data)
        } catch (err) {
          if (!running || mine !== seq) { state.discarded += 1; continue }
          const status = err?.response?.status
          if (status === 401 || status === 403) {
            stopAfter = true
            onError(err, { kind: 'auth', retryInMs: null })
            break
          }
          failures += 1
          onError(err, { kind: 'network', retryInMs: delay() })
        }
      } while (again && running)
      if (stopAfter) { running = false; clear(); return }
      schedule()
    })().finally(() => { cycle = null })
    return cycle
  }

  function onVisibility() {
    if (!running) return
    if (hidden()) { clear(); state.paused = true } else { state.paused = false; refresh() }
  }

  function start() {
    if (running) return
    running = true
    if (doc && doc.addEventListener) doc.addEventListener('visibilitychange', onVisibility)
    if (hidden()) { state.paused = true; return }
    tick()
  }
  function stop() {
    running = false
    clear()
    seq += 1                          // whatever is still in flight is now obsolete
    if (doc && doc.removeEventListener) doc.removeEventListener('visibilitychange', onVisibility)
  }
  // Refresh now (after a save, an authorization, a revocation, a retry, or the Refresh button). If a request is
  // in flight it is replaced: its response is discarded and a fresh one is started once it finishes.
  function refresh() {
    if (!running) return Promise.resolve()
    if (cycle) { again = true; seq += 1; return cycle }
    clear()
    return tick()
  }
  return { start, stop, refresh, state, isRunning: () => running }
}
