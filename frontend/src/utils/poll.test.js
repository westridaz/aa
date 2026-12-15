import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createPoller, ACTIVE_MS, IDLE_MS, BACKOFF_MAX_MS } from './poll.js'

// A fake clock and document: timers fire only when the test says so.
function env() {
  const timers = []
  const listeners = {}
  const doc = { hidden: false, addEventListener: (e, f) => { listeners[e] = f }, removeEventListener: (e) => { delete listeners[e] } }
  return {
    doc, timers, listeners,
    setTimer: (fn, ms) => { const t = { fn, ms, live: true }; timers.push(t); return t },
    clearTimer: (t) => { if (t) t.live = false },
    fire() { const t = timers.filter((x) => x.live).pop(); if (!t) throw new Error('no timer'); t.live = false; t.fn() },
    live: () => timers.filter((x) => x.live),
    hide(v) { doc.hidden = v; listeners.visibilitychange && listeners.visibilitychange() },
  }
}
const flush = () => new Promise((r) => setTimeout(r, 0))
function deferred() { let resolve, reject; const p = new Promise((a, b) => { resolve = a; reject = b }); return { p, resolve, reject } }

describe('poller', () => {
  it('polls about every 5 s while something is in progress and slower when idle', async () => {
    const e = env(); let active = true; const got = []
    const p = createPoller({ read: async () => 1, isActive: () => active, onData: (d) => got.push(d), ...e })
    p.start(); await flush()
    assert.equal(e.live()[0].ms, ACTIVE_MS)
    e.fire(); await flush()
    active = false; e.fire(); await flush()
    assert.equal(e.live()[0].ms, IDLE_MS)
    assert.equal(got.length, 3)
    p.stop()
  })

  it('never has two requests in flight', async () => {
    const e = env(); let open = 0; let max = 0; const gates = []
    const p = createPoller({ read: () => { open++; max = Math.max(max, open); const d = deferred(); gates.push(d); return d.p.finally(() => { open-- }) }, ...e })
    p.start(); await flush()
    p.refresh(); p.refresh(); p.refresh(); await flush()
    assert.equal(max, 1)
    gates[0].resolve(1); await flush()
    gates[1].resolve(2); await flush()
    assert.equal(max, 1)
    p.stop()
  })

  it('discards an obsolete response and applies the newest', async () => {
    const e = env(); const got = []; const gates = []
    const p = createPoller({ read: () => { const d = deferred(); gates.push(d); return d.p }, onData: (d) => got.push(d), ...e })
    p.start(); await flush()
    p.refresh()                      // replaces the first request
    gates[0].resolve('old'); await flush()
    assert.deepEqual(got, [])          // the old answer was dropped
    gates[1].resolve('new'); await flush()
    assert.deepEqual(got, ['new'])
    assert.equal(p.state.discarded, 1)
    p.stop()
  })

  it('applies nothing after stop (leaving the page) and clears its timer', async () => {
    const e = env(); const got = []; const gate = deferred()
    const p = createPoller({ read: () => gate.p, onData: (d) => got.push(d), ...e })
    p.start(); await flush()
    p.stop()
    gate.resolve('late'); await flush()
    assert.deepEqual(got, [])
    assert.equal(e.live().length, 0)
    assert.equal(e.listeners.visibilitychange, undefined)
  })

  it('suspends while the tab is hidden and refreshes at once when it is visible again', async () => {
    const e = env(); let calls = 0
    const p = createPoller({ read: async () => ++calls, ...e })
    p.start(); await flush()
    assert.equal(e.live().length, 1)
    e.hide(true)
    assert.equal(e.live().length, 0)
    assert.equal(p.state.paused, true)
    await flush(); assert.equal(calls, 1)
    e.hide(false); await flush()
    assert.equal(calls, 2)
    p.stop()
  })

  it('does not start requests when it begins hidden', async () => {
    const e = env(); e.doc.hidden = true; let calls = 0
    const p = createPoller({ read: async () => ++calls, ...e })
    p.start(); await flush()
    assert.equal(calls, 0)
    e.hide(false); await flush()
    assert.equal(calls, 1)
    p.stop()
  })

  it('backs off on network errors, bounded, and recovers', async () => {
    const e = env(); let fail = true; const errs = []
    const p = createPoller({ read: async () => { if (fail) throw new Error('down'); return 1 }, onError: (x, i) => errs.push(i), ...e })
    p.start(); await flush()
    const delays = []
    for (let i = 0; i < 7; i++) { delays.push(e.live()[0].ms); e.fire(); await flush() }
    assert.deepEqual(delays.slice(0, 4), [5000, 10000, 20000, 40000])
    assert.equal(Math.max(...delays), BACKOFF_MAX_MS)
    assert.equal(errs.every((x) => x.kind === 'network'), true)
    fail = false; e.fire(); await flush()
    assert.equal(e.live()[0].ms, IDLE_MS)       // back to the normal cadence
    p.stop()
  })

  it('stops on an expired session and reports it once', async () => {
    const e = env(); const errs = []; let calls = 0
    const p = createPoller({ read: async () => { calls++; const err = new Error('x'); err.response = { status: 401 }; throw err }, onError: (x, i) => errs.push(i), ...e })
    p.start(); await flush()
    assert.deepEqual(errs, [{ kind: 'auth', retryInMs: null }])
    assert.equal(e.live().length, 0)
    assert.equal(p.isRunning(), false)
    p.refresh(); await flush()
    assert.equal(calls, 1)
  })

  it('a refresh after a failure is immediate and resets nothing it should not', async () => {
    const e = env(); let n = 0
    const p = createPoller({ read: async () => { n++; if (n === 1) throw new Error('down'); return n }, ...e })
    p.start(); await flush()
    assert.equal(e.live()[0].ms, 5000)
    p.refresh(); await flush()
    assert.equal(n, 2)
    assert.equal(e.live()[0].ms, IDLE_MS)
    p.stop()
  })
})
