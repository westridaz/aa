// Minimal service worker: installable app with an offline shell.
//  - Page loads (navigations): network first, so a new release shows at once;
//    the cached copy is only a fallback when the server can't be reached.
//  - /assets/*: content-addressed (the name changes with the content), so
//    cache first is safe and fast.
//  - Everything else (API, published list files, AdGuard-compatible paths)
//    always goes to the network and is never stored here.
const CACHE = 'agh-admin-v2'

self.addEventListener('install', () => self.skipWaiting())

self.addEventListener('activate', (e) => {
  e.waitUntil((async () => {
    const keys = await caches.keys()
    await Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))
    await self.clients.claim()
  })())
})

const NOT_THE_APP = /^\/(api|lists|control|zone|server|docs|redoc|openapi\.json)(\/|$)|\.txt$/

self.addEventListener('fetch', (e) => {
  const req = e.request
  const url = new URL(req.url)
  if (req.method !== 'GET' || url.origin !== location.origin || NOT_THE_APP.test(url.pathname)) return

  if (req.mode === 'navigate') {
    e.respondWith((async () => {
      const cache = await caches.open(CACHE)
      try {
        const res = await fetch(req, { cache: 'no-store' })
        if (res && res.status === 200) cache.put('/', res.clone())
        return res
      } catch {
        return (await cache.match('/')) || Response.error()
      }
    })())
    return
  }

  if (url.pathname.startsWith('/assets/')) {
    e.respondWith((async () => {
      const cache = await caches.open(CACHE)
      const hit = await cache.match(req)
      if (hit) return hit
      const res = await fetch(req)
      if (res && res.status === 200 && res.type === 'basic') cache.put(req, res.clone())
      return res
    })())
  }
})
