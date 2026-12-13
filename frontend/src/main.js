import { createApp } from 'vue'
import { createPinia } from 'pinia'
import App from './App.vue'
import router from './router'
import { initTheme } from './theme'
import i18n, { initLang } from './i18n'
import { applyLook } from './prefs'
// Registers the save -> "pushing to servers" watcher.
import './syncActivity'
import './style.css'

initTheme()
initLang()
applyLook()
createApp(App).use(createPinia()).use(router).use(i18n).mount('#app')

// Register the PWA service worker (enables install + offline app shell).
if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => {})
  })
  // A new worker took over from an old one: load the page again once, so
  // nobody keeps looking at the previous release.
  if (navigator.serviceWorker.controller) {
    let reloaded = false
    navigator.serviceWorker.addEventListener('controllerchange', () => {
      if (reloaded) return
      reloaded = true
      location.reload()
    })
  }
}
