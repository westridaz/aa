<script setup>
import { computed } from 'vue'
import { t } from '../i18n'
import { useAuth } from '../stores/auth'
const auth = useAuth()
const all = [
  { to: '/lists/blocklists', label: 'Blocklists' },
  { to: '/lists/allowlists', label: 'Allowlists' },
  { to: '/lists/sources', label: 'Sources' },
  { to: '/lists/domains', label: 'Domains' },
  { to: '/lists/guide', label: 'Guide' },
]
const pages = computed(() => (auth.isGuest
  ? all.filter((p) => (['Blocklists', 'Allowlists'].includes(p.label) && auth.guestShow.lists) || (p.label === 'Sources' && auth.guestShow.sources))
  : all))
</script>

<template>
  <div class="content" style="padding-bottom: 0">
    <nav class="segmented lists-nav" :aria-label="t('Lists')">
      <router-link v-for="p in pages" :key="p.to" :to="p.to" class="seg" active-class="on">{{ t(p.label) }}</router-link>
    </nav>
  </div>
</template>
