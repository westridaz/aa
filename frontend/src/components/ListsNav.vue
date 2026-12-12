<script setup>
import { t } from '../i18n'
const pages = [
  { to: '/lists/blocklists', label: 'Blocklists' },
  { to: '/lists/allowlists', label: 'Allowlists' },
  { to: '/lists/sources', label: 'Sources' },
  { to: '/lists/domains', label: 'Domains' },
  { to: '/lists/guide', label: 'Guide' },
]
</script>

<template>
  <div class="content" style="padding-bottom: 0">
    <nav class="segmented lists-nav" :aria-label="t('Lists')">
      <router-link v-for="p in pages" :key="p.to" :to="p.to" class="seg" active-class="on">{{ t(p.label) }}</router-link>
    </nav>
  </div>
</template>
