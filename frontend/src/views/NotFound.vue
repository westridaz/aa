<script setup>
import { useRoute } from 'vue-router'
import { t } from '../i18n'
const route = useRoute()
</script>

<template>
  <div class="topbar"><h1>{{ t('Page not found') }}</h1></div>
  <div class="content">
    <div class="card" data-testid="not-found">
      <div class="card-body">
        <p>{{ t('There is no page at this address:') }} <span class="mono" data-testid="not-found-path">{{ route.fullPath }}</span></p>
        <p class="muted">{{ t('The link may be out of date, or the page was moved.') }}</p>
        <router-link class="btn btn-primary" to="/" data-testid="not-found-home">{{ t('Go to the overview') }}</router-link>
      </div>
    </div>
  </div>
</template>
