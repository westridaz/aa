<script setup>
// Guests get a small read-only overview; everyone else gets the full Dashboard.
import { useAuth } from '../stores/auth'
import Dashboard from './Dashboard.vue'
import GuestOverview from './GuestOverview.vue'
const auth = useAuth()
</script>

<template>
  <GuestOverview v-if="auth.isGuest" />
  <Dashboard v-else />
</template>
