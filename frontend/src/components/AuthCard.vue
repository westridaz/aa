<script setup>
// The card the sign-up, activation and password pages share with the sign-in page.
import LangPicker from './LangPicker.vue'
import { brand } from '../prefs'
import ThemeSwitch from './ThemeSwitch.vue'
defineProps({ title: String, sub: String })
</script>

<template>
  <div class="login-wrap">
    <div class="login-card">
      <div class="login-logo"><img src="/icon.svg" class="login-icon" :alt="brand.name" /></div>
      <h1>{{ brand.name }}</h1>
      <p class="login-sub">{{ sub || title }}</p>
      <slot />
      <div class="login-tools"><ThemeSwitch /><LangPicker up /></div>
    </div>
    <footer v-if="brand.footer" class="login-footer">{{ brand.footer }}</footer>
  </div>
</template>
