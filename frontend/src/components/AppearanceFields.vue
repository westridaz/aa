<script setup>
// The look-and-format choices, used on System → General (the defaults) and in a profile (personal).
// `personal` adds a "Use the default" choice to each one.
import { computed } from 'vue'
import { t } from '../i18n'
import { FONTS } from '../fonts'
import { DATE_FORMATS, SIZES, browserZone } from '../prefs'

const props = defineProps({ modelValue: Object, personal: Boolean, defaults: Object })
const emit = defineEmits(['update:modelValue'])
const USE_DEFAULT = '__default__'

const zones = computed(() => (typeof Intl.supportedValuesOf === 'function' ? Intl.supportedValuesOf('timeZone') : ['UTC', 'Europe/Amsterdam']))
const LANGS = [{ code: 'en', name: 'English' }, { code: 'nl', name: 'Nederlands' }]
const fontLabel = (k) => FONTS.find((f) => f.key === k)?.label || k
const sizeLabel = (k) => t(SIZES.find((s) => s.key === k)?.label || k)

function set(key, value) {
  emit('update:modelValue', { ...props.modelValue, [key]: value })
}
// In personal mode a missing value means "use the default".
const val = (key) => (props.personal ? (props.modelValue[key] === undefined || props.modelValue[key] === null ? USE_DEFAULT : props.modelValue[key]) : props.modelValue[key])
const pick = (key, v) => set(key, props.personal && v === USE_DEFAULT ? null : v)
const def = (key, text) => (props.personal ? t('Default ({value})', { value: text }) : text)
</script>

<template>
  <div class="appearance-grid">
    <div class="form-row"><label for="ap-font">{{ t('Font') }}</label>
      <select id="ap-font" :value="val('font')" :style="{ fontFamily: FONTS.find((f) => f.key === val('font'))?.stack }" @change="pick('font', $event.target.value)">
        <option v-if="personal" :value="USE_DEFAULT">{{ def('font', fontLabel(defaults.font)) }}</option>
        <option v-for="f in FONTS" :key="f.key" :value="f.key" :style="{ fontFamily: f.stack }">{{ f.label }}</option>
      </select>
      <div class="hint">{{ t('Applies to the whole app, including the sign-in page.') }}</div></div>

    <div class="form-row"><label for="ap-size">{{ t('Font size') }}</label>
      <select id="ap-size" :value="val('font_size')" @change="pick('font_size', $event.target.value)">
        <option v-if="personal" :value="USE_DEFAULT">{{ def('font_size', sizeLabel(defaults.font_size)) }}</option>
        <option v-for="s in SIZES" :key="s.key" :value="s.key">{{ t(s.label) }}</option>
      </select></div>

    <div class="form-row"><label for="ap-lang">{{ t('Interface language') }}</label>
      <select id="ap-lang" :value="personal ? (modelValue.language || USE_DEFAULT) : modelValue.language" @change="pick('language', $event.target.value)">
        <option v-if="personal" :value="USE_DEFAULT">{{ def('language', defaults.language ? LANGS.find((l) => l.code === defaults.language)?.name : t('Browser language')) }}</option>
        <option v-else value="">{{ t('Browser language') }}</option>
        <option v-for="l in LANGS" :key="l.code" :value="l.code">{{ l.name }}</option>
      </select></div>

    <div class="form-row"><label for="ap-tz">{{ t('Time zone') }}</label>
      <select id="ap-tz" :value="val('timezone')" @change="pick('timezone', $event.target.value)">
        <option v-if="personal" :value="USE_DEFAULT">{{ def('timezone', defaults.timezone || t('Browser time zone ({zone})', { zone: browserZone() })) }}</option>
        <option v-else value="">{{ t('Browser time zone ({zone})', { zone: browserZone() }) }}</option>
        <option v-if="personal" value="">{{ t('Browser time zone ({zone})', { zone: browserZone() }) }}</option>
        <option v-for="z in zones" :key="z" :value="z">{{ z }}</option>
      </select>
      <div class="hint">{{ t('Times in the app are shown in this time zone.') }}</div></div>

    <div class="form-row"><label>{{ t('Time format') }}</label>
      <div class="seg-pills">
        <button v-if="personal" type="button" :class="{ active: val('time_format') === USE_DEFAULT }" @click="pick('time_format', USE_DEFAULT)">{{ t('Default') }}</button>
        <button type="button" :class="{ active: val('time_format') === '24h' }" @click="pick('time_format', '24h')">24h</button>
        <button type="button" :class="{ active: val('time_format') === '12h' }" @click="pick('time_format', '12h')">12h</button>
      </div></div>

    <div class="form-row"><label for="ap-date">{{ t('Date format') }}</label>
      <select id="ap-date" :value="val('date_format')" @change="pick('date_format', $event.target.value)">
        <option v-if="personal" :value="USE_DEFAULT">{{ def('date_format', defaults.date_format) }}</option>
        <option v-for="d in DATE_FORMATS" :key="d" :value="d">{{ d }}</option>
      </select></div>
  </div>
</template>
