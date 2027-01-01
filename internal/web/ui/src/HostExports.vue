<script setup>
import { ref, computed, watch } from 'vue'
import { api } from './core.js'

const props = defineProps({ query: { type: String, default: '' } })
const suffix = computed(() => (props.query ? `?${props.query}` : ''))
const command = ref('')
const said = ref('')
const text = ref(null)
watch(suffix, () => { command.value = ''; said.value = '' }) // it was made for other hosts

async function show() {
  const asked = suffix.value
  said.value = ''
  try {
    const answer = await api(`/api/export.hosts-command${asked}`, { text: true })
    if (asked === suffix.value) command.value = answer
  } catch (error) {
    said.value = error.message
  }
}
async function copy() {
  try {
    await navigator.clipboard.writeText(command.value)
    said.value = 'Copied.'
  } catch {
    window.getSelection().selectAllChildren(text.value)
    said.value = 'Selected: press Ctrl-C or Cmd-C.'
  }
}
</script>

<template>
  <div class="exports">
    <button type="button" class="item" @click="show">/etc/hosts command</button>
    <a class="item" :href="`/api/export.hosts${suffix}`" download>/etc/hosts lines</a>
    <a class="item" :href="`/api/export.report${suffix}`" download>Report</a>
    <a class="item" :href="`/api/export.csv${suffix}`" download>CSV</a>
    <a class="item" :href="`/api/export.json${suffix}`" download>JSON</a>
    <div v-if="command || said" class="command">
      <template v-if="command">
        <p class="soft">Paste into a terminal on your own machine (macOS or Linux). It asks for sudo, and replaces the block an earlier run added for this engagement. The names were learned from the network: read them first.</p>
        <button type="button" class="primary" @click="copy">Copy</button>
        <button type="button" class="link" @click="command = ''; said = ''">Close</button>
        <pre ref="text">{{ command }}</pre>
      </template>
      <span class="soft" role="status">{{ said }}</span>
    </div>
  </div>
</template>
