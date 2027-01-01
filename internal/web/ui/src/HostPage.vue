<script setup>
import { ref, computed } from 'vue'
import { api, useLoader, count, ago, fullTime, LABELS, FLAGS, PROVISIONAL } from './core.js'

const props = defineProps({ address: { type: String, required: true } })
const data = ref(null)
const missing = ref('')
const others = ref(false)
const draft = ref('')
const noteError = ref('')
const saving = ref(false)
const url = `/api/hosts/${encodeURIComponent(props.address)}`

async function load() {
  try {
    data.value = await api(url)
    missing.value = ''
  } catch (error) {
    if (error.status !== 404 && error.status !== 400) throw error
    missing.value = error.message
  }
}
useLoader(load)

const ports = computed(() => [...data.value.ports].sort((a, b) => (a.state !== 'open') - (b.state !== 'open') || a.proto.localeCompare(b.proto) || a.port - b.port))
const notOpen = computed(() => ports.value.filter((p) => p.state !== 'open').length)
const shownPorts = computed(() => (others.value ? ports.value.slice(0, 2000) : ports.value.filter((p) => p.state === 'open')))
const evidence = computed(() => [...data.value.evidence].sort((a, b) => new Date(b.time) - new Date(a.time)))
const reasons = computed(() => {
  const h = data.value.host
  const out = (h.flags || []).map((f) => FLAGS[f] || f)
  if (h.label === 'confirmed') out.unshift('It answered in a way we trust.')
  if (h.label === 'recorded_silent') out.unshift('Records say it exists; nothing has answered or been seen.')
  if (h.label === 'unconfirmed' && !h.answered) out.unshift('It was seen on the network but has not answered a probe.')
  return out
})
async function addNote() {
  if (!draft.value.trim()) return
  saving.value = true
  noteError.value = ''
  try {
    await api(`${url}/notes`, { method: 'POST', body: { text: draft.value } })
    draft.value = ''
    await load()
  } catch (error) {
    noteError.value = error.message
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <main class="page">
    <p><a href="#/hosts">← All hosts</a></p>
    <p v-if="missing" class="empty">{{ missing }}</p>
    <template v-else-if="data">
      <h1 class="mono">{{ data.host.addr }}</h1>
      <p>{{ (data.host.names || []).join(', ') || 'No name' }}</p>
      <p class="soft">
        {{ LABELS[data.host.label] || data.host.label }}<span v-if="data.host.provisional" :title="PROVISIONAL"> · provisional</span><span v-if="data.host.out_of_scope"> · out of scope, never probed</span>
        · MAC {{ [...new Set(data.host.macs || [])].join(', ') || 'none' }}
        · first seen <span :title="fullTime(data.host.first_seen)">{{ ago(data.host.first_seen) }}</span>
        · last seen <span :title="fullTime(data.host.last_seen)">{{ ago(data.host.last_seen) }}</span>
      </p>
      <p v-for="r in reasons" :key="r" class="soft">{{ r }}</p>

      <h3>Ports</h3>
      <label v-if="notOpen" class="soft"><input v-model="others" type="checkbox"> Show {{ count(notOpen) }} not open</label>
      <div class="scroll">
        <table>
          <thead><tr><th>Port</th><th>State</th><th>Service</th><th>Version and scripts</th><th>Reason</th><th>TTL</th><th>Checked</th></tr></thead>
          <tbody>
            <tr v-for="p in shownPorts" :key="`${p.port}/${p.proto}`">
              <td class="mono nowrap">{{ p.port }}/{{ p.proto }}</td>
              <td class="nowrap" :class="`state-${p.state}`" :title="p.provisional ? PROVISIONAL : null">{{ p.state }}{{ p.provisional ? ' (provisional)' : '' }}</td>
              <td>{{ p.service }}</td>
              <td class="soft">{{ [p.product, p.version].filter(Boolean).join(' ') }}<details v-for="s in p.scripts || []" :key="s.id"><summary>{{ s.id }}</summary><pre>{{ s.output }}</pre></details></td>
              <td class="soft">{{ p.reason }}</td>
              <td>{{ p.ttl || '' }}</td>
              <td class="soft nowrap">{{ ago(p.time) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-if="!shownPorts.length" class="empty">No open ports found so far.</p>

      <h3>Evidence</h3>
      <div class="scroll">
        <table>
          <thead><tr><th>When</th><th>Source</th><th>Kind</th><th>Detail</th><th>Name</th><th>MAC</th></tr></thead>
          <tbody>
            <tr v-for="(e, i) in evidence.slice(0, 500)" :key="i">
              <td class="soft nowrap" :title="fullTime(e.time)">{{ ago(e.time) }}</td>
              <td class="mono nowrap">{{ e.source }}</td><td>{{ e.kind }}</td><td>{{ e.detail }}</td><td>{{ e.name }}</td><td class="mono">{{ e.mac }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-if="evidence.length > 500" class="empty">{{ count(evidence.length - 500) }} older rows not shown.</p>

      <h3>Notes</h3>
      <div v-for="n in data.notes" :key="`${n.time} ${n.user} ${n.text}`" class="note">
        <div class="soft">{{ n.user }} · {{ fullTime(n.time) }}</div>
        <p>{{ n.text }}</p>
      </div>
      <p v-if="!data.notes.length" class="soft">No notes yet.</p>
      <form @submit.prevent="addNote">
        <textarea v-model="draft" maxlength="4000" placeholder="Add a note for the team" aria-label="New note"></textarea>
        <button type="submit" class="primary" :disabled="saving">Add note</button>
        <span class="error" role="alert">{{ noteError }}</span>
      </form>
    </template>
  </main>
</template>
