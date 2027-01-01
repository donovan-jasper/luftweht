<script setup>
import { ref, computed, watch } from 'vue'
import { state, api, update, useLoader, count, known, ago, fullTime, duration, hostsHref } from './core.js'
import HostExports from './HostExports.vue'

const s = computed(() => state.summary)
const note = ref('')
const pauseError = ref('')
const busy = ref(false)
const admin = computed(() => state.me?.role === 'admin')
const steps = computed(() => [...(s.value?.steps || [])].sort((a, b) => a.order - b.order))
const stats = computed(() => {
  const l = s.value?.labels || {}
  return [
    ['Addresses in scope', s.value?.in_scope],
    ['Confirmed', l.confirmed, { label: 'confirmed' }],
    ['Unconfirmed', l.unconfirmed, { label: 'unconfirmed' }],
    ['Recorded but silent', l.recorded_silent, { label: 'recorded_silent' }],
    ['Likely false (hidden)', l.likely_false, { label: 'likely_false' }],
    ['Out of scope, never probed', s.value?.out_of_scope, { outofscope: 'true' }],
  ]
})

// When this page last saw news of each running step; the two clocks need not agree.
const news = new Map()
watch(steps, (list) => {
  for (const p of list) if (p.activity && news.get(p.id)?.at !== p.activity.updated_at) news.set(p.id, { at: p.activity.updated_at, seen: Date.now() })
}, { immediate: true })
const quiet = (p) => {
  const ms = state.now - (news.get(p.id)?.seen || state.now)
  return ms < 10000 ? '' : `No news for ${duration(ms / 1000)}: the scanner may have stopped.`
}
const doing = (a) => [
  `${count(a.addresses)} addresses in flight, ${a.probes ? `${count(a.probes)} probes each` : 'ARP'}, slice ${a.slice} of ${a.slices}, ${count(a.processes)} nmap processes.`,
  `Elapsed ${duration((new Date(a.updated_at) - new Date(a.since)) / 1000)}.`,
  a.rate > 0 ? `${count(Math.round(a.rate))} packets a second.` : 'Rate not measured yet.',
  `${count(a.sent)} packets sent of about ${count(a.expected)}.`,
  a.remaining > 0 ? `About ${duration(a.remaining)} left for these addresses.` : '',
  a.open > 0 ? `${count(a.open)} open ports so far.` : '',
].join(' ')

async function togglePause() {
  const pause = !s.value?.paused
  busy.value = true
  pauseError.value = ''
  try {
    await api('/api/pause', { method: 'POST', body: { paused: pause, note: pause ? note.value : '' } })
    note.value = ''
    await update()
  } catch (error) {
    pauseError.value = error.message
  } finally {
    busy.value = false
  }
}

useLoader(async () => {
  for (;;) {
    const page = await api(`/api/events?after=${state.lastEvent}&limit=1000`)
    const fresh = page.filter((e) => e.id > state.lastEvent)
    for (const e of fresh) state.lastEvent = e.id
    state.events = state.events.concat(fresh).slice(-200)
    if (page.length < 1000) break
  }
})
const events = computed(() => [...state.events].reverse())
</script>

<template>
  <main class="page">
    <dl class="stats">
      <div v-for="[text, value, link] in stats" :key="text">
        <dt class="soft">{{ text }}</dt>
        <dd><a v-if="link" :href="hostsHref(link)">{{ count(value) }}</a><template v-else>{{ count(value) }}</template></dd>
      </div>
    </dl>

    <h3>Steps</h3>
    <div class="scroll">
      <table>
        <thead><tr><th>Step</th><th>Status</th><th>Progress</th><th>Done</th><th>Not done</th><th>Found</th><th>Updated</th></tr></thead>
        <tbody>
          <tr v-for="p in steps" :key="p.id">
            <td>
              {{ p.title || p.id }}<div v-if="p.note" class="soft">{{ p.note }}</div>
              <template v-if="p.activity">
                <div class="soft activity">{{ doing(p.activity) }}</div>
                <div class="error">{{ quiet(p) }}</div>
              </template>
            </td>
            <td :class="`status-${p.status}`">{{ p.status }}</td>
            <td class="share"><div v-if="p.total" class="meter"><i :style="{ width: `${Math.min(100, (100 * p.done) / p.total)}%` }"></i></div></td>
            <td class="nowrap">{{ p.total ? `${count(p.done)} / ${count(p.total)}` : '' }}</td>
            <td>{{ p.total > p.done ? count(p.total - p.done) : '' }}</td>
            <td>{{ count(p.found) }}</td>
            <td class="soft nowrap">{{ known(p.updated_at) ? ago(p.updated_at) : '' }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p v-if="!steps.length" class="empty">No scan has reported a step yet.</p>

    <h3>Pause</h3>
    <p>{{ s?.paused ? 'Scanning is paused. A group already running finishes first.' : 'Scanning is not paused.' }} <span class="soft">{{ s?.paused ? s.pause_note : '' }}</span></p>
    <div v-if="admin" class="tools flush">
      <input v-if="!s?.paused" v-model="note" type="text" class="grow" maxlength="200" placeholder="Reason (optional)" aria-label="Reason for pausing">
      <button type="button" :class="{ primary: s?.paused }" :disabled="busy" @click="togglePause">{{ s?.paused ? 'Resume scanning' : 'Pause scanning' }}</button>
      <span class="error" role="alert">{{ pauseError }}</span>
    </div>
    <p v-else class="soft">Only an admin can pause or resume.</p>

    <h3>Compare and export</h3>
    <p><a :href="hostsHref({ mismatch: 'recorded_silent' })">Recorded but silent</a> · <a :href="hostsHref({ mismatch: 'seen_unrecorded' })">Seen but unrecorded</a></p>
    <HostExports class="inline" />

    <h3>Events</h3>
    <div class="events">
      <div v-for="e in events" :key="e.id">
        <span class="soft">{{ fullTime(e.time) }}</span>
        <span :class="`level-${e.level}`">{{ e.level === 'info' ? e.message : `${e.level.toUpperCase()}: ${e.message}` }}</span>
      </div>
      <p v-if="!events.length" class="empty">No events yet.</p>
    </div>
  </main>
</template>
