<script setup>
import { ref, computed } from 'vue'
import { api, useLoader, count, hostHref, hostsHref, LABELS } from './core.js'

const PER_PAGE = 48
const subnets = ref([])
const hosts = ref({}) // prefix -> hosts
const page = ref(0)
const showFalse = ref(false)
const key = (p) => p.split('/')[0].split('.').map((n) => n.padStart(3, '0')).join('.')
const shown = computed(() => subnets.value.slice(page.value * PER_PAGE, (page.value + 1) * PER_PAGE))
const pages = computed(() => Math.max(1, Math.ceil(subnets.value.length / PER_PAGE)))

async function load() {
  subnets.value = (await api('/api/subnets')).sort((a, b) => key(a.prefix).localeCompare(key(b.prefix)))
  // One page of subnets, a few at a time so the server is not flooded.
  const wanted = [...shown.value]
  while (wanted.length) {
    await Promise.all(wanted.splice(0, 6).map(async (s) => {
      const base = { subnet: s.prefix, limit: 1000 }
      let list = (await api(`/api/hosts?${new URLSearchParams(base)}`)).hosts
      if (s.labels?.likely_false) list = list.concat((await api(`/api/hosts?${new URLSearchParams({ ...base, label: 'likely_false' })}`)).hosts)
      hosts.value[s.prefix] = list
    }))
  }
}
useLoader(load, page)

function cells(s) {
  const list = (hosts.value[s.prefix] || []).filter((h) => showFalse.value || h.label !== 'likely_false')
  const [ip, bits] = s.prefix.split('/')
  if (!ip.includes('.') || bits !== '24') return list.map((h) => ({ id: h.addr, host: h }))
  const byLast = new Map(list.map((h) => [Number(h.addr.split('.')[3]), h]))
  const stem = ip.slice(0, ip.lastIndexOf('.') + 1)
  return Array.from({ length: 256 }, (_, i) => ({ id: stem + i, host: byLast.get(i) }))
}
const title = (c) => (c.host ? `${c.host.addr}${c.host.names?.[0] ? ` (${c.host.names[0]})` : ''}: ${LABELS[c.host.label] || c.host.label}` : `${c.id}: nothing known`)
</script>

<template>
  <main class="page">
    <div class="legend soft">
      <span v-for="(text, k) in LABELS" :key="k"><i class="cell" :class="k"></i>{{ text }}</span>
      <span><i class="cell"></i>Nothing known</span>
      <label><input v-model="showFalse" type="checkbox"> Show likely false</label>
    </div>
    <p v-if="!subnets.length" class="empty">No subnets yet. Start a scan to fill the map.</p>
    <div class="maps">
      <div v-for="s in shown" :key="s.prefix">
        <h3 class="mono"><a :href="hostsHref({ subnet: s.prefix })">{{ s.prefix }}</a></h3>
        <p class="soft">{{ count(s.covered) }} of {{ count(s.total) }} covered<template v-if="s.unverified">, {{ count(s.unverified) }} unverified</template></p>
        <div class="cells">
          <template v-for="c in cells(s)" :key="c.id">
            <a v-if="c.host" class="cell" :class="c.host.label" :href="hostHref(c.host.addr)" :title="title(c)" :aria-label="title(c)"></a>
            <span v-else class="cell" :title="title(c)"></span>
          </template>
        </div>
      </div>
    </div>
    <div v-if="pages > 1" class="pager soft">
      <button type="button" :disabled="!page" @click="page--">Previous</button>
      <span>Page {{ page + 1 }} of {{ pages }}, {{ count(subnets.length) }} subnets</span>
      <button type="button" :disabled="page >= pages - 1" @click="page++">Next</button>
    </div>
  </main>
</template>
