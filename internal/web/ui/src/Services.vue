<script setup>
import { ref, computed } from 'vue'
import { api, useLoader, count, hostsHref } from './core.js'

const services = ref([])
const filter = ref('')
useLoader(async () => {
  services.value = (await api('/api/services')).sort((a, b) => b.hosts - a.hosts || parseInt(a.port, 10) - parseInt(b.port, 10))
})
const shown = computed(() => services.value.filter((s) => `${s.port} ${s.service || ''}`.toLowerCase().includes(filter.value.trim().toLowerCase())))
const most = computed(() => Math.max(1, ...services.value.map((s) => s.hosts)))
</script>

<template>
  <main class="page">
    <input v-model="filter" type="search" class="wide" placeholder="Filter by port or service" aria-label="Filter services">
    <table>
      <thead><tr><th>Port</th><th>Service</th><th>Hosts</th><th></th></tr></thead>
      <tbody>
        <tr v-for="s in shown" :key="s.port">
          <td class="mono nowrap"><a :href="hostsHref({ port: s.port })">{{ s.port }}</a></td>
          <td>{{ s.service }}</td>
          <td>{{ count(s.hosts) }}</td>
          <td class="share"><div class="meter"><i :style="{ width: `${(100 * s.hosts) / most}%` }"></i></div></td>
        </tr>
      </tbody>
    </table>
    <p v-if="!shown.length" class="empty">{{ filter ? 'No service matches.' : 'No open ports found yet.' }}</p>
  </main>
</template>
