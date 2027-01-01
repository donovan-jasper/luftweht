<script setup>
import { ref, reactive, computed, watch, onMounted, onUnmounted } from 'vue'
import { api, run, useLoader, count, ago, fullTime, hostHref, LABELS, FLAGS, PROVISIONAL } from './core.js'
import HostExports from './HostExports.vue'

const PAGE = 200
const BANNERS = 3 // service lines in a row before folding
const SHOWN = 12 // open ports in a row before folding
const props = defineProps({ query: { type: String, default: '' } })
const initial = new URLSearchParams(props.query)
const filter = reactive(Object.fromEntries(['q', 'label', 'mismatch', 'subnet', 'port', 'outofscope'].map((k) => [k, initial.get(k) || ''])))
const sort = ref(initial.get('sort') || '')
const order = ref(initial.get('order') || 'asc')
const offset = ref(Math.max(0, Number(initial.get('offset')) || 0))
const hosts = ref([])
const total = ref(0)
const loaded = ref(false)
const problem = ref('')
const subnets = ref([])
const selected = ref('')
const detail = ref(null)
let sequence = 0

const filters = computed(() => {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(filter)) if (v.trim()) p.set(k, v.trim())
  return p.toString()
})

async function load() {
  const mine = ++sequence
  const query = new URLSearchParams(filters.value)
  if (offset.value) query.set('offset', offset.value)
  if (sort.value) { query.set('sort', sort.value); query.set('order', order.value) }
  // Keep the address bar in step, so a filtered view can be shared or reloaded.
  history.replaceState(null, '', query.toString() ? `#/hosts?${query}` : '#/hosts')
  query.set('limit', PAGE)
  try {
    const [data, nets] = await Promise.all([api(`/api/hosts?${query}`), api('/api/subnets')])
    if (mine !== sequence) return
    problem.value = ''
    hosts.value = data.hosts
    total.value = data.total
    loaded.value = true
    subnets.value = nets.sort((a, b) => key(a.prefix).localeCompare(key(b.prefix)))
    if (offset.value && offset.value >= data.total) offset.value = Math.max(0, Math.floor((data.total - 1) / PAGE) * PAGE)
    if (selected.value) await open(selected.value)
  } catch (error) {
    if (error.status !== 400) throw error
    if (mine === sequence) problem.value = error.message
  }
}
useLoader(load, [filters, sort, order, offset])
watch(filters, () => { offset.value = 0 })

const key = (p) => p.split('/')[0].split('.').map((n) => n.padStart(3, '0')).join('.')
const found = (s) => (s.labels?.confirmed || 0) + (s.labels?.unconfirmed || 0)
const net = (addr) => (addr.includes('.') ? `${addr.split('.').slice(0, 3).join('.')}.0/24` : 'IPv6')
// Grouped by /24 while in address order.
const groups = computed(() => {
  if (sort.value && sort.value !== 'addr') return [{ net: '', rows: hosts.value }]
  const out = []
  for (const h of hosts.value) {
    const n = !sort.value && h.label === 'recorded_silent' ? 'Recorded but silent' : net(h.addr)
    if (out.at(-1)?.net !== n) out.push({ net: n, rows: [] })
    out.at(-1).rows.push(h)
  }
  return out
})
function sortBy(k) {
  if (sort.value === k) order.value = order.value === 'asc' ? 'desc' : 'asc'
  else { sort.value = k; order.value = k === 'ports' || k === 'last_seen' ? 'desc' : 'asc' }
  offset.value = 0
}
async function open(addr) {
  selected.value = addr
  const data = await api(`/api/hosts/${encodeURIComponent(addr)}`)
  if (selected.value === addr) detail.value = data
}
const toggle = (addr) => (selected.value === addr ? close() : run(() => open(addr)))
const onKey = (e) => { if (e.key === 'Escape') close() }
onMounted(() => window.addEventListener('keydown', onKey))
onUnmounted(() => window.removeEventListener('keydown', onKey))
function close() { selected.value = ''; detail.value = null }
function clear() {
  Object.keys(filter).forEach((k) => { filter[k] = '' })
  sort.value = ''
  order.value = 'asc'
}
const openPorts = computed(() => (detail.value?.ports || []).filter((p) => p.state === 'open').sort((a, b) => a.port - b.port))
</script>

<template>
  <div class="layout">
    <aside>
      <h4>Subnets</h4>
      <div class="subnets">
        <button type="button" class="item" :class="{ on: !filter.subnet }" @click="filter.subnet = ''">All</button>
        <button v-for="s in subnets" :key="s.prefix" type="button" class="item mono" :class="{ on: filter.subnet === s.prefix }" @click="filter.subnet = s.prefix">
          <span>{{ s.prefix }}</span><em>{{ found(s) || '' }}</em>
        </button>
      </div>
      <h4>Export what is listed</h4>
      <HostExports :query="filters" />
    </aside>

    <main>
      <div class="tools">
        <input v-model="filter.q" type="search" class="grow" placeholder="Filter by address, name, MAC or port" aria-label="Search" maxlength="200">
        <input v-model="filter.port" type="text" placeholder="Open port" aria-label="Open port" size="9">
        <select v-model="filter.label" aria-label="Status">
          <option value="">All but likely false</option>
          <option v-for="(text, value) in LABELS" :key="value" :value="value">{{ text }}</option>
        </select>
        <select v-model="filter.mismatch" aria-label="Records compared with the network">
          <option value="">Any records</option>
          <option value="recorded_silent">Recorded but silent</option>
          <option value="seen_unrecorded">Seen but unrecorded</option>
        </select>
        <label><input type="checkbox" :checked="filter.outofscope === 'true'" @change="filter.outofscope = $event.target.checked ? 'true' : ''"> Out of scope</label>
        <button v-if="filters" type="button" class="link" @click="clear">Clear</button>
      </div>
      <p v-if="problem" class="error pad" role="alert">{{ problem }}</p>
      <div class="scroll">
        <table>
          <thead>
            <tr>
              <th v-for="[k, text] in [['addr', 'Address'], ['name', 'Name'], ['ports', 'Open ports'], ['', 'Services'], ['label', 'Status'], ['last_seen', 'Seen']]" :key="k">
                <span v-if="!k">{{ text }}</span>
                <button v-else type="button" @click="sortBy(k)">{{ text }}{{ sort === k ? (order === 'asc' ? ' ▲' : ' ▼') : '' }}</button>
              </th>
            </tr>
          </thead>
          <tbody v-for="g in groups" :key="g.net">
            <tr v-if="g.net" class="group"><td colspan="6">{{ g.net }}</td></tr>
            <tr v-for="h in g.rows" :key="h.addr" class="row" :class="[h.label, { sel: selected === h.addr }]">
              <td class="ip"><i></i><a :href="hostHref(h.addr)" title="Show details" @click.exact.prevent="toggle(h.addr)">{{ h.addr }}</a></td>
              <td class="names">{{ (h.names || []).slice(0, 2).join(', ') }}</td>
              <td class="ports">
                <span v-for="p in (h.open_ports || []).slice(0, SHOWN)" :key="p" :class="{ provisional: h.provisional_ports?.includes(p) }" :title="h.provisional_ports?.includes(p) ? PROVISIONAL : null">{{ p.replace('/tcp', '') }}</span>
                <em v-if="(h.open_ports || []).length > SHOWN">+{{ count(h.open_ports.length - SHOWN) }}</em>
              </td>
              <td class="banners">
                <div v-for="b in (h.banners || []).slice(0, BANNERS)" :key="b.port"><span class="soft">{{ b.port.replace('/tcp', '') }}</span> {{ b.text }}</div>
                <details v-if="(h.banners || []).length > BANNERS">
                  <summary>+{{ h.banners.length - BANNERS }} more</summary>
                  <div v-for="b in h.banners.slice(BANNERS)" :key="b.port"><span class="soft">{{ b.port.replace('/tcp', '') }}</span> {{ b.text }}</div>
                </details>
              </td>
              <td class="soft">{{ LABELS[h.label] || h.label }}<template v-if="h.out_of_scope"> · out of scope</template><template v-if="h.flags?.length"> · <span :title="h.flags.map((f) => FLAGS[f] || f).join(' ')">flagged</span></template></td>
              <td class="soft nowrap" :title="fullTime(h.last_seen)">{{ ago(h.last_seen) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p v-if="loaded && !hosts.length" class="empty">{{ filters ? 'No hosts match these filters.' : 'No hosts discovered yet.' }}</p>
      <div v-if="total" class="pager soft">
        <span>{{ count(offset + 1) }} to {{ count(offset + hosts.length) }} of {{ count(total) }} hosts</span>
        <span v-if="total > PAGE">
          <button type="button" :disabled="!offset" @click="offset = Math.max(0, offset - PAGE)">Previous</button>
          <button type="button" :disabled="offset + PAGE >= total" @click="offset += PAGE">Next</button>
        </span>
      </div>
    </main>

    <section v-if="detail" class="drawer">
      <button type="button" class="link close" @click="close">Close</button>
      <h2>{{ detail.host.addr }}</h2>
      <p>{{ (detail.host.names || []).join(', ') || 'No name' }}<br><span class="soft">{{ LABELS[detail.host.label] || detail.host.label }}</span></p>
      <h4>Open ports</h4>
      <dl>
        <div v-for="p in openPorts" :key="`${p.port}/${p.proto}`">
          <dt>{{ p.port }}/{{ p.proto }}</dt>
          <dd>{{ p.service }}<span class="soft"> {{ [p.product, p.version].filter(Boolean).join(' ') }}</span></dd>
        </div>
      </dl>
      <p v-if="!openPorts.length" class="soft">None found yet.</p>
      <template v-if="detail.host.names?.length">
        <h4>/etc/hosts line</h4>
        <code>{{ detail.host.addr }} {{ detail.host.names.join(' ') }}</code>
      </template>
      <p class="pad-top"><a :href="hostHref(detail.host.addr)">Evidence, scripts and notes →</a></p>
    </section>
  </div>
</template>
