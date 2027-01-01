<script setup>
import { ref, computed, watch, onMounted } from 'vue'
import { state, api, signedIn, disconnect, run } from './core.js'
import Hosts from './Hosts.vue'
import HostPage from './HostPage.vue'
import MapView from './MapView.vue'
import Services from './Services.vue'
import Progress from './Progress.vue'

const hash = ref(location.hash)
const visit = ref(0) // a nav click starts the view afresh, whatever was typed since
window.addEventListener('hashchange', () => { hash.value = location.hash; visit.value++; window.scrollTo(0, 0) })
const route = computed(() => {
  const [path, query] = hash.value.replace(/^#\/?/, '').split('?')
  const [page, ...rest] = path.split('/')
  let address = rest.join('/')
  try { address = decodeURIComponent(address) } catch { /* shown as not an address */ }
  if (page === 'host' && address) return { tab: 'hosts', view: HostPage, props: { address }, key: path }
  if (page === 'map') return { tab: 'map', view: MapView, props: {}, key: 'map' }
  if (page === 'services') return { tab: 'services', view: Services, props: {}, key: 'services' }
  if (page === 'progress' || page === 'overview') return { tab: 'progress', view: Progress, props: {}, key: 'progress' }
  return { tab: 'hosts', view: Hosts, props: { query: query || '' }, key: `hosts:${visit.value}` }
})

const running = computed(() => (state.summary?.steps || []).filter((s) => s.status === 'running'))
const total = computed(() => running.value[0]?.total || 0)
const percent = computed(() => (total.value ? Math.min(100, Math.round((100 * running.value[0].done) / total.value)) : 0))
const engagement = computed(() => state.summary?.engagement || state.me?.engagement || '')
watch(engagement, (name) => { document.title = name ? `${name} | Luftweht` : 'Luftweht' })

const name = ref('')
const password = ref('')
const loginError = ref('')
const busy = ref(false)
async function login() {
  busy.value = true
  loginError.value = ''
  try {
    const me = await api('/api/login', { method: 'POST', body: { name: name.value, password: password.value } })
    password.value = ''
    signedIn(me)
  } catch (error) {
    loginError.value = error.message
  } finally {
    busy.value = false
  }
}
async function logout() {
  try {
    await api('/api/logout', { method: 'POST' })
    disconnect()
    location.reload()
  } catch (error) {
    state.problem = `Could not log out: ${error.message}`
  }
}
onMounted(async () => {
  try { signedIn(await api('/api/me')) } catch (error) { if (!state.signedOut) await run(() => { throw error }) }
})
</script>

<template>
  <header v-if="state.me">
    <a class="brand" href="#/hosts">Luftweht</a>
    <span class="soft">{{ engagement }}</span>
    <nav aria-label="Pages">
      <a v-for="[id, text] in [['hosts', 'Hosts'], ['map', 'Map'], ['services', 'Services'], ['progress', 'Progress']]" :key="id"
        :href="`#/${id}`" :aria-current="route.tab === id ? 'page' : null">{{ text }}</a>
    </nav>
    <a class="soft" href="#/progress" role="status">
      <template v-if="state.summary?.paused">Paused</template>
      <template v-else-if="running.length">{{ running[0].title || running[0].id }}<template v-if="total"> · {{ percent }}%</template></template>
    </a>
    <span class="soft">{{ state.me.name }}</span>
    <button type="button" class="link" @click="logout">Log out</button>
    <div v-if="running.length" class="topbar"><i :style="{ width: `${percent}%` }"></i></div>
  </header>

  <div v-if="state.problem" class="banner" role="alert">{{ state.problem }}</div>
  <component :is="route.view" v-if="state.me" :key="route.key" v-bind="route.props" />

  <div v-if="state.signedOut" class="overlay">
    <form method="post" action="/api/login" class="login" @submit.prevent="login">
      <h1>Luftweht</h1>
      <input v-model="name" name="name" type="text" placeholder="Your name" aria-label="Your name" autocomplete="username" required>
      <input v-model="password" name="password" type="password" placeholder="Password" aria-label="Password" autocomplete="current-password" required>
      <p class="error" role="alert">{{ loginError }}</p>
      <button class="primary" type="submit" :disabled="busy">Log in</button>
    </form>
  </div>
</template>
