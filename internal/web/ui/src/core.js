// Shared state, the server API and live updates. Everything shown was scanned or
// imported, so it is untrusted: templates only ever add it as text (no v-html).
import { reactive, onMounted, onUnmounted, watch } from 'vue'

export const LABELS = { confirmed: 'Confirmed', unconfirmed: 'Unconfirmed', recorded_silent: 'Recorded but silent', likely_false: 'Likely false' }
export const FLAGS = {
  'control-ports-open': 'Random control ports answered open, so something answers for any port.',
  'shared-mac': 'One MAC address answers for many addresses (proxy ARP).',
  'identical-port-set': 'Many addresses in the subnet show the same open ports.',
  'ttl-mismatch': 'Some replies come from a different distance than the rest.',
  'blanket-reply': 'Nearly every address in the subnet answers this ping and nothing else, as a firewall would.',
  'reset-only': 'The only sign of life is a TCP reset.',
}
export const PROVISIONAL = 'Read while nmap was still running; its finished results have not confirmed it yet.'

export const state = reactive({
  me: null, signedOut: false, summary: null, problem: '', now: Date.now(),
  tick: 0, // grows when views should reload
  events: [], lastEvent: 0,
})
setInterval(() => { state.now = Date.now() }, 1000)

export const count = (n) => Number(n || 0).toLocaleString()
export const known = (iso) => Boolean(iso) && !iso.startsWith('0001-')
export const fullTime = (iso) => (known(iso) ? new Date(iso).toLocaleString() : '')
export function ago(iso) {
  if (!known(iso)) return 'never'
  const s = Math.max(0, Math.round((state.now - new Date(iso).getTime()) / 1000))
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}
export function duration(seconds) {
  const s = Math.max(0, Math.round(seconds))
  if (s < 60) return `${s}s`
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`
}
export const hostHref = (addr) => `#/host/${encodeURIComponent(addr)}`
export const hostsHref = (params) => `#/hosts?${new URLSearchParams(params)}`

class SignedOut extends Error {}

export async function api(path, options = {}) {
  const headers = {}
  if (options.body !== undefined) headers['Content-Type'] = 'application/json'
  if (options.method === 'POST' && state.me) headers['X-CSRF-Token'] = state.me.csrf
  const response = await fetch(path, {
    method: options.method || 'GET', headers, credentials: 'same-origin',
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  })
  const data = options.text && response.ok ? await response.text() : await response.json().catch(() => null)
  if (response.status === 401 && path !== '/api/login') {
    // The page behind stays, so a half-written note survives signing in again.
    state.signedOut = true
    disconnect()
    throw new SignedOut('Your session ended. Sign in again.')
  }
  if (!response.ok) {
    const error = new Error((data && data.error) || `Request failed (${response.status}).`)
    error.status = response.status
    throw error
  }
  return data
}

let stale = false
export async function run(load) {
  try {
    await load()
  } catch (error) {
    if (error instanceof SignedOut) return
    stale = true
    state.problem = `Could not update: ${error.message} The page may be out of date.`
  }
}

// ---------- keeping up to date ----------
const live = { stream: null, up: false, heard: 0, wanted: false, busy: false }
const active = () => state.me && !state.signedOut && !document.hidden

function connect() {
  if (live.stream || !state.me || typeof EventSource === 'undefined') return
  const stream = new EventSource('/api/stream')
  live.stream = stream
  live.up = false
  live.heard = Date.now()
  const alive = () => { live.up = true; live.heard = Date.now() }
  stream.addEventListener('change', () => { alive(); update() })
  stream.addEventListener('ping', alive)
  stream.addEventListener('signedout', () => { disconnect(); update() })
  stream.onerror = () => { live.up = false }
}
export function disconnect() {
  if (live.stream) live.stream.close()
  live.stream = null
  live.up = false
}
// Calls made while an update is under way become a single one that follows it.
export async function update() {
  live.wanted = true
  if (live.busy) return
  live.busy = true
  while (live.wanted && active()) {
    live.wanted = false
    await run(async () => {
      const summary = await api('/api/summary')
      const changed = (state.summary && summary.revision !== state.summary.revision) || stale
      state.summary = summary
      stale = false
      state.problem = ''
      if (changed) state.tick++
    })
    if (live.wanted) await new Promise((done) => setTimeout(done, 500))
  }
  live.busy = false
}
setInterval(() => {
  if (!active()) return
  const silent = Date.now() - live.heard >= 25000
  if (live.up && !silent && !stale) return
  if (live.stream && (live.stream.readyState === 2 || silent)) disconnect()
  connect()
  update()
}, 3000)
document.addEventListener('visibilitychange', () => { if (!document.hidden) update() })

export function signedIn(me) {
  if (state.me && state.me.name !== me.name) location.reload()
  state.me = me
  state.signedOut = false
  state.tick++
  connect()
  update()
}

// useLoader runs load on mount, when the data changes, and when deps change.
export function useLoader(load, deps) {
  let timer = 0
  onMounted(() => run(load))
  watch(() => state.tick, () => run(load))
  if (deps) watch(deps, () => { clearTimeout(timer); timer = setTimeout(() => run(load), 250) })
  onUnmounted(() => clearTimeout(timer))
}
