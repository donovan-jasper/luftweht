// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import App from '../src/App'

class TestEventSource {
  static latest: TestEventSource
  onmessage: ((event: MessageEvent) => void) | null = null
  onerror: (() => void) | null = null
  onopen: (() => void) | null = null
  close = vi.fn()
  constructor() { TestEventSource.latest = this }
}

const host = {
  id: 1, ip: '192.0.2.1', hostname: 'web', subnet: '192.0.2.0/24',
  status: 'full_tcp_scanning', os_guess: '', os_type: '', os_details: '',
  open_ports: 1, comment_count: 0, credential_count: 0,
  discovered_at: '2026-11-06T00:00:00Z', completed_at: null,
}
const stats = {
  total_hosts: 1, total_open_ports: 1,
  hosts_by_status: { full_tcp_scanning: 1 }, hosts_by_subnet: { '192.0.2.0/24': 1 },
  scans_completed: 0, scans_pending: 1, scans_failed: 0,
}
let ports: Array<{ port: number; state: string; protocol: string; service: string; version: string }>

beforeEach(() => {
  ports = [{ port: 80, state: 'open', protocol: 'tcp', service: 'http', version: '' }]
  vi.stubGlobal('EventSource', TestEventSource)
  vi.stubGlobal('fetch', vi.fn(async (input: string) => {
    const url = new URL(input, 'http://localhost')
    let body: unknown
    switch (url.pathname) {
      case '/api/auth-status': body = { authenticated: false, auth_required: false, write_enabled: false, username: '' }; break
      case '/api/stats': body = stats; break
      case '/api/hosts': body = url.searchParams.has('port') && !ports.some(p => p.port === Number(url.searchParams.get('port'))) ? [] : [{ ...host, open_ports: ports.length }]; break
      case '/api/ports': body = ports; break
      default: throw new Error(`Unexpected request: ${input}`)
    }
    return new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } })
  }))
})

afterEach(() => {
  cleanup()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

test('a port with no matches hides all hosts', async () => {
  render(<App />)
  await screen.findByText('192.0.2.1')
  fireEvent.change(screen.getByPlaceholderText('Port #'), { target: { value: '443' } })
  await waitFor(() => expect(screen.queryByText('192.0.2.1')).toBeNull())
  expect(screen.getByText(/No hosts match/)).toBeTruthy()
})

test('repeated SSE errors create one fallback poller and reconnect stops it', async () => {
  const view = render(<App />)
  await screen.findByText('192.0.2.1')
  vi.useFakeTimers()
  const fetchMock = vi.mocked(fetch)
  fetchMock.mockClear()
  act(() => {
    TestEventSource.latest.onerror?.()
    TestEventSource.latest.onerror?.()
    TestEventSource.latest.onerror?.()
  })
  await act(async () => { await vi.advanceTimersByTimeAsync(5000) })
  expect(fetchMock.mock.calls.filter(([url]) => url === '/api/stats')).toHaveLength(1)
  act(() => TestEventSource.latest.onopen?.())
  fetchMock.mockClear()
  await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
  expect(fetchMock.mock.calls.filter(([url]) => url === '/api/stats')).toHaveLength(0)
  act(() => TestEventSource.latest.onerror?.())
  view.unmount()
  fetchMock.mockClear()
  await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
  expect(fetchMock).not.toHaveBeenCalled()
})

test('port filters pick up new ports while a host stays in the same scan phase', async () => {
  render(<App />)
  await screen.findByText('192.0.2.1')
  fireEvent.change(screen.getByPlaceholderText('Port #'), { target: { value: '443' } })
  await waitFor(() => expect(screen.queryByText('192.0.2.1')).toBeNull())
  ports = [...ports, { port: 443, state: 'open', protocol: 'tcp', service: 'https', version: '' }]
  act(() => TestEventSource.latest.onmessage?.(new MessageEvent('message', {
    data: JSON.stringify({ type: 'stats', stats: { ...stats, total_open_ports: 2 } }),
  })))
  await screen.findByText('192.0.2.1')
})

test('failed comment saves retain the draft and show an error', async () => {
  const baseFetch = fetch
  vi.stubGlobal('fetch', vi.fn(async (input: string, init?: RequestInit) => {
    if (input === '/api/auth-status') return Response.json({ authenticated: true, auth_required: true, write_enabled: true, username: 'Tester' })
    if (input.startsWith('/api/comments') || input.startsWith('/api/credentials')) {
      return init?.method === 'POST' ? new Response('Unauthorized', { status: 401 }) : Response.json([])
    }
    return baseFetch(input, init)
  }))
  render(<App />)
  await screen.findByText('192.0.2.1')
  fireEvent.click(screen.getByRole('button', { name: 'Global Notes' }))
  const input = await screen.findByPlaceholderText('Add a comment...')
  fireEvent.change(input, { target: { value: 'Do not lose this note' } })
  fireEvent.click(screen.getByRole('button', { name: 'Add', exact: true }))
  await screen.findByRole('alert')
  expect((input as HTMLInputElement).value).toBe('Do not lose this note')
  expect((screen.getByRole('button', { name: 'Add', exact: true }) as HTMLButtonElement).disabled).toBe(false)
})

test('failed credential saves keep the form open with its values', async () => {
  const baseFetch = fetch
  vi.stubGlobal('fetch', vi.fn(async (input: string, init?: RequestInit) => {
    if (input === '/api/auth-status') return Response.json({ authenticated: true, auth_required: true, write_enabled: true, username: 'Tester' })
    if (input.startsWith('/api/comments') || input.startsWith('/api/credentials')) {
      return init?.method === 'POST' ? new Response('Unavailable', { status: 503 }) : Response.json([])
    }
    return baseFetch(input, init)
  }))
  render(<App />)
  await screen.findByText('192.0.2.1')
  fireEvent.click(screen.getByRole('button', { name: 'Global Notes' }))
  fireEvent.click(await screen.findByRole('button', { name: '+ Add Credential' }))
  fireEvent.change(screen.getByPlaceholderText('Username'), { target: { value: 'lab-user' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save', exact: true }))
  await screen.findByRole('alert')
  expect((screen.getByPlaceholderText('Username') as HTMLInputElement).value).toBe('lab-user')
})
