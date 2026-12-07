/**
 * Configuration behaviour that container deployment depends on.
 *
 * `env.test.ts` already pins the local-development contract: documented defaults,
 * blank-is-absent, trailing-slash stripping. This file adds the deployment half
 * without touching any of it — every case below is either restated so the
 * requirement is visible in one place, or genuinely new.
 *
 * The seven required cases are numbered in the `describe` blocks:
 *
 *   1. default API URL          5. same-origin WS over HTTP
 *   2. default WS URL           6. same-origin WS over HTTPS
 *   3. blank fallback
 *   4. relative API URL         7. normalization / trailing slash
 *
 * The WebSocket derivation is tested through pure functions rather than by
 * mutating `import.meta.env`, because Vite inlines that object at build time —
 * a test that rewrote it would be asserting against something the shipped bundle
 * can never do.
 */

import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  DEFAULT_API_BASE_URL,
  DEFAULT_WS_BASE_URL,
  readEnvironment,
  stripTrailingSlashes,
  webSocketUrl,
} from '@/config/env'
import {
  SAME_ORIGIN_SENTINEL,
  currentWebSocketOrigin,
  isSameOrigin,
  webSocketOriginFor,
} from '@/config/same-origin'

// -- 1. The existing default API URL -----------------------------------------

describe('1. default API base URL', () => {
  it('is the documented local-development URL when nothing is configured', () => {
    expect(readEnvironment({}).apiBaseUrl).toBe(DEFAULT_API_BASE_URL)
    expect(DEFAULT_API_BASE_URL).toBe('http://127.0.0.1:8000/api/v1')
  })
})

// -- 2. The existing default WebSocket URL -----------------------------------

describe('2. default WebSocket base URL', () => {
  it('is the documented local-development URL when nothing is configured', () => {
    const resolved = readEnvironment({})
    expect(resolved.wsBaseUrl).toBe(DEFAULT_WS_BASE_URL)
    expect(DEFAULT_WS_BASE_URL).toBe('ws://127.0.0.1:8000')
    // Not same-origin: local development is cross-origin by design, and the
    // documented default must keep winning.
    expect(resolved.wsSameOrigin).toBe(false)
  })
})

// -- 3. Blank values fall back ------------------------------------------------

describe('3. blank environment values', () => {
  it('treats a blank API base URL as absent', () => {
    expect(readEnvironment({ VITE_API_BASE_URL: '' }).apiBaseUrl).toBe(
      DEFAULT_API_BASE_URL,
    )
    expect(readEnvironment({ VITE_API_BASE_URL: '   ' }).apiBaseUrl).toBe(
      DEFAULT_API_BASE_URL,
    )
  })

  it('treats a blank WebSocket base URL as absent, not as same-origin', () => {
    // The distinction this pins is the whole reason the sentinel is a word: if
    // blank meant same-origin, a developer who unset the variable would silently
    // get a socket pointed at the Vite dev server instead of the backend.
    const resolved = readEnvironment({ VITE_WS_BASE_URL: '' })
    expect(resolved.wsBaseUrl).toBe(DEFAULT_WS_BASE_URL)
    expect(resolved.wsSameOrigin).toBe(false)
  })
})

// -- 4. A relative API base URL ----------------------------------------------

describe('4. relative API base URL', () => {
  it('keeps /api/v1 verbatim, so fetches resolve against the page origin', () => {
    const resolved = readEnvironment({ VITE_API_BASE_URL: '/api/v1' })
    expect(resolved.apiBaseUrl).toBe('/api/v1')
  })

  it('does not mistake a relative base for a blank one', () => {
    const resolved = readEnvironment({ VITE_API_BASE_URL: '/api/v1' })
    expect(resolved.apiBaseUrl).not.toBe(DEFAULT_API_BASE_URL)
    expect(resolved.apiBaseUrl.startsWith('/')).toBe(true)
  })
})

// -- 5. Same-origin WebSocket over HTTP --------------------------------------

describe('5. same-origin WebSocket over HTTP', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('maps http to ws and keeps the page host and port', () => {
    expect(
      webSocketOriginFor({ protocol: 'http:', host: '127.0.0.1:8080' }),
    ).toBe('ws://127.0.0.1:8080')
  })

  it('reads the sentinel from configuration', () => {
    const resolved = readEnvironment({ VITE_WS_BASE_URL: SAME_ORIGIN_SENTINEL })
    expect(resolved.wsSameOrigin).toBe(true)
    expect(SAME_ORIGIN_SENTINEL).toBe('same-origin')
  })

  it('derives the base from a stubbed window.location', () => {
    vi.stubGlobal('window', {
      location: { protocol: 'http:', host: '192.168.1.10:8080' },
    })
    expect(currentWebSocketOrigin()).toBe('ws://192.168.1.10:8080')
  })
})

// -- 6. Same-origin WebSocket over HTTPS -------------------------------------

describe('6. same-origin WebSocket over HTTPS', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('maps https to wss, so a TLS page is not mixed-content', () => {
    expect(
      webSocketOriginFor({ protocol: 'https:', host: 'netwatch.example.com' }),
    ).toBe('wss://netwatch.example.com')
  })

  it('derives the base from a stubbed https window.location', () => {
    vi.stubGlobal('window', {
      location: { protocol: 'https:', host: 'netwatch.example.com' },
    })
    expect(currentWebSocketOrigin()).toBe('wss://netwatch.example.com')
  })
})

// -- 7. Normalization --------------------------------------------------------

describe('7. URL normalization', () => {
  it('strips one trailing slash', () => {
    expect(stripTrailingSlashes('https://example.com/')).toBe('https://example.com')
  })

  it('strips several, because a doubled slash is the bug being prevented', () => {
    expect(stripTrailingSlashes('https://example.com///')).toBe('https://example.com')
  })

  it('leaves a path alone', () => {
    expect(stripTrailingSlashes('/api/v1')).toBe('/api/v1')
  })

  it('normalizes a relative API base with a trailing slash', () => {
    expect(readEnvironment({ VITE_API_BASE_URL: '/api/v1/' }).apiBaseUrl).toBe(
      '/api/v1',
    )
  })

  it('still joins a channel path onto the default base', () => {
    // Same assertion shape as env.test.ts, restated so a reader of this file can
    // see that the default path is untouched by the same-origin work.
    expect(webSocketUrl('/ws/packets')).toBe(`${DEFAULT_WS_BASE_URL}/ws/packets`)
    expect(webSocketUrl('ws/alerts')).toBe(`${DEFAULT_WS_BASE_URL}/ws/alerts`)
  })
})

// -- Sentinel recognition ----------------------------------------------------

describe('the same-origin sentinel', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('is recognized case-insensitively and with surrounding whitespace', () => {
    // It arrives from a Docker build argument or a .env file, where Same-Origin
    // is the same intention as same-origin.
    expect(isSameOrigin('same-origin')).toBe(true)
    expect(isSameOrigin('  Same-Origin  ')).toBe(true)
  })

  it('is not confused with a URL or with an absent value', () => {
    expect(isSameOrigin('ws://127.0.0.1:8000')).toBe(false)
    expect(isSameOrigin('')).toBe(false)
    expect(isSameOrigin(undefined)).toBe(false)
  })

  it('does not appear in the derived URL', () => {
    vi.stubGlobal('window', {
      location: { protocol: 'http:', host: '127.0.0.1:8080' },
    })
    const origin = currentWebSocketOrigin()
    expect(origin).not.toContain(SAME_ORIGIN_SENTINEL)
    expect(origin).toBe('ws://127.0.0.1:8080')
  })
})

// -- Outside a browser -------------------------------------------------------

describe('outside a browser', () => {
  afterEach(() => {
    vi.unstubAllGlobals()
  })

  it('falls back to the local default instead of producing ws://undefined', () => {
    vi.stubGlobal('window', undefined)
    expect(currentWebSocketOrigin()).toBe(DEFAULT_WS_BASE_URL)
  })
})
