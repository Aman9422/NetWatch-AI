/**
 * Deriving a WebSocket base URL from the page's own origin.
 *
 * ## Why this exists
 *
 * Vite inlines `import.meta.env` at build time, so a frontend bundle carries one
 * frozen WebSocket base URL. That is fine for local development, where the answer
 * is always `ws://127.0.0.1:8000`, and wrong for a container: the deployed frontend
 * is served by Nginx on a host and port nobody knows at build time, and the
 * WebSocket channels are reached through that same origin. Baking
 * `ws://localhost:8080` into an image would work on exactly one machine.
 *
 * The REST side needs no such machinery — a relative base URL like `/api/v1` is
 * resolved by the browser against the page origin automatically. `WebSocket` has
 * no equivalent relative form that is reliable across environments (the spec
 * permits a relative URL, but jsdom and Node's implementation do not accept one),
 * so the absolute URL is constructed here instead, from `window.location`.
 *
 * ## What it deliberately does not do
 *
 * It does not touch `import.meta.env`, does not change any default, and does not
 * decide *whether* same-origin mode is on — that is {@link readEnvironment}'s job
 * in `@/config/env`. This module answers one question only: given a location,
 * what is the WebSocket base for it? Keeping it a pure function of its arguments
 * is what lets both `http:` and `https:` be tested without a browser.
 */

/**
 * The sentinel value that switches the WebSocket base to same-origin derivation.
 *
 * Chosen over an empty string because a blank `VITE_WS_BASE_URL` already has a
 * documented meaning — "use the local-development default" — and `env.test.ts`
 * asserts it. Repurposing blank would silently change a documented behaviour;
 * a sentinel keyword is additive and cannot be confused with a URL.
 */
export const SAME_ORIGIN_SENTINEL = 'same-origin'

/** The parts of a page's location this module needs. */
export interface PageLocation {
  /** `location.protocol`, e.g. `'http:'` or `'https:'`. */
  readonly protocol: string
  /** `location.host`, i.e. hostname plus port when the port is non-default. */
  readonly host: string
}

/**
 * Return True when `value` asks for same-origin WebSocket URLs.
 *
 * Case-insensitive and whitespace-tolerant, because the value arrives from a
 * Docker build argument or a `.env` file, and `Same-Origin` is not a different
 * intention from `same-origin`.
 */
export function isSameOrigin(value: string | undefined): boolean {
  if (typeof value !== 'string') return false
  return value.trim().toLowerCase() === SAME_ORIGIN_SENTINEL
}

/**
 * Return the WebSocket origin that pairs with a page origin.
 *
 * `https:` maps to `wss:` and everything else to `ws:`. "Everything else" is
 * deliberate rather than an `else if (protocol === 'http:')`: a page opened from
 * `file:` or a test harness's `about:blank` has no TLS, and `ws:` is the honest
 * answer for it. Mapping only `http:` would leave those cases with no URL at all.
 *
 * The host is taken verbatim — `location.host` already includes a non-default
 * port and already omits the default one, so a page on `https://example.com` gets
 * `wss://example.com` and a page on `http://127.0.0.1:8080` gets
 * `ws://127.0.0.1:8080`.
 */
export function webSocketOriginFor(location: PageLocation): string {
  const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:'
  return `${scheme}//${location.host}`
}

/**
 * Return the WebSocket base URL for the current page.
 *
 * Reads `window.location` rather than a passed-in value, because the caller is
 * {@link webSocketUrl} in `@/config/env`, which is invoked from the WebSocket
 * service at connection time — always in a browser. A non-browser environment
 * (a unit test that never stubs `window`) falls back to loopback rather than
 * producing `ws://undefined`; a socket that cannot be opened anyway is better
 * reported by the connection code's own error handling than by a URL string
 * containing the word `undefined`.
 */
export function currentWebSocketOrigin(): string {
  if (typeof window === 'undefined' || window.location === undefined) {
    // Reached only outside a browser. The local-development default is the least
    // surprising answer and keeps every service's URL construction total.
    return 'ws://127.0.0.1:8000'
  }
  return webSocketOriginFor(window.location)
}
