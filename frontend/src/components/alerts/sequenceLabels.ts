/**
 * Vocabulary mapping for the sequence view (M25).
 *
 * Two things live here rather than inside a component, and both are deliberate:
 *
 * * **Colour is a function of strength, not of type.** `direct` and `strong` rest
 *   on a persisted identifier; `contextual` is a shared address or mere proximity;
 *   `unknown` is the backend declining to assert anything. Painting all four the
 *   same shade would make the one distinction this milestone exists to preserve
 *   invisible.
 * * **Every unknown word degrades to a neutral shade.** A relationship type or an
 *   event type this file does not recognise is still rendered, in grey, with its
 *   raw value — never coerced into a category the backend did not use.
 */

import { C, tint } from '@/lib/tokens'
import type { AiRelationshipStrength, AiSequenceEventType } from '@/types'

/** A short operator-facing label for a relationship strength. */
export function strengthLabel(strength: AiRelationshipStrength): string {
  switch (strength) {
    case 'direct':
      return 'Directly linked'
    case 'strong':
      return 'Strongly related'
    case 'contextual':
      return 'Contextual only'
    case 'unknown':
      return 'Relationship unknown'
    default:
      return String(strength)
  }
}

/**
 * The colour a strength is drawn in.
 *
 * Green for a persisted identifier, cyan for a verified foreign key, amber for the
 * weakest justified inclusion, and grey for "the backend did not establish one".
 * Amber is not a warning about the event: it is a statement that the reason for
 * including it is weaker than the reader might otherwise assume.
 */
export function strengthColor(strength: AiRelationshipStrength): string {
  switch (strength) {
    case 'direct':
      return C.success
    case 'strong':
      return C.accent
    case 'contextual':
      return C.warning
    case 'unknown':
      return C.faint
    default:
      return C.dim
  }
}

/** A short label for an event type, for the timeline gutter. */
export function eventTypeLabel(eventType: AiSequenceEventType): string {
  switch (eventType) {
    case 'alert':
      return 'Alert'
    case 'connection':
      return 'Connection'
    case 'anomaly':
      return 'Anomaly'
    case 'baseline':
      return 'Baseline'
    default:
      return String(eventType)
  }
}

/** The colour an event type is drawn in. */
export function eventTypeColor(eventType: AiSequenceEventType): string {
  switch (eventType) {
    case 'alert':
      return C.orange
    case 'connection':
      return C.info
    case 'anomaly':
      return C.purple
    case 'baseline':
      return C.faint
    default:
      return C.muted
  }
}

/** A tinted background for a badge of `color`. */
export function badgeBackground(color: string): string {
  return tint(color, 0.14)
}

/**
 * Render one detail value for the inline detail list.
 *
 * `null` and an empty string both mean "the record did not carry this", so both
 * render as an em dash rather than as `null` or as nothing at all. A number is
 * rendered as-is; anything else is stringified, because the field set is the
 * backend's choice and this component must not assume it.
 */
export function detailValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—'
  if (typeof value === 'boolean') return value ? 'yes' : 'no'
  if (typeof value === 'number') return String(value)
  if (typeof value === 'string') return value
  if (Array.isArray(value)) return value.length === 0 ? '—' : `[${value.length}]`
  return String(value)
}

/** Turn a snake_case detail key into a short readable label. */
export function detailKeyLabel(key: string): string {
  return key.replace(/_/g, ' ')
}

/**
 * A readable label for one source availability state (M25 section 10).
 *
 * The six states stay distinct because they are six different facts: `empty`
 * means the source was read and held nothing, while `unavailable`, `failed` and
 * `identity_unavailable` all mean it could not be read — and only the first of
 * those supports "no activity happened".
 */
export function sourceStateLabel(state: string): string {
  switch (state) {
    case 'available':
      return 'read'
    case 'empty':
      return 'read, nothing found'
    case 'not_found':
      return 'record not found'
    case 'unavailable':
      return 'not available'
    case 'failed':
      return 'read failed'
    case 'identity_unavailable':
      return 'no device identity'
    default:
      return state
  }
}

/**
 * The colour a source state is drawn in.
 *
 * `empty` is deliberately neutral rather than green: a source that held nothing is
 * a fact worth stating, but drawing it green would read as reassurance. Only
 * `available` — actually read and actually holding records — is green.
 */
export function sourceStateColor(state: string): string {
  switch (state) {
    case 'available':
      return C.success
    case 'empty':
      return C.faint
    case 'not_found':
    case 'unavailable':
    case 'failed':
    case 'identity_unavailable':
      return C.warning
    default:
      return C.muted
  }
}

/** Whether a state means the source could not be read at all. */
export function isUnreadableState(state: string): boolean {
  return (
    state === 'not_found' ||
    state === 'unavailable' ||
    state === 'failed' ||
    state === 'identity_unavailable'
  )
}
