/**
 * One event's stored facts, and the badges that classify it (M25).
 *
 * Extracted so the ordered timeline and the undated list draw a record
 * **identically**. Two implementations would drift: one would gain the interval
 * span, the other a different badge order, and a reader comparing a dated record
 * with an undated one would be comparing the renderer rather than the records.
 *
 * **The badges are the backend's, never the model's.** The relationship strength
 * shown here comes from `event.relationship.strength`, which the collector
 * classified before the prompt was built. The model's prose appears only in
 * {@link AiSequenceTimeline}, labelled as explanation, and cannot change a badge.
 *
 * **A detail value is rendered as stored.** `details` is a bounded dict the server
 * filled from fields the source record actually has — an anomaly has no address, a
 * connection has no counters — so this component iterates whatever it was given
 * rather than assuming a schema. A field the record did not carry is simply absent
 * rather than rendered as a zero.
 */

import { C } from '@/lib/tokens'
import type { AiSequenceEvent } from '@/types'
import {
  badgeBackground,
  detailKeyLabel,
  detailValue,
  eventTypeColor,
  eventTypeLabel,
  strengthColor,
  strengthLabel,
} from './sequenceLabels'

/** A small coloured pill. */
export function Badge({ label, color }: { label: string; color: string }) {
  return (
    <span
      className="text-[10px] font-semibold px-2 py-0.5 rounded-full whitespace-nowrap"
      style={{ backgroundColor: badgeBackground(color), color }}
    >
      {label}
    </span>
  )
}

/** An event's reference, type and relationship badges. */
export function EventBadges({ event }: { event: AiSequenceEvent }) {
  return (
    <>
      <span className="text-[11px] font-semibold mono" style={{ color: C.accent }}>
        {event.event_id}
      </span>
      <Badge label={eventTypeLabel(event.event_type)} color={eventTypeColor(event.event_type)} />
      <Badge
        label={strengthLabel(event.relationship.strength)}
        color={strengthColor(event.relationship.strength)}
      />
    </>
  )
}

/**
 * Why this record was included, in the backend's own words.
 *
 * The basis is drawn in the strength's colour so the reader can see at a glance
 * that "exact_device_key_match" (green) and "shared_ip_address" (amber) are not
 * the same kind of evidence — which is the distinction the whole milestone exists
 * to make visible.
 */
export function RelationshipBasis({ event }: { event: AiSequenceEvent }) {
  const color = strengthColor(event.relationship.strength)
  return (
    <p className="text-[11px]" style={{ color: C.faint }}>
      Included because:{' '}
      <span className="mono" style={{ color }}>
        {event.relationship.basis || 'the backend stated no basis'}
      </span>
      {event.relationship.type !== '' && (
        <>
          {' · relation type '}
          <span className="mono">{event.relationship.type}</span>
        </>
      )}
    </p>
  )
}

/** The event's stored fields, as a bounded key/value grid. */
export function EventDetails({ details }: { details: Readonly<Record<string, unknown>> }) {
  const entries = Object.entries(details)
  if (entries.length === 0) {
    return (
      <p className="text-[11px] mt-1.5" style={{ color: C.dim }}>
        This record carried no additional stored fields.
      </p>
    )
  }
  return (
    <dl className="grid grid-cols-2 gap-x-4 gap-y-1 mt-1.5">
      {entries.map(([key, value]) => (
        <div key={key} className="min-w-0 flex items-baseline gap-1.5">
          <dt className="text-[10px] shrink-0" style={{ color: C.dim }}>
            {detailKeyLabel(key)}
          </dt>
          <dd
            className="text-[11px] mono truncate"
            style={{ color: C.muted }}
            title={detailValue(value)}
          >
            {detailValue(value)}
          </dd>
        </div>
      ))}
    </dl>
  )
}
