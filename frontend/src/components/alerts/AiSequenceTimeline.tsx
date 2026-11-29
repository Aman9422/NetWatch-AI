/**
 * The backend-ordered timeline and the records kept out of it (M25).
 *
 * **The order is the backend's, not the model's.** M25 returns two things that
 * look like a timeline: `events`, which the server selected and sorted, and
 * `analysis.timeline`, which is the model's statements *about* those events. This
 * module draws `events` and joins the model's statements onto them by `event_id`.
 * A page that ordered itself from the model's list would be rendering the one
 * thing the model was explicitly told it could not do — reorder the sequence.
 *
 * **A statement is not the record.** The row's timestamp, type, relationship and
 * identifier come from the backend's evidence. The sentence beneath it is the
 * model's, drawn in a muted register under a label saying so. Returning the two in
 * one visual style would let a hypothesis inherit the authority of a stored fact.
 *
 * **An event with no statement is still drawn.** The model is not required to
 * comment on every record, and omitting the silent ones would make the timeline
 * disagree with the evidence it claims to describe.
 *
 * **An undated record is never placed in the order.** It has no usable timestamp,
 * so putting it first or last would invent a position the record does not support.
 * It is listed separately, and the reason is said out loud.
 */

import { AlertTriangle, ArrowDown, Clock } from 'lucide-react'
import { C, tint } from '@/lib/tokens'
import { formatTimestamp, UNKNOWN_TEXT } from '@/lib/format'
import type { AiSequenceEvent } from '@/types'
import { EventBadges, EventDetails, RelationshipBasis } from './AiSequenceEventCard'

/** What {@link AiSequenceTimeline} takes. */
export interface AiSequenceTimelineProps {
  /** The backend-ordered events. This list's order is rendered verbatim. */
  readonly events: readonly AiSequenceEvent[]
  /** The model's statements, keyed by the event id each one is about. */
  readonly statements: ReadonlyMap<string, string>
  /** Record ids withheld to fit the evidence budget. Disclosed, never drawn. */
  readonly droppedEvents: readonly string[]
}

/** When a record was observed, including a connection's extent. */
function EventTime({ event }: { event: AiSequenceEvent }) {
  return (
    <span
      className="flex items-center gap-1 text-[11px] mono ml-auto shrink-0"
      style={{ color: C.faint }}
    >
      <Clock size={10} />
      {formatTimestamp(event.observed_at)}
      {event.end_at !== null && (
        <span>{'\u2192'} {formatTimestamp(event.end_at)}</span>
      )}
    </span>
  )
}

/** One row of the ordered timeline. */
function TimelineRow({
  event,
  statement,
}: {
  event: AiSequenceEvent
  statement: string | undefined
}) {
  return (
    <li className="relative pl-6">
      <span
        className="absolute left-0 top-3 w-2.5 h-2.5 rounded-full"
        style={{ backgroundColor: C.accent, boxShadow: `0 0 0 4px ${tint(C.accent, 0.12)}` }}
        aria-hidden
      />
      <div
        className="rounded-xl border p-3 space-y-1.5"
        style={{ backgroundColor: C.panel, borderColor: C.border }}
      >
        <div className="flex items-center gap-2 flex-wrap">
          <EventBadges event={event} />
          <EventTime event={event} />
        </div>

        <RelationshipBasis event={event} />
        <EventDetails details={event.details} />

        {statement !== undefined && (
          <p
            className="text-xs leading-relaxed wrap-break-word pt-1.5 border-t"
            style={{ color: C.muted, borderColor: C.border }}
          >
            <span className="text-[10px] uppercase tracking-wide mr-1.5" style={{ color: C.dim }}>
              AI explanation
            </span>
            {statement}
          </p>
        )}
      </div>
    </li>
  )
}

/** Render the ordered timeline, with the truncation disclosure beneath it. */
export function AiSequenceTimeline({
  events,
  statements,
  droppedEvents,
}: AiSequenceTimelineProps) {
  if (events.length === 0) {
    return (
      <p className="text-sm" style={{ color: C.muted }}>
        The backend placed no dated record in this sequence.
      </p>
    )
  }

  return (
    <div className="space-y-3">
      <ol className="space-y-2.5">
        {events.map((event) => (
          <TimelineRow
            key={event.event_id}
            event={event}
            statement={statements.get(event.event_id)}
          />
        ))}
      </ol>

      <p className="flex items-center gap-1.5 text-[11px] pl-1" style={{ color: C.dim }}>
        <ArrowDown size={10} />
        Ordered by the backend from recorded timestamps. The AI explained this order; it did not
        produce it.
      </p>

      {droppedEvents.length > 0 && (
        <p
          className="flex items-start gap-1.5 text-xs rounded-xl p-2.5"
          style={{ backgroundColor: tint(C.warning, 0.08), color: C.warning }}
        >
          <AlertTriangle size={12} className="mt-0.5 shrink-0" />
          <span>
            {droppedEvents.length} record(s) were withheld from the model to fit the evidence
            budget: <span className="mono">{droppedEvents.join(', ')}</span>. Their absence from
            the analysis is not evidence that nothing happened.
          </span>
        </p>
      )}
    </div>
  )
}

/** Render records with no usable timestamp, explicitly outside the order. */
export function AiSequenceUndated({ events }: { events: readonly AiSequenceEvent[] }) {
  if (events.length === 0) return null
  return (
    <section className="space-y-2">
      <h4
        className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide"
        style={{ color: C.faint }}
      >
        <AlertTriangle size={12} />
        Undated records — not placed in the order
      </h4>
      <p className="text-xs leading-relaxed" style={{ color: C.muted }}>
        These records carry no usable timestamp, so they could not be positioned in time. They are
        listed separately rather than placed at the start or the end of the sequence, which would
        invent an order the records do not support.
      </p>
      <ul className="space-y-2">
        {events.map((event) => (
          <li
            key={event.event_id}
            className="rounded-xl border p-3 space-y-1.5"
            style={{ backgroundColor: C.panel, borderColor: C.border }}
          >
            <div className="flex items-center gap-2 flex-wrap">
              <EventBadges event={event} />
              <span className="text-[11px] mono ml-auto shrink-0" style={{ color: C.faint }}>
                {UNKNOWN_TEXT} timestamp
              </span>
            </div>
            <RelationshipBasis event={event} />
            <EventDetails details={event.details} />
          </li>
        ))}
      </ul>
    </section>
  )
}
