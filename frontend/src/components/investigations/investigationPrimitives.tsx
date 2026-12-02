/**
 * The small, shared pieces of the investigation UI (M26 section 10).
 *
 * Three badges and a labelled figure, each binding one backend vocabulary to one
 * shade. They live here rather than in a page so the listing, the workspace and
 * the comparison view cannot disagree about what `under_review` looks like — the
 * mistake `AlertLifecycleActions` was written to prevent for alerts.
 *
 * **Nothing here states a verdict.** An investigation priority is the operator's
 * own triage, and a relationship strength is the backend's classification; neither
 * is a security conclusion, and the colours are chosen so neither reads as one.
 */

import type { ReactNode } from 'react'
import { C, tint, RELATIONSHIP_STRENGTH_COLORS } from '@/lib/tokens'
import {
  INVESTIGATION_PRIORITY_COLORS,
  INVESTIGATION_STATUS_COLORS,
} from '@/lib/tokens'

/** A readable label for a snake_case backend value. */
export function humanLabel(value: string): string {
  return value
    .split('_')
    .map(word => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ')
}

/** One pill, in a shade derived from a colour. */
export function Pill({
  text,
  color,
  title,
}: {
  text: string
  color: string
  title?: string
}) {
  return (
    <span
      title={title}
      className="text-xs font-semibold px-2 py-0.5 rounded-full whitespace-nowrap"
      style={{ backgroundColor: tint(color, 0.12), color }}
    >
      {text}
    </span>
  )
}

/** The lifecycle state of one investigation. */
export function InvestigationStatusBadge({ status }: { status: string }) {
  const color = INVESTIGATION_STATUS_COLORS[status] ?? C.muted
  return (
    <Pill
      text={humanLabel(status)}
      color={color}
      title="The investigation's own lifecycle state. It is operator work, not a security verdict."
    />
  )
}

/** The operator's own triage label. */
export function InvestigationPriorityBadge({ priority }: { priority: string }) {
  const color = INVESTIGATION_PRIORITY_COLORS[priority] ?? C.muted
  return (
    <Pill
      text={humanLabel(priority)}
      color={color}
      title="The operator's own priority. Not a computed severity and not a risk score."
    />
  )
}

/** One relationship strength, as the backend classified it. */
export function RelationshipStrengthBadge({ strength }: { strength: string }) {
  const color = RELATIONSHIP_STRENGTH_COLORS[strength] ?? C.muted
  const explanation =
    strength === 'direct'
      ? 'An explicit persisted relationship the backend can point at.'
      : strength === 'strong'
        ? 'A verified identity relationship: the same device key or correlation key.'
        : strength === 'contextual'
          ? 'Included for context only. A shared address does not prove two records concern the same device.'
          : 'In the window, but no relationship could be established.'
  return <Pill text={humanLabel(strength)} color={color} title={explanation} />
}

/** A reading with its own caption, so two figures are never confused. */
export function Figure({
  label,
  value,
  color = C.text,
  hint,
}: {
  label: string
  value: ReactNode
  color?: string
  hint?: string
}) {
  return (
    <div title={hint}>
      <div className="text-xs" style={{ color: C.faint }}>
        {label}
      </div>
      <div className="mono text-sm font-semibold" style={{ color }}>
        {value}
      </div>
    </div>
  )
}

/** A card shell, so every panel on the workspace has the same frame. */
export function Panel({
  title,
  subtitle,
  actions,
  children,
}: {
  title: string
  subtitle?: string
  actions?: ReactNode
  children: ReactNode
}) {
  return (
    <section
      className="rounded-2xl border overflow-hidden"
      style={{
        backgroundColor: C.card,
        borderColor: C.border,
        boxShadow: '0 4px 24px rgba(0,0,0,0.2)',
      }}
    >
      <div
        className="flex items-center justify-between gap-3 px-5 py-3.5 border-b flex-wrap"
        style={{ borderColor: C.border }}
      >
        <div className="min-w-0">
          <h2 className="text-sm font-semibold text-white">{title}</h2>
          {subtitle !== undefined && (
            <p className="text-xs mt-0.5" style={{ color: C.faint }}>
              {subtitle}
            </p>
          )}
        </div>
        {actions}
      </div>
      <div className="p-5">{children}</div>
    </section>
  )
}
