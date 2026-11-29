/**
 * Shared presentation primitives for the sequence analysis (M25).
 *
 * Extracted so the summary, the claim lists and the limitations block draw a
 * heading, a paragraph and a bullet list identically. The alternative - each
 * section rolling its own spacing - is how a ten-section view ends up with four
 * different heading sizes and a reader who cannot tell where one claim ends.
 *
 * **There is no confidence percentage here.** The reply carries a qualitative
 * basis and nothing numeric, because a model's certainty is not a measurement.
 * Nothing in this module can render one.
 */

import { C } from '@/lib/tokens'
import type { AiRelationshipStrength } from '@/types'

/** The four strengths, so an unrecognised string can be told apart from a known one. */
const KNOWN_STRENGTHS: readonly string[] = ['direct', 'strong', 'contextual', 'unknown']

/** A section heading with an icon and an optional one-line explanation. */
export function Section({ icon, title, note, children }: {
  icon: React.ReactNode
  title: string
  note?: string
  children: React.ReactNode
}) {
  return (
    <section className="space-y-2">
      <div>
        <h4
          className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide"
          style={{ color: C.faint }}
        >
          {icon}
          {title}
        </h4>
        {note !== undefined && (
          <p className="text-[11px] mt-0.5" style={{ color: C.dim }}>{note}</p>
        )}
      </div>
      {children}
    </section>
  )
}

/** A paragraph of plain analysis prose. */
export function Prose({ text }: { text: string }) {
  return (
    <p className="text-sm leading-relaxed wrap-break-word" style={{ color: C.text }}>
      {text}
    </p>
  )
}

/** A bulleted list, used for the hypothesis and recommendation blocks. */
export function Bullets({ items, color }: { items: readonly string[]; color: string }) {
  return (
    <ul className="space-y-1.5">
      {items.map((item, index) => (
        <li
          key={index}
          className="flex items-start gap-2 text-sm leading-relaxed wrap-break-word"
          style={{ color: C.muted }}
        >
          <span
            className="mt-1.5 w-1 h-1 rounded-full shrink-0"
            style={{ backgroundColor: color }}
          />
          {item}
        </li>
      ))}
    </ul>
  )
}

/** Render one list of cited event references. */
function ReferenceList({ references }: { references: readonly string[] }) {
  return <>{references.join(' \u00b7 ')}</>
}

/**
 * The references supporting one claim.
 *
 * A claim with no reference is said to rest on no supplied record rather than
 * being drawn as though the omission were not there - that absence is itself
 * information about how much weight the claim can bear.
 */
export function References({ references }: { references: readonly string[] }) {
  if (references.length === 0) {
    return (
      <p className="text-[11px]" style={{ color: C.dim }}>
        This claim cited no reference, so it rests on no supplied record.
      </p>
    )
  }
  return (
    <p className="text-[11px] mono wrap-break-word" style={{ color: C.accent }}>
      <ReferenceList references={references} />
    </p>
  )
}

/**
 * The strength a relationship claim may be drawn with.
 *
 * Returns the claim's own word when it is one of the four, and `unknown` when it
 * is not. The coercion runs in the safe direction only: an unrecognised string
 * becomes the weakest classification, never a stronger one. The model was told it
 * could not upgrade a relationship, and this is where that instruction is enforced
 * on the rendering side rather than trusted.
 */
export function claimStrength(value: string): AiRelationshipStrength {
  const normalised = value.trim().toLowerCase()
  return KNOWN_STRENGTHS.includes(normalised)
    ? (normalised as AiRelationshipStrength)
    : 'unknown'
}
