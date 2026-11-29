/**
 * The two claim-bearing sections of a sequence analysis (M25).
 *
 * Both draw a claim alongside the records that support it, and both are kept out
 * of {@link AiSequenceView} because each has a rule the other does not:
 *
 * * **A key observation** is a pattern the supplied records demonstrate, so its
 *   reference list is its evidence and the section says so.
 * * **A relationship claim** explains a classification the *backend* made. The
 *   strength badge here is therefore derived from the claim's word but coerced in
 *   one direction only — an unrecognised string becomes `unknown`, never stronger.
 *   The model was instructed not to upgrade a relationship; this is where that
 *   instruction is enforced on the rendering side rather than merely trusted.
 */

import { Link2, Search } from 'lucide-react'
import { C } from '@/lib/tokens'
import type { AiSequenceAnalysis } from '@/types'
import { Badge } from './AiSequenceEventCard'
import {
  claimStrength,
  References,
  Section,
} from './sequencePrimitives'
import { strengthColor, strengthLabel } from './sequenceLabels'

/**
 * Key observations, each with the records that support it.
 *
 * An empty list renders nothing rather than an "none found" placeholder: the
 * analysis declining to name a pattern is not a claim that no pattern exists, and
 * a placeholder would read as one.
 */
export function SequenceObservations({ analysis }: { analysis: AiSequenceAnalysis }) {
  if (analysis.key_observations.length === 0) return null
  return (
    <Section
      icon={<Search size={12} />}
      title="Key observations"
      note="Each is a pattern the supplied records demonstrate, with the records that support it."
    >
      <ul className="space-y-2">
        {analysis.key_observations.map((observation, index) => (
          <li
            key={index}
            className="rounded-xl border p-3 space-y-1.5"
            style={{ backgroundColor: C.panel, borderColor: C.border }}
          >
            <p className="text-sm leading-relaxed wrap-break-word" style={{ color: C.text }}>
              {observation.statement}
            </p>
            <References references={observation.evidence_references} />
          </li>
        ))}
      </ul>
    </Section>
  )
}

/**
 * Relationship claims, each showing the backend's strength rather than the model's.
 *
 * When the model wrote a word this application does not recognise, the raw word is
 * shown beside the coerce badge. Hiding it would lose the fact that the model
 * produced something outside the vocabulary — which is itself worth seeing.
 */
export function SequenceRelationships({ analysis }: { analysis: AiSequenceAnalysis }) {
  if (analysis.relationship_analysis.length === 0) return null
  return (
    <Section
      icon={<Link2 size={12} />}
      title="Relationship analysis"
      note="The strength shown is the backend's classification. The analysis may explain it; it cannot change it."
    >
      <ul className="space-y-2">
        {analysis.relationship_analysis.map((claim, index) => {
          const strength = claimStrength(claim.relationship_strength)
          const raw = claim.relationship_strength.trim().toLowerCase()
          const unrecognised = claim.relationship_strength !== '' && raw !== strength
          return (
            <li
              key={index}
              className="rounded-xl border p-3 space-y-1.5"
              style={{ backgroundColor: C.panel, borderColor: C.border }}
            >
              <div className="flex items-center gap-2 flex-wrap">
                <Badge label={strengthLabel(strength)} color={strengthColor(strength)} />
                {unrecognised && (
                  <span className="text-[10px] mono" style={{ color: C.dim }}>
                    the analysis wrote: {claim.relationship_strength}
                  </span>
                )}
              </div>
              <p className="text-sm leading-relaxed wrap-break-word" style={{ color: C.text }}>
                {claim.statement}
              </p>
              <References references={claim.evidence_references} />
            </li>
          )
        })}
      </ul>
    </Section>
  )
}
