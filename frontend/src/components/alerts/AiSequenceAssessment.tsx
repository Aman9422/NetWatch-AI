/**
 * What the sequence analysis establishes and what it does not (M25).
 *
 * Three blocks that must never be merged, because merging them is how an advisory
 * output starts reading as a verdict:
 *
 * * **Assessment limitations** — what the sequence does and does not prove.
 * * **Confidence basis** — a qualitative argument from evidence quality, never a
 *   number. There is no percentage anywhere in this milestone.
 * * **The fixed disclaimer** — the sentence the API, this page and the
 *   documentation share, so they cannot drift apart.
 *
 * The disclaimer is rendered last and in the faintest register on purpose. It is
 * not decoration: it is the one part of the payload that is a constant rather than
 * a generated claim, and it states what the whole panel is.
 */

import { AlertTriangle, HelpCircle, Info } from 'lucide-react'
import { C } from '@/lib/tokens'
import type { AiSequenceAnalysis } from '@/types'
import { Prose, Section } from './sequencePrimitives'

/** What {@link AiSequenceAssessment} takes. */
export interface AiSequenceAssessmentProps {
  readonly analysis: AiSequenceAnalysis
  readonly disclaimer: string
  /** What the runtime reported, so a slow or truncated generation is visible. */
  readonly runtime: {
    readonly model: string
    readonly outputTokens: number
    readonly doneReason: string
  }
}

/** Render the limitations, the confidence basis, and the disclaimer. */
export function AiSequenceAssessment({
  analysis,
  disclaimer,
  runtime,
}: AiSequenceAssessmentProps) {
  return (
    <div className="space-y-5">
      <Section icon={<AlertTriangle size={12} />} title="Assessment limitations">
        <Prose text={analysis.assessment_limitations} />
      </Section>

      {analysis.confidence_basis !== '' && (
        <Section
          icon={<HelpCircle size={12} />}
          title="Confidence basis"
          note="Argued from evidence completeness, relationship strength and source availability. No percentage is given, because a model's certainty is not a measurement."
        >
          <p className="text-sm leading-relaxed wrap-break-word" style={{ color: C.muted }}>
            {analysis.confidence_basis}
          </p>
        </Section>
      )}

      <p className="flex items-center gap-1.5 text-[11px]" style={{ color: C.dim }}>
        <Info size={11} />
        {runtime.model || 'local model'} · {runtime.outputTokens} token
        {runtime.outputTokens === 1 ? '' : 's'}
        {runtime.doneReason === 'length' && ' · truncated by the output budget'}
      </p>

      <p
        className="text-xs leading-relaxed pt-3 border-t"
        style={{ color: C.faint, borderColor: C.border }}
      >
        {disclaimer}
      </p>
    </div>
  )
}
