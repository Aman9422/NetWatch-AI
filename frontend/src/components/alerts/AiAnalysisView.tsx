/**
 * Render one validated alert analysis (M24).
 *
 * Presentational only: it takes a payload that the backend has already validated
 * and draws it. No request, no derivation, no repair.
 *
 * **Facts and hypotheses are drawn differently, deliberately.** Verified
 * observations appear with their citation in a mono face, because each one rests
 * on a record the analysis was given. Possible explanations are drawn in a muted,
 * unnumbered list under a heading that says they are hypotheses — never as
 * findings. A reader must be able to tell which is which without reading the
 * prose carefully.
 *
 * **Every gap is named separately.** Truncation, an unreadable correlation source,
 * a missing baseline and a missing risk explanation are four different facts, and
 * collapsing them into one "some data unavailable" line is exactly the ambiguity
 * this milestone exists to remove. Each gets its own line.
 *
 * **There is no confidence percentage.** The reply carries a qualitative basis
 * and nothing numeric, because a model's certainty is not a measurement.
 */

import { AlertTriangle, CheckCircle2, FileQuestion, HelpCircle, Search, ShieldAlert } from 'lucide-react'
import { C, tint } from '@/lib/tokens'
import type { AiAlertAnalysis, AiEvidenceCompleteness } from '@/types'

/** A section heading with an icon, shared by every block below. */
function Section({ icon, title, children }: {
  icon: React.ReactNode
  title: string
  children: React.ReactNode
}) {
  return (
    <section className="space-y-2">
      <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide"
        style={{ color: C.faint }}>
        {icon}
        {title}
      </h4>
      {children}
    </section>
  )
}

/** A paragraph of plain analysis prose. */
function Prose({ text }: { text: string }) {
  return <p className="text-sm leading-relaxed wrap-break-word" style={{ color: C.text }}>{text}</p>
}

/** A bulleted list, used for the three array-valued hypothesis/recommendation blocks. */
function Bullets({ items, color }: { items: readonly string[]; color: string }) {
  return (
    <ul className="space-y-1.5">
      {items.map((item, index) => (
        <li key={index} className="flex items-start gap-2 text-sm leading-relaxed wrap-break-word"
          style={{ color: C.muted }}>
          <span className="mt-1.5 w-1 h-1 rounded-full shrink-0" style={{ backgroundColor: color }} />
          {item}
        </li>
      ))}
    </ul>
  )
}

/**
 * Name every source the analysis could not read.
 *
 * Only the states that mean "could not be read" are listed. An `empty` source is
 * *not* a gap: it was read and held nothing, and saying otherwise would turn a
 * fact about this system into a claim about the network.
 */
function Gaps({ completeness, dropped }: {
  completeness: AiEvidenceCompleteness
  dropped: readonly string[]
}) {
  const unreadable = completeness.unavailable_sources
  if (unreadable.length === 0 && !completeness.truncated && dropped.length === 0) return null
  return (
    <div className="rounded-xl border p-3 space-y-1.5"
      style={{ backgroundColor: tint(C.warning, 0.08), borderColor: tint(C.warning, 0.35) }}>
      <p className="flex items-center gap-1.5 text-xs font-semibold" style={{ color: C.warning }}>
        <AlertTriangle size={12} /> This analysis used a subset of the evidence
      </p>
      {completeness.truncated && (
        <p className="text-xs" style={{ color: C.muted }}>
          {completeness.record_included} of {completeness.record_total} evidence record(s) were
          supplied. The withheld records were not read, so nothing can be concluded from their
          absence.
        </p>
      )}
      {dropped.length > 0 && (
        <p className="text-xs" style={{ color: C.muted }}>
          Section(s) omitted to fit the prompt budget:{' '}
          <span className="mono">{dropped.join(', ')}</span>
        </p>
      )}
      {unreadable.length > 0 && (
        <p className="text-xs" style={{ color: C.muted }}>
          Could not be read:{' '}
          <span className="mono">{unreadable.join(', ')}</span>. Absence of activity cannot be
          concluded from a source that was not read.
        </p>
      )}
    </div>
  )
}

/** What {@link AiAnalysisView} takes. */
export interface AiAnalysisViewProps {
  readonly analysis: AiAlertAnalysis
  readonly completeness: AiEvidenceCompleteness
  readonly droppedSections: readonly string[]
  readonly disclaimer: string
}

/** Render the nine sections of a validated analysis. */
export function AiAnalysisView({
  analysis, completeness, droppedSections, disclaimer,
}: AiAnalysisViewProps) {
  return (
    <div className="space-y-5">
      <Gaps completeness={completeness} dropped={droppedSections} />

      <Section icon={<ShieldAlert size={12} />} title="Executive summary">
        <Prose text={analysis.executive_summary} />
      </Section>

      <Section icon={<Search size={12} />} title="Observed activity">
        <Prose text={analysis.observed_activity} />
      </Section>

      <Section icon={<HelpCircle size={12} />} title="Why it was flagged">
        <Prose text={analysis.why_it_was_flagged} />
      </Section>

      <Section icon={<CheckCircle2 size={12} />} title="Verified evidence">
        {analysis.verified_evidence.length === 0 ? (
          <p className="text-sm" style={{ color: C.muted }}>
            This analysis cited no verified observations. That is the analyst declining to make a
            claim rather than a claim that nothing was observed.
          </p>
        ) : (
          <ul className="space-y-2">
            {analysis.verified_evidence.map((observation, index) => (
              <li key={index} className="rounded-xl border p-3 space-y-1"
                style={{ backgroundColor: C.panel, borderColor: C.border }}>
                <p className="text-sm leading-relaxed wrap-break-word" style={{ color: C.text }}>
                  {observation.description}
                </p>
                <p className="text-xs mono wrap-break-word" style={{ color: C.accent }}>
                  {observation.evidence_reference}
                  {observation.observed_at !== null && (
                    <span style={{ color: C.faint }}> · {observation.observed_at}</span>
                  )}
                </p>
              </li>
            ))}
          </ul>
        )}
      </Section>

      {analysis.possible_explanations.length > 0 && (
        <Section icon={<FileQuestion size={12} />} title="Possible explanations — hypotheses, not findings">
          <Bullets items={analysis.possible_explanations} color={C.purple} />
        </Section>
      )}

      {analysis.unknowns.length > 0 && (
        <Section icon={<AlertTriangle size={12} />} title="Unknowns and limitations">
          <Bullets items={analysis.unknowns} color={C.warning} />
        </Section>
      )}

      {analysis.recommended_investigation.length > 0 && (
        <Section icon={<Search size={12} />} title="Recommended investigation steps — read only">
          <Bullets items={analysis.recommended_investigation} color={C.info} />
        </Section>
      )}

      <Section icon={<AlertTriangle size={12} />} title="Assessment limitations">
        <Prose text={analysis.assessment_limitations} />
      </Section>

      {analysis.confidence_basis.length > 0 && (
        <Section icon={<HelpCircle size={12} />} title="Confidence basis">
          <p className="text-sm leading-relaxed wrap-break-word" style={{ color: C.muted }}>
            {analysis.confidence_basis}
          </p>
        </Section>
      )}

      <p className="text-xs leading-relaxed pt-3 border-t" style={{ color: C.faint, borderColor: C.border }}>
        {disclaimer}
      </p>
    </div>
  )
}

/** A one-line coverage summary, for the collapsed state. */
export function CoverageLine({ completeness }: { completeness: AiEvidenceCompleteness }) {
  return (
    <span className="text-xs" style={{ color: C.faint }}>
      {completeness.record_included} of {completeness.record_total} evidence record(s)
      {completeness.truncated ? ' · truncated' : ''}
    </span>
  )
}
