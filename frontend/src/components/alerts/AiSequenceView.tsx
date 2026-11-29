/**
 * Render one validated sequence analysis (M25).
 *
 * Presentational only: it takes a payload the backend already selected, ordered,
 * classified and citation-checked, and draws it. No request, no repair.
 *
 * **Two orderings meet here and only one of them is rendered.** `result.events` is
 * the backend's ordered evidence; `result.analysis.timeline` is the model's
 * statements about those events. This component builds a map from the second and
 * hands it to {@link AiSequenceTimeline}, which draws the first. The result is a
 * timeline whose order is the server's and whose commentary is the model's — the
 * only arrangement in which both claims stay true.
 *
 * **Coverage is drawn before the analysis.** A reader who meets "no anomalies were
 * found" has to know whether the anomaly source was read and empty or not read at
 * all before that sentence means anything. Putting the completeness block first
 * makes the distinction available before any conclusion is drawn from it.
 *
 * **A `422` never reaches here.** It is a fact about the evidence — no anchor
 * timestamp, too few related records — and the panel states it in those terms
 * instead of rendering a half-empty analysis.
 */

import { useMemo } from 'react'
import { AlertTriangle, HelpCircle, ListOrdered, ShieldAlert, Sparkles } from 'lucide-react'
import { C } from '@/lib/tokens'
import { formatRelative } from '@/lib/format'
import type { AiSequenceResult } from '@/types'
import { AiSequenceCoverage } from './AiSequenceCoverage'
import { AiSequenceTimeline, AiSequenceUndated } from './AiSequenceTimeline'
import { SequenceObservations, SequenceRelationships } from './AiSequenceClaims'
import { AiSequenceAssessment } from './AiSequenceAssessment'
import { Bullets, Prose, Section } from './sequencePrimitives'

/** What {@link AiSequenceView} takes. */
export interface AiSequenceViewProps {
  readonly result: AiSequenceResult
}

/** Index the model's timeline statements by the event id each one is about. */
function statementsById(result: AiSequenceResult): ReadonlyMap<string, string> {
  const map = new Map<string, string>()
  for (const entry of result.analysis.timeline) {
    // The backend validated every id, so a duplicate report is unusual rather than
    // impossible. Keeping the first statement preserves the model's own lead-in
    // rather than letting a later repetition silently overwrite it.
    if (!map.has(entry.event_id)) map.set(entry.event_id, entry.statement)
  }
  return map
}

/** Render the whole sequence analysis, in reading order. */
export function AiSequenceView({ result }: AiSequenceViewProps) {
  const statements = useMemo(() => statementsById(result), [result])
  const { analysis } = result

  return (
    <div className="space-y-5">
      <AiSequenceCoverage
        window={result.window}
        completeness={result.completeness}
        sources={result.sources}
        deviceKey={result.device_key}
        deviceBasis={result.device_basis}
      />

      <Section icon={<ShieldAlert size={12} />} title="Executive summary">
        <Prose text={analysis.executive_summary} />
      </Section>

      <Section
        icon={<ListOrdered size={12} />}
        title="Timeline"
        note="Ordered by the backend from recorded timestamps. The explanation under each record is the analysis's; the record itself is not."
      >
        <AiSequenceTimeline
          events={result.events}
          statements={statements}
          droppedEvents={result.dropped_events}
        />
      </Section>

      <AiSequenceUndated events={result.undated_events} />

      <SequenceObservations analysis={analysis} />
      <SequenceRelationships analysis={analysis} />

      {analysis.possible_patterns.length > 0 && (
        <Section
          icon={<Sparkles size={12} />}
          title="Possible behavioural patterns — hypotheses, not findings"
        >
          <Bullets items={analysis.possible_patterns} color={C.purple} />
        </Section>
      )}

      {analysis.changes_and_anomalies.length > 0 && (
        <Section
          icon={<AlertTriangle size={12} />}
          title="Changes and anomalies"
          note="Only from supplied anomaly and behavioural records."
        >
          <Bullets items={analysis.changes_and_anomalies} color={C.info} />
        </Section>
      )}

      {analysis.unknowns.length > 0 && (
        <Section
          icon={<HelpCircle size={12} />}
          title="Unknowns and evidence gaps"
          note="Each missing fact is named separately, because they are not the same absence."
        >
          <Bullets items={analysis.unknowns} color={C.warning} />
        </Section>
      )}

      {analysis.recommended_investigation.length > 0 && (
        <Section
          icon={<ListOrdered size={12} />}
          title="Recommended investigation steps — read only"
        >
          <Bullets items={analysis.recommended_investigation} color={C.info} />
        </Section>
      )}

      <AiSequenceAssessment
        analysis={analysis}
        disclaimer={result.disclaimer}
        runtime={{
          model: result.model,
          outputTokens: result.output_tokens,
          doneReason: result.done_reason,
        }}
      />
    </div>
  )
}

/** A one-line coverage summary, drawn above the analysis in the panel. */
export function SequenceCoverageLine({ result }: { result: AiSequenceResult }) {
  const { completeness } = result
  return (
    <p className="text-xs" style={{ color: C.faint }}>
      {completeness.events_included} of {completeness.events_total} record(s)
      {completeness.events_truncated ? ' · truncated' : ''}
      {completeness.undated_events > 0
        ? ` · ${completeness.undated_events} undated`
        : ''}
      {' · '}
      {result.model || 'local model'}
      {' · '}
      {formatRelative(result.generated_at)}
    </p>
  )
}
