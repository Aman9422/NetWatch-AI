/**
 * "Analyze Event Sequence" for one alert (M25).
 *
 * Sits directly after the M24 alert-analysis panel, because both explain the same
 * evidence and the operator should be able to move from one reading to the other
 * without leaving the page.
 *
 * **Availability is `useAiStatus`, not a new vocabulary.** The four M23 states are
 * the only ones that exist: `disabled`, `unreachable`, `model_missing`, `ready`.
 * The action is enabled for `ready` and the reason is shown for the other three,
 * so two places do not disagree about whether the model can run.
 *
 * **A `422` here is a fact about the evidence, not the operator's mistake.** The
 * backend answers `422` when the anchor has no usable timestamp, or when too few
 * related records exist to describe a sequence at all. Both are rendered as
 * statements about what could not be established - with the backend's own sentence
 * - rather than as "invalid request", which would blame the person who clicked.
 *
 * **A busy runtime is a rendered condition, not a retry loop.** One generation slot
 * means a second request gets `409`. Queuing automatically would turn one slow
 * generation into several, and the model is the scarce resource.
 */

import { useState } from 'react'
import { GitBranch, ListOrdered, RefreshCw, TriangleAlert } from 'lucide-react'
import { C, tint } from '@/lib/tokens'
import { useAiStatus, useSequenceAnalysis } from '@/hooks'
import type { AiState } from '@/types'
import type { ApiError } from '@/services'
import { AiSequenceView, SequenceCoverageLine } from './AiSequenceView'

/** A short explanation for a state that cannot run an analysis. */
function blockedReason(state: AiState): string {
  switch (state) {
    case 'disabled':
      return 'Local AI is disabled. Set LLM_ENABLED=true and name an installed model in LLM_MODEL.'
    case 'unreachable':
      return 'The local model runtime is not answering. Start Ollama and try again.'
    case 'model_missing':
      return 'The configured model is not installed in the runtime. Pull it with `ollama pull` and try again.'
    default:
      return ''
  }
}

/**
 * Explain a failed sequence request in the terms this feature cares about.
 *
 * Three conditions have three different meanings and are kept apart: a `422` is
 * the evidence not forming a sequence, a `409` is the single generation slot, and a
 * `503` is the runtime or the model. Anything else uses the backend's own
 * sanitised sentence rather than a client-invented one.
 */
function failureMessage(error: ApiError): string {
  if (error.kind === 'validation') {
    return `A sequence could not be established for this alert. ${error.userMessage} This is a fact about the stored records, not a fault in the request.`
  }
  if (error.kind === 'conflict') {
    return 'Another local generation is already running. Only one runs at a time on this hardware, so this request was refused rather than queued. Try again when it finishes.'
  }
  if (error.kind === 'not_found') {
    return 'This alert no longer exists on the backend, so its sequence cannot be assembled.'
  }
  return error.userMessage
}

/** What {@link AiSequencePanel} takes. */
export interface AiSequencePanelProps {
  readonly alertId: number
}

/** Render the sequence action, its states, and the analysis itself. */
export function AiSequencePanel({ alertId }: AiSequencePanelProps) {
  const ai = useAiStatus()
  const resource = useSequenceAnalysis()
  const [hasRun, setHasRun] = useState(false)

  const state = ai.state
  const canAnalyze = state === 'ready' && !resource.isRunning
  const result = resource.result

  const run = () => {
    setHasRun(true)
    void resource.run(alertId)
  }

  return (
    <div
      className="rounded-2xl border p-5 space-y-4"
      style={{ backgroundColor: C.card, borderColor: C.border }}
    >
      <div className="flex items-start justify-between gap-3 flex-wrap">
        <div className="min-w-0">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <GitBranch size={15} style={{ color: C.purple }} />
            Analyze Event Sequence
          </h3>
          <p className="text-xs mt-1 max-w-xl" style={{ color: C.faint }}>
            Explains the bounded sequence of records the backend has already selected, ordered and
            related around this alert. Advisory assistance - a nearby event is not automatically
            related, and a sequence of events is not automatically an attack.
          </p>
        </div>

        <button
          onClick={run}
          disabled={!canAnalyze}
          className="flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-semibold transition-opacity disabled:opacity-40 shrink-0"
          style={{ backgroundColor: tint(C.purple, 0.16), color: C.purple }}
        >
          {resource.isRunning ? (
            <RefreshCw size={13} className="animate-spin" />
          ) : (
            <ListOrdered size={13} />
          )}
          {resource.isRunning
            ? 'Building sequence...'
            : result === null
              ? 'Analyze Event Sequence'
              : 'Re-analyze Sequence'}
        </button>
      </div>

      {/* Why the action is unavailable, when it is. Shown instead of a bare disabled
          button, so the operator knows what to change rather than only that it is off. */}
      {state !== null && state !== 'ready' && (
        <p
          className="flex items-start gap-1.5 text-xs rounded-xl p-2.5"
          style={{ backgroundColor: tint(C.warning, 0.1), color: C.warning }}
        >
          <TriangleAlert size={12} className="mt-0.5 shrink-0" />
          {blockedReason(state)}
        </p>
      )}

      {state === null && ai.isInitialLoading && (
        <p className="text-xs" style={{ color: C.faint }}>
          Checking whether local AI is available...
        </p>
      )}

      {resource.error !== null && (
        <p
          className="flex items-start gap-1.5 text-xs rounded-xl p-2.5"
          style={{ backgroundColor: tint(C.danger, 0.1), color: C.danger }}
        >
          <TriangleAlert size={12} className="mt-0.5 shrink-0" />
          {failureMessage(resource.error)}
        </p>
      )}

      {resource.isRunning && (
        <p className="text-xs" style={{ color: C.muted }}>
          Retrieving the bounded window of related records and generating an analysis. This is a
          larger reply than a single-alert analysis and can take up to a minute on a local model.
        </p>
      )}

      {/* Before the first run, and after a failure with no prior result, there is
          nothing to show. After a success the previous analysis stays visible while a
          re-analysis runs, so the operator does not lose their reading of it. */}
      {result === null && !resource.isRunning && !hasRun && (
        <p className="text-xs" style={{ color: C.faint }}>
          No sequence analysis yet. The action above asks the local model to explain the ordered
          records the backend retrieved around this alert.
        </p>
      )}

      {result !== null && (
        <div className="pt-4 border-t space-y-3" style={{ borderColor: C.border }}>
          <SequenceCoverageLine result={result} />
          <AiSequenceView result={result} />
        </div>
      )}
    </div>
  )
}
