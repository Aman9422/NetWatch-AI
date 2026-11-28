/**
 * "Analyze with AI" for one alert (M24).
 *
 * Sits immediately after the evidence list, because it explains that evidence and
 * is useless without it.
 *
 * **Availability is `useAiStatus`, not a new vocabulary.** The M23 hook already
 * reports exactly four states — `disabled`, `unreachable`, `model_missing`,
 * `ready` — and the action is enabled only for `ready`. Inventing a fifth state, or
 * a local "is it probably up" guess, would mean two places decided whether the
 * model can run and they could disagree. The button is disabled with the reason
 * shown for the other three.
 *
 * **A busy runtime is a rendered condition, not a retry loop.** With one
 * generation slot, a second request gets `409`. The panel says so plainly and
 * leaves the button available for a manual retry: queuing automatically would turn
 * one slow analysis into several, and the model is the scarce resource.
 *
 * **The analysis is drawn as assistance.** It never claims to be a detection, and
 * the disclaimer travels with every rendered payload.
 */

import { useState } from 'react'
import { Brain, RefreshCw, Sparkles, TriangleAlert } from 'lucide-react'
import { C, tint } from '@/lib/tokens'
import { formatRelative } from '@/lib/format'
import { useAiStatus, useAlertAnalysis } from '@/hooks'
import type { AiState } from '@/types'
import type { ApiError } from '@/services'
import { AiAnalysisView } from './AiAnalysisView'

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
 * Explain an `ApiError` in the terms this feature cares about.
 *
 * A `409` is the single generation slot, a `503` is the runtime or the model, and
 * anything else is reported with the backend's own sanitised sentence rather than
 * a client-invented one.
 */
function failureMessage(error: ApiError): string {
  if (error.kind === 'conflict') {
    return 'Another local generation is already running. Only one runs at a time on this hardware, so this request was refused rather than queued. Try again when it finishes.'
  }
  if (error.kind === 'unavailable') {
    return error.message
  }
  return error.message
}

/** What {@link AiAnalystPanel} takes. */
export interface AiAnalystPanelProps {
  readonly alertId: number
}

/** Render the analysis action, its states, and the analysis itself. */
export function AiAnalystPanel({ alertId }: AiAnalystPanelProps) {
  const ai = useAiStatus()
  const resource = useAlertAnalysis()
  const [hasRun, setHasRun] = useState(false)

  const state = ai.state
  const canAnalyze = state === 'ready' && !resource.isRunning
  const result = resource.result

  const run = () => {
    setHasRun(true)
    void resource.run(alertId)
  }

  return (
    <div className="rounded-2xl border p-5 space-y-4"
      style={{ backgroundColor: C.card, borderColor: C.border }}>
      <div className="flex items-start justify-between gap-3 flex-wrap">
        <div className="min-w-0">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-white">
            <Brain size={15} style={{ color: C.purple }} />
            Analyze with AI
          </h3>
          <p className="text-xs mt-1 max-w-xl" style={{ color: C.faint }}>
            Explains this alert from the evidence stored by this system. Advisory assistance —
            it is not a verdict and changes nothing about the alert.
          </p>
        </div>

        <button
          onClick={run}
          disabled={!canAnalyze}
          className="flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-semibold transition-opacity disabled:opacity-40 shrink-0"
          style={{ backgroundColor: tint(C.purple, 0.16), color: C.purple }}
        >
          {resource.isRunning
            ? <RefreshCw size={13} className="animate-spin" />
            : <Sparkles size={13} />}
          {resource.isRunning ? 'Analyzing…' : result === null ? 'Analyze with AI' : 'Re-analyze'}
        </button>
      </div>

      {/* Why the action is unavailable, when it is. Shown instead of a bare disabled
          button, so the operator knows what to change rather than only that it is off. */}
      {state !== null && state !== 'ready' && (
        <p className="flex items-start gap-1.5 text-xs rounded-xl p-2.5"
          style={{ backgroundColor: tint(C.warning, 0.1), color: C.warning }}>
          <TriangleAlert size={12} className="mt-0.5 shrink-0" />
          {blockedReason(state)}
        </p>
      )}

      {state === null && ai.isInitialLoading && (
        <p className="text-xs" style={{ color: C.faint }}>Checking whether local AI is available…</p>
      )}

      {resource.error !== null && (
        <p className="flex items-start gap-1.5 text-xs rounded-xl p-2.5"
          style={{ backgroundColor: tint(C.danger, 0.1), color: C.danger }}>
          <TriangleAlert size={12} className="mt-0.5 shrink-0" />
          {failureMessage(resource.error)}
        </p>
      )}

      {resource.isRunning && (
        <p className="text-xs" style={{ color: C.muted }}>
          Generating an analysis from {result === null ? 'the stored evidence' : 'the current evidence'}.
          This can take up to a minute on a local model.
        </p>
      )}

      {/* Before the first run, and after a failure with no prior result, there is
          nothing to show. After a success the previous analysis stays visible while a
          re-analysis runs, so the operator does not lose their reading of it. */}
      {result === null && !resource.isRunning && !hasRun && (
        <p className="text-xs" style={{ color: C.faint }}>
          No analysis yet. The action above asks the local model to explain the evidence shown
          above it.
        </p>
      )}

      {result !== null && (
        <div className="pt-4 border-t space-y-3" style={{ borderColor: C.border }}>
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <p className="text-xs" style={{ color: C.faint }}>
              {result.model || 'local model'} · {formatRelative(result.generated_at)} ·{' '}
              {result.output_tokens} token{result.output_tokens === 1 ? '' : 's'}
              {result.done_reason === 'length' ? ' · truncated by the output budget' : ''}
            </p>
          </div>
          <AiAnalysisView
            analysis={result.analysis}
            completeness={result.completeness}
            droppedSections={result.dropped_sections}
            disclaimer={result.disclaimer}
          />
        </div>
      )}
    </div>
  )
}
