/**
 * Run one alert analysis (M24).
 *
 * Built on {@link useAction} rather than a bespoke request, so it inherits the
 * write primitive's three guarantees for free: a refusal is reported rather than
 * assumed away, nothing is set after unmount, and the raw `ApiError` is exposed so
 * the panel can distinguish a `409` (the single generation slot is busy) from a
 * `503` (the runtime is down) without parsing a sentence.
 *
 * **Duplicate requests are refused, not queued.** Re-entry returns the same
 * conflict `useAction` produces for any in-flight call. That matters more here
 * than for a lifecycle transition: a second analysis would occupy the only model
 * slot for another minute while the first was still generating.
 *
 * **The result is replaced, never merged.** A second analysis of the same alert
 * supersedes the first rather than adding to it, because two generations are two
 * separate readings of the same evidence and presenting both as one would invent a
 * composite nobody produced.
 */

import { useAction } from './useAction'
import type { ActionResource } from './useAction'
import { analyzeAlert } from '@/services'
import type { AiAnalysisResult } from '@/types'

/** What {@link useAlertAnalysis} returns. */
export type AlertAnalysisResource = ActionResource<readonly [number], AiAnalysisResult>

/**
 * Analyse one alert on demand.
 *
 * `run(alertId)` performs the request. The hook is deliberately not keyed to an
 * alert: the panel decides which alert to analyse, and a hook that refetched on
 * every selection would spend the model's time on alerts the operator merely
 * scrolled past.
 */
export function useAlertAnalysis(): AlertAnalysisResource {
  return useAction((alertId: number) => analyzeAlert(alertId))
}
