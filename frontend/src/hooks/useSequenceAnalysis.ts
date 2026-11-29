/**
 * Run one sequence analysis (M25).
 *
 * Built on {@link useAction} for the same three guarantees {@link useAlertAnalysis}
 * inherits: a refusal is reported rather than assumed away, nothing is set after
 * unmount, and the raw `ApiError` is exposed so the panel can branch on `kind`
 * rather than parse a sentence.
 *
 * **Duplicate requests are refused, not queued.** Re-entry returns the same
 * conflict `useAction` produces for any in-flight call. That matters more here
 * than for an alert analysis: a sequence generation is a longer prompt and a
 * larger reply, so a second request would hold the only model slot for longer
 * while the first was still generating.
 *
 * **The result is replaced, never merged.** A second analysis of the same alert
 * supersedes the first. Two generations are two separate readings of the same
 * evidence, and presenting both as one would invent a composite nobody produced.
 *
 * **A `422` is not a failure of the generation.** It means the *sequence* could
 * not be established — the anchor has no usable timestamp, or too few related
 * records were retrieved to describe a sequence at all. The panel must render
 * that as a fact about the evidence, not as an error the operator caused.
 */

import { useAction } from './useAction'
import type { ActionResource } from './useAction'
import { analyzeSequence } from '@/services'
import type { AiSequenceResult } from '@/types'

/** What {@link useSequenceAnalysis} returns. */
export type SequenceAnalysisResource = ActionResource<
  readonly [number],
  AiSequenceResult
>

/**
 * Analyse the sequence around one alert on demand.
 *
 * `run(alertId)` performs the request. The hook is not keyed to an alert: the
 * panel decides which alert to analyse, and a hook that refetched on every
 * selection would spend the model's time on alerts the operator merely scrolled
 * past.
 */
export function useSequenceAnalysis(): SequenceAnalysisResource {
  return useAction((alertId: number) => analyzeSequence(alertId))
}
