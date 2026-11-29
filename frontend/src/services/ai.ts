/**
 * Local LLM service (M23.11).
 *
 * Three calls, and the shape of each is the point:
 *
 * * `fetchAiStatus` — a read that **always succeeds** with one of four states.
 *   `disabled` and `unreachable` are conditions, not failures, so the page renders a
 *   badge and a sentence rather than an error banner.
 * * `fetchAiModels` — a passthrough of the runtime's own inventory. Nothing cached,
 *   nothing curated, because a curated list would be a claim about what is installed.
 * * `testAiGeneration` — a bounded prompt, and the model's reply as **untrusted
 *   text**.
 *
 * `testAiGeneration` passes an explicit timeout. The client's default is 15 seconds;
 * a cold model load was measured at ~9 seconds on the reference machine, so a
 * 60-second backend budget behind a 15-second browser budget would abort the request
 * while the model was still loading and report a timeout for work that was about to
 * succeed. The override is per call rather than global, so no other page inherits a
 * longer wait.
 */

import { apiGet, apiPost } from './client'
import { AiPaths } from './endpoints'
import type {
  AiAnalysisResult,
  AiModelList,
  AiSequenceResult,
  AiStatus,
  AiTestResult,
} from '@/types'

/**
 * How long a test generation may take before the browser gives up.
 *
 * 90 seconds: the backend's own budget is 60, so a request that outlives it should
 * fail with the backend's sentence rather than the client's aborted-request one. The
 * margin is larger than the backend's so the *server* decides what a timeout means,
 * which is the only side that knows how long the model needed.
 */
export const AI_TEST_TIMEOUT_MS = 90_000

/**
 * `GET /api/v1/ai/status` — whether local AI is usable (M23.9).
 *
 * Resolves in every non-transport case, including disabled and unreachable: the
 * backend answers those with `200` and a state. Only a genuine transport failure
 * reaches the caller as an `ApiError`.
 */
export function fetchAiStatus(signal?: AbortSignal): Promise<AiStatus> {
  return apiGet<AiStatus>(AiPaths.status, undefined, { signal })
}

/**
 * `GET /api/v1/ai/models` — the models actually installed (M23.8).
 *
 * Answers `503` when the feature is disabled or the runtime is unreachable, so a
 * caller must read that as "cannot list" rather than "no models installed". The page
 * keeps the status call's state to tell the two apart.
 */
export function fetchAiModels(signal?: AbortSignal): Promise<AiModelList> {
  return apiGet<AiModelList>(AiPaths.models, undefined, { signal })
}

/**
 * `POST /api/v1/ai/test` — send a bounded prompt to the configured model (M23.9).
 *
 * The body is a prompt and nothing else: there is no way to name a model or a host
 * from here, which keeps "a client cannot choose what runs" a property of the type
 * rather than a convention.
 *
 * The reply is untrusted text. It is returned as a string and rendered; it is never
 * evaluated, never executed and never written to a detection or alert record.
 */
export function testAiGeneration(
  prompt: string,
  signal?: AbortSignal,
): Promise<AiTestResult> {
  return apiPost<AiTestResult>(AiPaths.test, {
    body: { prompt },
    timeoutMs: AI_TEST_TIMEOUT_MS,
    signal,
  })
}

/**
 * `POST /api/v1/ai/alerts/{id}/analyze` — explain one alert (M24).
 *
 * The alert id is the whole request: there is no field for evidence, a model or a
 * prompt, so this call cannot supply its own evidence or override what the server
 * collected. The server gathers the evidence, bounds it, generates the analysis
 * and validates every citation before answering, so the payload returned here has
 * already been checked against the records it names.
 *
 * Takes the longer timeout for the same reason `testAiGeneration` does: an
 * analysis is a structured generation of up to 1024 tokens behind a 60-second
 * server budget, and the client's 15-second default would abort it mid-flight.
 *
 * A `409` means another generation already holds the single slot; a `503` means
 * local AI is disabled, the runtime is down, or the model is missing. Both are
 * ordinary conditions the caller renders, not faults to retry blindly.
 */
export function analyzeAlert(
  alertId: number,
  signal?: AbortSignal,
): Promise<AiAnalysisResult> {
  return apiPost<AiAnalysisResult>(AiPaths.analyze(alertId), {
    timeoutMs: AI_TEST_TIMEOUT_MS,
    signal,
  })
}

/**
 * `POST /api/v1/ai/alerts/{id}/analyze-sequence` — explain the bounded sequence
 * of persisted records around one alert (M25).
 *
 * The alert id is the whole request here too. There is no field for an event
 * list, a device key, a time window or a query, so a browser can neither supply
 * its own sequence nor widen the window the server retrieves over. The server
 * selects the events, orders them, classifies each relationship and validates
 * every citation before answering, which is why the payload returned here can be
 * rendered as a timeline rather than as a paragraph someone has to trust.
 *
 * The longer timeout matters more here than for `analyzeAlert`: M25's reply
 * carries ten sections instead of nine, and a local model generating up to 2048
 * output tokens behind a 60-second server budget would be aborted mid-flight by
 * the client's 15-second default.
 *
 * A `409` means the single generation slot is busy, a `503` means local AI is
 * disabled, the runtime is down or the model is missing, and a `422` means the
 * *sequence* could not be established — a missing anchor timestamp, or too few
 * related records to describe a sequence at all. All three are conditions the
 * panel renders; none is a reason to retry blindly.
 */
export function analyzeSequence(
  alertId: number,
  signal?: AbortSignal,
): Promise<AiSequenceResult> {
  return apiPost<AiSequenceResult>(AiPaths.analyzeSequence(alertId), {
    timeoutMs: AI_TEST_TIMEOUT_MS,
    signal,
  })
}
