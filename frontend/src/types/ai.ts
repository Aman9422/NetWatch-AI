/**
 * Local LLM models (M23.11).
 *
 * Four things are deliberate here, and a page must not "fix" any of them:
 *
 * * **A state, not an error.** `disabled` and `unreachable` are ordinary
 *   conditions of a development machine. The status endpoint answers `200` with
 *   one of these words, so a page renders a badge and a sentence rather than an
 *   error banner — and "switched off" stays distinguishable from "broken".
 * * **No verdict.** Nothing here is a security judgement. The test endpoint
 *   returns text a model produced, and `disclaimer` travels with every payload
 *   saying so.
 * * **No model or host in a request.** `AiTestRequest` is a prompt and nothing
 *   else, so a browser cannot choose which model runs or where it is reached.
 * * **`ai_enabled` is not this.** The database setting of that name on the
 *   Settings page is a different, older switch which the LLM runtime does not
 *   read. `enabled` here mirrors `llm_enabled`.
 */

/** The four states a local LLM integration can be in (mirrors `app.ai.health`). */
export type AiState = 'disabled' | 'unreachable' | 'model_missing' | 'ready'

/** Payload of `GET /api/v1/ai/status` (M23.9). */
export interface AiStatus {
  /** Whether `llm_enabled` is true. The authoritative switch for this runtime. */
  readonly enabled: boolean
  /** The configured runtime, e.g. `ollama`. */
  readonly provider: string
  /** The configured model, blank when none is selected. */
  readonly model: string
  readonly state: AiState
  /** Short badge text, e.g. "Runtime unreachable". */
  readonly state_label: string
  /** One sentence explaining the state and what to do about it. */
  readonly state_description: string
  /** Whether the runtime answered the health probe. */
  readonly runtime_reachable: boolean
  /** Whether the configured model is installed. */
  readonly model_available: boolean
  /** The runtime's version string, when it reported one. */
  readonly runtime_version: string
  /** How many models the runtime reports, when reachable. */
  readonly installed_model_count: number
  /** A safe sentence for the page. Never a provider error, URL or path. */
  readonly message: string
  /**
   * The probe budget this answer was produced under, in seconds.
   *
   * Reported because it explains the answer: `unreachable` after three seconds and
   * `unreachable` after sixty are different facts about the configuration, and an
   * operator seeing the number knows which one they are looking at.
   */
  readonly health_timeout_seconds: number
  /** The sentence stating what model output is and is not. */
  readonly disclaimer: string
}

/** One installed model, as the runtime reports it (M23.8). */
export interface AiModel {
  /** The identifier to name in `LLM_MODEL`. */
  readonly name: string
  /** e.g. `3.2B`, when reported. */
  readonly parameter_size: string
  /** e.g. `Q4_K_M`, when reported. */
  readonly quantization: string
  /** On-disk size in bytes, when reported. */
  readonly size_bytes: number
  /** e.g. `llama`, when reported. */
  readonly family: string
}

/** Payload of `GET /api/v1/ai/models` (M23.8). */
export interface AiModelList {
  readonly count: number
  /** The model named in configuration, so a page can mark it. */
  readonly configured_model: string
  /** Whether that model is among `models`. */
  readonly configured_model_installed: boolean
  readonly models: readonly AiModel[]
  readonly disclaimer: string
}

/**
 * Body of `POST /api/v1/ai/test` (M23.9).
 *
 * A prompt and nothing else. There is deliberately no `model`, `base_url`,
 * `timeout` or `temperature` field: adding one would let a browser choose what
 * runs and where.
 */
export interface AiTestRequest {
  readonly prompt: string
}

/** Payload of `POST /api/v1/ai/test` (M23.9). */
export interface AiTestResult {
  /** How long the accepted prompt was, so the page can confirm what was sent. */
  readonly requested_prompt_chars: number
  /** The model's reply. Untrusted text — rendered, never executed. */
  readonly response: string
  readonly model: string
  readonly provider: string
  readonly prompt_tokens: number
  readonly output_tokens: number
  /** Wall time the runtime spent, when reported. */
  readonly duration_ms: number
  /** `stop` for a finished reply, `length` when the output budget cut it off. */
  readonly done_reason: string
  readonly disclaimer: string
}

/**
 * One verified observation from an alert analysis (M24).
 *
 * `evidence_reference` is not free text: the backend checked it against the
 * references it actually supplied before returning this payload, so a citation
 * displayed here names a record the analysis was genuinely given.
 */
export interface AiVerifiedObservation {
  readonly description: string
  /** A stable reference such as `alert:42`, `evidence:17` or `rule:port_scan`. */
  readonly evidence_reference: string
  readonly source: string
  readonly observed_at: string | null
}

/**
 * What the analysis was and was not shown (M24 section 7I).
 *
 * Every field is measured by the server from its own evidence set, never taken
 * from the model, so this block cannot overstate coverage. The `*_state` fields
 * use the evidence availability vocabulary; `empty` means the source was read and
 * held nothing, while `unavailable`, `failed` and `identity_unavailable` mean it
 * could not be read — and only the first of those supports "no activity exists".
 */
export interface AiEvidenceCompleteness {
  readonly record_total: number
  readonly record_included: number
  readonly truncated: boolean
  readonly correlation_state: string
  readonly baseline_state: string
  readonly device_state: string
  readonly anomaly_state: string
  readonly risk_state: string
  /** Sections that could not be read. Never includes an `empty` source. */
  readonly unavailable_sources: readonly string[]
}

/**
 * The analyst's validated reply (M24 section 7).
 *
 * `verified_evidence` is separated from `possible_explanations` because the two
 * are different kinds of claim: the first cites a record, the second is a
 * hypothesis. There is deliberately **no numeric confidence** — a model's own
 * certainty is not a measurement.
 */
export interface AiAlertAnalysis {
  readonly executive_summary: string
  readonly observed_activity: string
  readonly why_it_was_flagged: string
  readonly verified_evidence: readonly AiVerifiedObservation[]
  readonly possible_explanations: readonly string[]
  readonly unknowns: readonly string[]
  readonly recommended_investigation: readonly string[]
  readonly assessment_limitations: string
  readonly confidence_basis: string
}

/** Payload of `POST /api/v1/ai/alerts/{id}/analyze` (M24). */
export interface AiAnalysisResult {
  readonly alert_id: number
  readonly status: string
  readonly generated_at: string
  readonly model: string
  readonly analysis: AiAlertAnalysis
  readonly completeness: AiEvidenceCompleteness
  /** Sections dropped to fit the prompt budget. Non-empty means a subset was used. */
  readonly dropped_sections: readonly string[]
  readonly prompt_chars: number
  readonly output_tokens: number
  readonly duration_ms: number
  /** `stop` for a finished reply, `length` when the output budget cut it off. */
  readonly done_reason: string
  readonly disclaimer: string
}

/**
 * Relationship strengths, strongest first (M25).
 *
 * `direct` and `strong` rest on a persisted identifier — the anchor itself, a
 * shared deduplication key, an exact device key, or a verified foreign key.
 * `contextual` is everything weaker, and a shared IP address is *only* ever this:
 * an address identifies a location at a moment, not a device.
 */
export type AiRelationshipStrength = 'direct' | 'strong' | 'contextual' | 'unknown'

/** The four supported sequence event types (M25). */
export type AiSequenceEventType = 'alert' | 'connection' | 'anomaly' | 'baseline'

/** Why one event belongs in the sequence, as the backend classified it (M25). */
export interface AiSequenceRelationship {
  readonly type: string
  readonly basis: string
  readonly strength: AiRelationshipStrength
}

/**
 * One event on the backend-ordered timeline (M25).
 *
 * `event_id` is the reference the analysis must cite, and the backend validated
 * every citation against the events it supplied before returning this payload.
 *
 * `observed_at` is ISO-8601 with an explicit `+00:00`, or `null` when the record
 * carried no usable timestamp — in which case it arrives in `undated_events`
 * rather than being placed somewhere in the order.
 *
 * `end_at` exists only for a connection, the one source here that spans time. One
 * connection is one event with an extent, never two events.
 */
export interface AiSequenceEvent {
  readonly event_id: string
  readonly event_type: AiSequenceEventType
  readonly observed_at: string | null
  readonly end_at: string | null
  readonly relationship: AiSequenceRelationship
  readonly details: Readonly<Record<string, unknown>>
  readonly undated: boolean
}

/**
 * One source's availability, in M24's closed vocabulary (M25).
 *
 * `empty` means the source was read and held nothing. `unavailable`, `failed` and
 * `identity_unavailable` mean it could not be read, and only the first of those
 * supports "no activity exists". `retention_note` is set when the window reaches
 * past the source's retention period, so a gap is missing history rather than
 * inactivity.
 */
export interface AiSequenceSource {
  readonly name: string
  readonly state: string
  readonly note: string
  readonly retention_note: string
}

/** The bounded investigation window (M25). */
export interface AiSequenceWindow {
  readonly start: string
  readonly end: string
  readonly lookback_seconds: number
  readonly lookforward_seconds: number
}

/**
 * What the sequence does and does not contain, measured by the server (M25).
 *
 * Every value is calculated from the records actually retrieved and supplied, so
 * the block cannot overstate its own coverage. `truncated_categories` names the
 * event types that lost records rather than reporting one opaque flag.
 */
export interface AiSequenceCompleteness {
  readonly window_start: string
  readonly window_end: string
  readonly events_total: number
  readonly events_included: number
  readonly events_truncated: boolean
  readonly undated_events: number
  readonly truncated_categories: readonly string[]
  readonly sources: Readonly<Record<string, string>>
}

/** One statement about one supplied event (M25). */
export interface AiTimelineEntry {
  readonly event_id: string
  readonly statement: string
}

/** A pattern claim with the references that support it (M25). */
export interface AiSequenceObservation {
  readonly statement: string
  readonly evidence_references: readonly string[]
}

/** Why two or more supplied events appear related (M25). */
export interface AiRelationshipClaim {
  readonly statement: string
  readonly evidence_references: readonly string[]
  readonly relationship_strength: string
}

/**
 * The sequence analysis reply (M25 section 11).
 *
 * `timeline` is a list of `{event_id, statement}` pairs rather than a paragraph
 * because a claim about a specific record has to be checkable: the backend
 * validated every `event_id` here against the events it supplied. The *order* the
 * page renders comes from `events` on the result, never from this list.
 *
 * There is deliberately no numeric confidence anywhere in this shape.
 */
export interface AiSequenceAnalysis {
  readonly executive_summary: string
  readonly timeline: readonly AiTimelineEntry[]
  readonly key_observations: readonly AiSequenceObservation[]
  readonly relationship_analysis: readonly AiRelationshipClaim[]
  readonly possible_patterns: readonly string[]
  readonly changes_and_anomalies: readonly string[]
  readonly unknowns: readonly string[]
  readonly recommended_investigation: readonly string[]
  readonly assessment_limitations: string
  readonly confidence_basis: string
}

/** Payload of `POST /api/v1/ai/alerts/{id}/analyze-sequence` (M25). */
export interface AiSequenceResult {
  readonly alert_id: number
  readonly status: string
  readonly generated_at: string
  readonly model: string
  readonly window: AiSequenceWindow
  /** The backend-ordered timeline. This is the order the page renders. */
  readonly events: readonly AiSequenceEvent[]
  /** Records with no usable timestamp, kept out of the order. */
  readonly undated_events: readonly AiSequenceEvent[]
  readonly sources: readonly AiSequenceSource[]
  readonly completeness: AiSequenceCompleteness
  /** Event ids withheld to fit the evidence budget. Non-empty means a subset. */
  readonly dropped_events: readonly string[]
  /** The recovered M8 device identity, or `null` when none was recovered. */
  readonly device_key: string | null
  readonly device_basis: string
  readonly analysis: AiSequenceAnalysis
  readonly prompt_chars: number
  readonly output_tokens: number
  readonly duration_ms: number
  readonly done_reason: string
  readonly disclaimer: string
}

/** Every state, in the order a page presents them. */
export const AI_STATES: readonly AiState[] = [
  'disabled',
  'unreachable',
  'model_missing',
  'ready',
]

/** Every relationship strength, strongest first, for a legend or a sort. */
export const RELATIONSHIP_STRENGTHS: readonly AiRelationshipStrength[] = [
  'direct',
  'strong',
  'contextual',
  'unknown',
]

/** Return whether `value` is a known state. */
export function isAiState(value: string): value is AiState {
  return (AI_STATES as readonly string[]).includes(value)
}

/** Return whether the state permits a generation attempt. */
export function isAiReady(state: AiState): boolean {
  return state === 'ready'
}
