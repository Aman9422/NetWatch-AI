/**
 * Investigation wire types (M26 section 7).
 *
 * These mirror `app/schemas/investigation.py` and nothing here is computed. Two
 * properties of the backend shapes drive the decisions below:
 *
 * * **`archived` is a boolean derived from `archived_at`.** The backend sends
 *   both; a page renders the boolean and shows the timestamp as a fact, rather
 *   than comparing a date to now itself.
 * * **`allowed_next_states` comes from the server's transition table.** Lifecycle
 *   buttons are a rendering of that list, never a re-derivation of it, for the
 *   same reason `ALERT_TRANSITIONS` exists beside the alert type: a second copy of
 *   a rule is a second place for it to be wrong.
 *
 * Nothing in this module carries a prompt, a raw model reply or a numeric
 * confidence, because no M26 payload does.
 */

/** The four investigation lifecycle states, in order. */
export const INVESTIGATION_STATUSES = [
  'open',
  'in_progress',
  'under_review',
  'closed',
] as const

/** One investigation lifecycle state. */
export type InvestigationStatus = (typeof INVESTIGATION_STATUSES)[number]

/** The four priorities an operator may set. Never a computed severity. */
export const INVESTIGATION_PRIORITIES = ['urgent', 'high', 'normal', 'low'] as const

/** One investigation priority. */
export type InvestigationPriority = (typeof INVESTIGATION_PRIORITIES)[number]

/** The record types an investigation may link. */
export const INVESTIGATION_LINK_TYPES = [
  'alert',
  'connection',
  'anomaly_evaluation',
  'baseline_window',
  'device',
] as const

/** One linkable record type. */
export type InvestigationLinkType = (typeof INVESTIGATION_LINK_TYPES)[number]

/**
 * The four relationship strengths, reused verbatim from M25.
 *
 * `contextual` is the default the backend applies when a caller names none: the
 * weakest honest claim, so asserting `direct` is a deliberate act.
 */
export const INVESTIGATION_STRENGTHS = [
  'direct',
  'strong',
  'contextual',
  'unknown',
] as const

/** One relationship strength. */
export type InvestigationStrength = (typeof INVESTIGATION_STRENGTHS)[number]

/** The two kinds of saved analysis: M24 single alert, or M25 sequence. */
export const INVESTIGATION_ANALYSIS_TYPES = ['alert', 'sequence'] as const

/** One saved-analysis type. */
export type InvestigationAnalysisType =
  (typeof INVESTIGATION_ANALYSIS_TYPES)[number]

/** One investigation, as a listing or a detail view shows it. */
export interface Investigation {
  readonly investigation_id: number
  readonly title: string
  readonly description: string | null
  readonly status: InvestigationStatus
  readonly priority: InvestigationPriority
  readonly primary_alert_id: number | null
  readonly created_at: string | null
  readonly updated_at: string | null
  readonly archived_at: string | null
  readonly archived: boolean
  readonly link_count: number
  readonly note_count: number
  readonly analysis_count: number
}

/** One investigation with the facts a workspace needs up front. */
export interface InvestigationDetail extends Investigation {
  readonly allowed_next_states: readonly InvestigationStatus[]
  readonly linked_alerts: readonly number[]
  readonly other_investigations_for_alert: readonly number[]
}

/** Payload of the investigation collection endpoint. */
export interface InvestigationList {
  readonly count: number
  readonly total: number
  readonly limit: number
  readonly offset: number
  readonly has_more: boolean | null
  readonly investigations: readonly Investigation[]
}

/** Payload of the summary endpoint. Zero-count states are reported, not omitted. */
export interface InvestigationSummary {
  readonly total: number
  readonly archived: number
  readonly active: number
  readonly by_status: Readonly<Record<string, number>>
  readonly by_priority: Readonly<Record<string, number>>
}

/** The closed vocabularies a form is built from. */
export interface InvestigationVocabulary {
  readonly statuses: readonly InvestigationStatus[]
  readonly priorities: readonly InvestigationPriority[]
  readonly link_types: readonly InvestigationLinkType[]
  readonly relationship_strengths: readonly InvestigationStrength[]
}

/** One link between an investigation and a persisted record. */
export interface InvestigationLink {
  readonly link_id: number
  readonly link_type: InvestigationLinkType
  readonly record_id: number
  readonly relationship_strength: InvestigationStrength
  readonly description: string | null
  readonly created_at: string | null
}

/** Payload of the link collection endpoint. */
export interface InvestigationLinkList {
  readonly count: number
  readonly investigation_id: number
  readonly links: readonly InvestigationLink[]
}

/** One operator-written note. Untrusted text, rendered as text. */
export interface InvestigationNote {
  readonly note_id: number
  readonly content: string
  readonly created_at: string | null
  readonly updated_at: string | null
}

/** Payload of the note collection endpoint. */
export interface InvestigationNoteList {
  readonly count: number
  readonly investigation_id: number
  readonly notes: readonly InvestigationNote[]
}

/** One saved analysis in a history listing. */
export interface InvestigationAnalysis {
  readonly analysis_id: number
  readonly analysis_type: InvestigationAnalysisType
  readonly alert_id: number | null
  readonly model: string
  readonly generated_at: string | null
  readonly created_at: string | null
  readonly snapshot_version: number
  readonly snapshot_chars: number
}

/** One saved analysis with its stored payload, exactly as it was generated. */
export interface InvestigationAnalysisDetail extends InvestigationAnalysis {
  readonly payload: Readonly<Record<string, unknown>>
}

/** Payload of the saved-analysis collection endpoint. */
export interface InvestigationAnalysisList {
  readonly count: number
  readonly total: number
  readonly limit: number
  readonly offset: number
  readonly has_more: boolean | null
  readonly investigation_id: number
  readonly analyses: readonly InvestigationAnalysis[]
}

/**
 * Payload of a successful generation-and-save (M26 section 7.6).
 *
 * Both halves are reported because they can differ. A save that failed is an
 * error response rather than this payload with `saved: false`, so a caller reading
 * only the body is never misled.
 */
export interface InvestigationAnalysisSaved {
  readonly investigation_id: number
  readonly analysis_id: number
  readonly analysis_type: InvestigationAnalysisType
  readonly alert_id: number | null
  readonly model: string
  readonly generated_at: string
  readonly snapshot_version: number
  readonly snapshot_chars: number
  readonly saved: boolean
  readonly payload: Readonly<Record<string, unknown>>
}

/** One side of a comparison, reduced to the facts that were measured. */
export interface InvestigationComparisonSide {
  readonly analysis_id: number
  readonly analysis_type: InvestigationAnalysisType
  readonly model: string
  readonly generated_at: string | null
  readonly reference_count: number
  readonly truncated: boolean
  readonly sources: Readonly<Record<string, string>>
}

/**
 * The measured differences between two saved analyses (M26 section 8).
 *
 * `missing_references` is named for what was *observed*, not for what is claimed
 * to have happened: a record absent from the later snapshot is not evidence that
 * the activity stopped. `limitations` is always non-empty and states why.
 */
export interface InvestigationComparison {
  readonly investigation_id: number
  readonly analysis_type: InvestigationAnalysisType
  readonly left: InvestigationComparisonSide
  readonly right: InvestigationComparisonSide
  readonly new_references: readonly string[]
  readonly missing_references: readonly string[]
  readonly changed_relationships: readonly Readonly<Record<string, string>>[]
  readonly changed_sources: readonly Readonly<Record<string, string>>[]
  readonly completeness_changes: readonly Readonly<Record<string, unknown>>[]
  readonly observations_added: readonly string[]
  readonly observations_removed: readonly string[]
  readonly recommendations_added: readonly string[]
  readonly recommendations_removed: readonly string[]
  readonly limitations: readonly string[]
}

/** The filter a listing accepts. Absent means "no filter". */
export interface InvestigationQuery {
  readonly status?: readonly InvestigationStatus[]
  readonly priority?: readonly InvestigationPriority[]
  readonly primary_alert_id?: number
  readonly archived?: boolean
}

/** Return True for a lifecycle state this frontend understands. */
export function isInvestigationStatus(
  value: string,
): value is InvestigationStatus {
  return (INVESTIGATION_STATUSES as readonly string[]).includes(value)
}
