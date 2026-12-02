/**
 * Investigation service (M26 section 7).
 *
 * An investigation is the operator's own record of a piece of work: a title, a
 * lifecycle state, the records they chose to link, their notes, and the analyses
 * they ran. This module reads and writes those, and nothing else.
 *
 * **Analysis endpoints generate; reading analysis history does not.** That
 * distinction is the milestone's, not this module's invention: `analyze*` invoke
 * the M24/M25 services and save the result, while `fetchAnalyses` and
 * `fetchAnalysis` only read stored rows. A page that opens history therefore must
 * never block on Ollama, and a saved analysis stays readable when the runtime is
 * off.
 *
 * **A failed generation is a failure.** Both generate calls answer `503` when the
 * model is unavailable and `500 ANALYSIS_NOT_SAVED` when the save failed after a
 * successful generation. Neither is reported as success, and the caller renders
 * the error rather than a partial result.
 *
 * **No payload here is a prompt.** Nothing this module sends carries an evidence
 * set, a model name or a window: the analysis routes take an optional alert id and
 * the server decides everything else (M26 section 11).
 */

import { apiDelete, apiGet, apiPost } from './client'
import { InvestigationPaths } from './endpoints'
import { toQueryParams, withPageWindow, type PageWindow } from './query'
import type {
  Investigation,
  InvestigationAnalysis,
  InvestigationAnalysisDetail,
  InvestigationAnalysisList,
  InvestigationAnalysisSaved,
  InvestigationComparison,
  InvestigationDetail,
  InvestigationLink,
  InvestigationLinkList,
  InvestigationLinkType,
  InvestigationList,
  InvestigationNote,
  InvestigationNoteList,
  InvestigationPriority,
  InvestigationQuery,
  InvestigationStrength,
  InvestigationSummary,
  InvestigationVocabulary,
} from '@/types'

/**
 * How long a generation is allowed to take.
 *
 * M24 and M25 generation measured 20 seconds or more on the reference machine, so
 * the client's 15-second default would abort a request that was still working.
 * The same budget the M24/M25 panels already use is applied here rather than a
 * second number that could drift from it.
 */
export const ANALYSIS_TIMEOUT_MS = 120_000

/** `GET /api/v1/investigations` — stored investigations, newest first. */
export function fetchInvestigations(
  query: InvestigationQuery = {},
  window?: PageWindow,
  signal?: AbortSignal,
): Promise<InvestigationList> {
  return apiGet<InvestigationList>(
    InvestigationPaths.list,
    withPageWindow(query, window),
    { signal },
  )
}

/** `GET /api/v1/investigations/summary` — counts by status and priority. */
export function fetchInvestigationSummary(
  signal?: AbortSignal,
): Promise<InvestigationSummary> {
  return apiGet<InvestigationSummary>(InvestigationPaths.summary, undefined, {
    signal,
  })
}

/** `GET /api/v1/investigations/vocabulary` — the closed vocabularies a form needs. */
export function fetchInvestigationVocabulary(
  signal?: AbortSignal,
): Promise<InvestigationVocabulary> {
  return apiGet<InvestigationVocabulary>(
    InvestigationPaths.vocabulary,
    undefined,
    { signal },
  )
}

/** `GET /api/v1/investigations/{id}` — one investigation with its reachable states. */
export function fetchInvestigation(
  investigationId: number,
  signal?: AbortSignal,
): Promise<InvestigationDetail> {
  return apiGet<InvestigationDetail>(
    InvestigationPaths.detail(investigationId),
    undefined,
    { signal },
  )
}

/** The fields an operator may edit. There is deliberately no `status`. */
export interface InvestigationUpdate {
  readonly title?: string
  readonly description?: string | null
  readonly priority?: InvestigationPriority
  readonly primary_alert_id?: number
  readonly clear_primary_alert?: boolean
}

/**
 * `POST /api/v1/investigations` — create one investigation.
 *
 * `primary_alert_id` is optional: an investigation may be opened before the alert
 * it concerns is known, and requiring one would force an operator to attach the
 * wrong alert to get started.
 */
export function createInvestigation(
  body: {
    readonly title: string
    readonly description?: string | null
    readonly priority?: InvestigationPriority
    readonly primary_alert_id?: number
  },
  signal?: AbortSignal,
): Promise<Investigation> {
  return apiPost<Investigation>(InvestigationPaths.list, { body, signal })
}

/** `POST /api/v1/investigations/{id}/update` — edit metadata. */
export function updateInvestigation(
  investigationId: number,
  body: InvestigationUpdate,
  signal?: AbortSignal,
): Promise<InvestigationDetail> {
  return apiPost<InvestigationDetail>(InvestigationPaths.update(investigationId), {
    body,
    signal,
  })
}

/** The four lifecycle actions, each a POST to its own route. */
export type InvestigationAction = 'start' | 'submit-for-review' | 'close' | 'archive'

/** The path builder for each lifecycle action. */
const ACTION_PATHS: Readonly<
  Record<InvestigationAction, (investigationId: number) => string>
> = {
  start: InvestigationPaths.start,
  'submit-for-review': InvestigationPaths.submitForReview,
  close: InvestigationPaths.close,
  archive: InvestigationPaths.archive,
}

/**
 * Apply one lifecycle action and return the updated investigation.
 *
 * The server validates the move against its transition table and answers `409`
 * with its own sentence for one it refuses, so the caller renders that rather
 * than deciding whether the move was legal.
 */
export function applyInvestigationAction(
  investigationId: number,
  action: InvestigationAction,
  signal?: AbortSignal,
): Promise<InvestigationDetail> {
  return apiPost<InvestigationDetail>(ACTION_PATHS[action](investigationId), {
    signal,
  })
}

/** `GET /api/v1/investigations/{id}/links` — the investigation's links. */
export function fetchInvestigationLinks(
  investigationId: number,
  signal?: AbortSignal,
): Promise<InvestigationLinkList> {
  return apiGet<InvestigationLinkList>(
    InvestigationPaths.links(investigationId),
    undefined,
    { signal },
  )
}

/**
 * `POST /api/v1/investigations/{id}/links` — link one persisted record.
 *
 * The server verifies the referenced record exists before writing, so a link to a
 * record that is not there is a `400` naming `record_id` rather than a stored
 * dangling reference.
 */
export function addInvestigationLink(
  investigationId: number,
  body: {
    readonly link_type: InvestigationLinkType
    readonly record_id: number
    readonly relationship_strength?: InvestigationStrength
    readonly description?: string | null
  },
  signal?: AbortSignal,
): Promise<InvestigationLink> {
  return apiPost<InvestigationLink>(InvestigationPaths.links(investigationId), {
    body,
    signal,
  })
}

/** `DELETE /api/v1/investigations/{id}/links/{link_id}` — remove one link. */
export function removeInvestigationLink(
  investigationId: number,
  linkId: number,
  signal?: AbortSignal,
): Promise<{ readonly removed: boolean }> {
  return apiDelete<{ removed: boolean }>(
    InvestigationPaths.link(investigationId, linkId),
    { signal },
  )
}

/** `DELETE /api/v1/investigations/{id}/notes/{note_id}` — delete one note. */
export function deleteInvestigationNote(
  investigationId: number,
  noteId: number,
  signal?: AbortSignal,
): Promise<{ readonly removed: boolean }> {
  return apiDelete<{ removed: boolean }>(
    InvestigationPaths.note(investigationId, noteId),
    { signal },
  )
}

/** `GET /api/v1/investigations/{id}/notes` — operator notes, oldest first. */
export function fetchInvestigationNotes(
  investigationId: number,
  signal?: AbortSignal,
): Promise<InvestigationNoteList> {
  return apiGet<InvestigationNoteList>(
    InvestigationPaths.notes(investigationId),
    undefined,
    { signal },
  )
}

/** `POST /api/v1/investigations/{id}/notes` — write one note. */
export function addInvestigationNote(
  investigationId: number,
  content: string,
  signal?: AbortSignal,
): Promise<InvestigationNote> {
  return apiPost<InvestigationNote>(InvestigationPaths.notes(investigationId), {
    body: { content },
    signal,
  })
}

/** `POST /api/v1/investigations/{id}/notes/{note_id}/update` — edit a note. */
export function updateInvestigationNote(
  investigationId: number,
  noteId: number,
  content: string,
  signal?: AbortSignal,
): Promise<InvestigationNote> {
  return apiPost<InvestigationNote>(
    InvestigationPaths.noteUpdate(investigationId, noteId),
    { body: { content }, signal },
  )
}

/**
 * `GET /api/v1/investigations/{id}/analyses` — saved analyses, newest first.
 *
 * A read. Nothing here contacts a model, so this is safe to call whether or not
 * the local runtime is up.
 */
export function fetchInvestigationAnalyses(
  investigationId: number,
  window?: PageWindow,
  signal?: AbortSignal,
): Promise<InvestigationAnalysisList> {
  return apiGet<InvestigationAnalysisList>(
    InvestigationPaths.analyses(investigationId),
    toQueryParams({
      limit: window?.limit,
      offset: window?.offset,
    }),
    { signal },
  )
}

/** `GET /{id}/analyses/{analysis_id}` — one saved analysis with its payload. */
export function fetchInvestigationAnalysis(
  investigationId: number,
  analysisId: number,
  signal?: AbortSignal,
): Promise<InvestigationAnalysisDetail> {
  return apiGet<InvestigationAnalysisDetail>(
    InvestigationPaths.analysis(investigationId, analysisId),
    undefined,
    { signal },
  )
}

/**
 * `POST /{id}/analyses/alert` — run M24 analysis for one linked alert and save it.
 *
 * `alertId` is optional: omitting it analyses the investigation's primary alert.
 * The server verifies the id belongs to the investigation, so a page cannot
 * arrange an analysis of an unrelated record.
 */
export function analyzeInvestigationAlert(
  investigationId: number,
  alertId?: number,
  signal?: AbortSignal,
): Promise<InvestigationAnalysisSaved> {
  return apiPost<InvestigationAnalysisSaved>(
    InvestigationPaths.analyzeAlert(investigationId),
    {
      body: alertId === undefined ? {} : { alert_id: alertId },
      signal,
      timeoutMs: ANALYSIS_TIMEOUT_MS,
    },
  )
}

/** `POST /{id}/analyses/sequence` — run M25 sequence analysis and save it. */
export function analyzeInvestigationSequence(
  investigationId: number,
  alertId?: number,
  signal?: AbortSignal,
): Promise<InvestigationAnalysisSaved> {
  return apiPost<InvestigationAnalysisSaved>(
    InvestigationPaths.analyzeSequence(investigationId),
    {
      body: alertId === undefined ? {} : { alert_id: alertId },
      signal,
      timeoutMs: ANALYSIS_TIMEOUT_MS,
    },
  )
}

/**
 * `GET /{id}/compare?left=&right=` — compare two saved analyses.
 *
 * Deterministic and model-free: the differences are computed from the two stored
 * snapshots, so an analysis whose source records have expired can still be
 * compared with one made yesterday. The server orders the two sides by generation
 * time, so `left` in the response is always the earlier one whichever id was
 * passed first.
 */
export function compareInvestigationAnalyses(
  investigationId: number,
  left: number,
  right: number,
  signal?: AbortSignal,
): Promise<InvestigationComparison> {
  return apiGet<InvestigationComparison>(
    InvestigationPaths.compare(investigationId),
    { left, right },
    { signal },
  )
}

/** Re-export the analysis type so a page need not reach into `@/types` twice. */
export type { InvestigationAnalysis }
