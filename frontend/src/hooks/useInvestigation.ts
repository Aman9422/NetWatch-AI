/**
 * The investigation workspace (M26 section 7).
 *
 * One investigation plus the four collections it holds: links, notes, saved
 * analyses, and the vocabulary a link form is built from. They are separate
 * resources rather than one aggregated read because they answer separate
 * questions and fail independently — a failed notes read must not blank the
 * alert list.
 *
 * **Reading history never generates.** `analyses` is a read of stored rows; the
 * two `useAction` values at the bottom are the only things here that call a
 * model, and both are triggered by an explicit click.
 *
 * **A save failure is not a success.** The generate actions resolve with
 * `{ok: false, error}` when the server could not store the analysis, so a page
 * cannot render a result that is not in the history.
 */

import { useAsyncResource } from './useAsyncResource'
import type { AsyncResource } from './useAsyncResource'
import { useAction } from './useAction'
import type { ActionResource } from './useAction'
import {
  addInvestigationLink,
  addInvestigationNote,
  analyzeInvestigationAlert,
  analyzeInvestigationSequence,
  applyInvestigationAction,
  compareInvestigationAnalyses,
  deleteInvestigationNote,
  fetchInvestigation,
  fetchInvestigationAnalyses,
  fetchInvestigationAnalysis,
  fetchInvestigationLinks,
  fetchInvestigationNotes,
  fetchInvestigationVocabulary,
  removeInvestigationLink,
  updateInvestigation,
  updateInvestigationNote,
} from '@/services'
import type { InvestigationAction, InvestigationUpdate } from '@/services'
import type {
  InvestigationAnalysisDetail,
  InvestigationAnalysisList,
  InvestigationAnalysisSaved,
  InvestigationComparison,
  InvestigationDetail,
  InvestigationLink,
  InvestigationLinkList,
  InvestigationLinkType,
  InvestigationNote,
  InvestigationNoteList,
  InvestigationStrength,
  InvestigationVocabulary,
} from '@/types'

/** The investigation itself, with its reachable lifecycle states. */
export function useInvestigationDetail(
  investigationId: number,
): AsyncResource<InvestigationDetail> {
  return useAsyncResource<InvestigationDetail>(
    signal => fetchInvestigation(investigationId, signal),
    [investigationId],
  )
}

/** The records this investigation links. */
export function useInvestigationLinks(
  investigationId: number,
): AsyncResource<InvestigationLinkList> {
  return useAsyncResource<InvestigationLinkList>(
    signal => fetchInvestigationLinks(investigationId, signal),
    [investigationId],
    { isEmpty: data => data.links.length === 0 },
  )
}

/** The operator's notes, oldest first. */
export function useInvestigationNotes(
  investigationId: number,
): AsyncResource<InvestigationNoteList> {
  return useAsyncResource<InvestigationNoteList>(
    signal => fetchInvestigationNotes(investigationId, signal),
    [investigationId],
    { isEmpty: data => data.notes.length === 0 },
  )
}

/**
 * The saved analyses, newest first.
 *
 * A read. No model is contacted, so this resolves whether or not Ollama is up —
 * which is what lets a saved analysis stay readable after the runtime is gone.
 */
export function useInvestigationAnalyses(
  investigationId: number,
): AsyncResource<InvestigationAnalysisList> {
  return useAsyncResource<InvestigationAnalysisList>(
    signal => fetchInvestigationAnalyses(investigationId, undefined, signal),
    [investigationId],
    { isEmpty: data => data.analyses.length === 0 },
  )
}

/** One saved analysis with its stored payload, for the detail pane. */
export function useInvestigationAnalysis(
  investigationId: number,
  analysisId: number | null,
): AsyncResource<InvestigationAnalysisDetail> {
  return useAsyncResource<InvestigationAnalysisDetail>(
    signal => fetchInvestigationAnalysis(investigationId, analysisId ?? 0, signal),
    [investigationId, analysisId],
    // Disabled until one is chosen: an id of 0 is not a record, and asking for it
    // would produce a 404 the operator did not cause.
    { enabled: analysisId !== null },
  )
}

/** The vocabularies the link and create forms are built from. */
export function useWorkspaceVocabulary(
  enabled: boolean,
): AsyncResource<InvestigationVocabulary> {
  return useAsyncResource<InvestigationVocabulary>(
    signal => fetchInvestigationVocabulary(signal),
    [],
    { enabled },
  )
}

/** The writes the workspace performs. */
export interface InvestigationWorkspaceActions {
  readonly transition: ActionResource<
    [InvestigationAction],
    InvestigationDetail
  >
  readonly update: ActionResource<[InvestigationUpdate], InvestigationDetail>
  readonly addLink: ActionResource<
    [
      {
        link_type: InvestigationLinkType
        record_id: number
        relationship_strength?: InvestigationStrength
        description?: string | null
      },
    ],
    InvestigationLink
  >
  readonly removeLink: ActionResource<[number], { removed: boolean }>
  readonly addNote: ActionResource<[string], InvestigationNote>
  readonly updateNote: ActionResource<[number, string], InvestigationNote>
  readonly deleteNote: ActionResource<[number], { removed: boolean }>
}

/**
 * Build every write the workspace needs, bound to one investigation.
 *
 * One hook rather than eight call sites so the investigation id is closed over
 * once: a page cannot pass the wrong id to one action and the right one to the
 * next.
 */
export function useInvestigationActions(
  investigationId: number,
): InvestigationWorkspaceActions {
  const transition = useAction<[InvestigationAction], InvestigationDetail>(
    action => applyInvestigationAction(investigationId, action),
  )
  const update = useAction<[InvestigationUpdate], InvestigationDetail>(body =>
    updateInvestigation(investigationId, body),
  )
  const addLink = useAction<
    [
      {
        link_type: InvestigationLinkType
        record_id: number
        relationship_strength?: InvestigationStrength
        description?: string | null
      },
    ],
    InvestigationLink
  >(body => addInvestigationLink(investigationId, body))
  const removeLink = useAction<[number], { removed: boolean }>(linkId =>
    removeInvestigationLink(investigationId, linkId),
  )
  const addNote = useAction<[string], InvestigationNote>(content =>
    addInvestigationNote(investigationId, content),
  )
  const updateNote = useAction<[number, string], InvestigationNote>(
    (noteId, content) =>
      updateInvestigationNote(investigationId, noteId, content),
  )
  const deleteNote = useAction<[number], { removed: boolean }>(noteId =>
    deleteInvestigationNote(investigationId, noteId),
  )

  return {
    transition,
    update,
    addLink,
    removeLink,
    addNote,
    updateNote,
    deleteNote,
  }
}

/** The two actions that call a model, kept separate from the rest. */
export interface InvestigationAnalysisActions {
  readonly analyzeAlert: ActionResource<
    [number | undefined],
    InvestigationAnalysisSaved
  >
  readonly analyzeSequence: ActionResource<
    [number | undefined],
    InvestigationAnalysisSaved
  >
  readonly compare: ActionResource<[number, number], InvestigationComparison>
}

/**
 * Build the two generation actions and the comparison, bound to one investigation.
 *
 * These are deliberately not part of {@link useInvestigationActions}: they can
 * take twenty seconds or more, so a page disables them behind the runtime's own
 * readiness state and shows a distinct busy state, rather than letting a slow
 * generation look like a slow save.
 */
export function useInvestigationAnalysisActions(
  investigationId: number,
): InvestigationAnalysisActions {
  const analyzeAlert = useAction<
    [number | undefined],
    InvestigationAnalysisSaved
  >(alertId => analyzeInvestigationAlert(investigationId, alertId))
  const analyzeSequence = useAction<
    [number | undefined],
    InvestigationAnalysisSaved
  >(alertId => analyzeInvestigationSequence(investigationId, alertId))
  const compare = useAction<[number, number], InvestigationComparison>(
    (left, right) => compareInvestigationAnalyses(investigationId, left, right),
  )
  return { analyzeAlert, analyzeSequence, compare }
}
