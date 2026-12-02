/**
 * The investigation listing, its summary and its vocabulary (M26 section 7).
 *
 * Three reads that a listing page needs, kept in one module because they belong to
 * one screen: pressing Refresh on the investigations page refreshes the rows
 * *and* the counts, not one of them.
 *
 * **There is no live channel here.** M26 has no WebSocket topic: an investigation
 * is operator-authored, and two operators editing the same one is not a workflow
 * this milestone supports. A page therefore reads on mount and on demand, and a
 * stale row is corrected by a refresh rather than pushed.
 *
 * **The summary is not derived from the page.** It comes from its own endpoint,
 * so a filtered listing still reports the true totals rather than the totals of
 * whatever rows happened to load.
 */

import { useAsyncResource } from './useAsyncResource'
import type { AsyncResource } from './useAsyncResource'
import {
  fetchInvestigations,
  fetchInvestigationSummary,
  fetchInvestigationVocabulary,
} from '@/services'
import type {
  InvestigationList,
  InvestigationQuery,
  InvestigationSummary,
  InvestigationVocabulary,
} from '@/types'
import type { ApiError, PageWindow } from '@/services'

/** Options for {@link useInvestigations}. */
export interface InvestigationListOptions {
  /** Filters and the page window. A change re-requests. */
  readonly query?: InvestigationQuery
  readonly window?: PageWindow
}

/** What {@link useInvestigations} returns, plus the figures beside the rows. */
export interface InvestigationListResource extends AsyncResource<InvestigationList> {
  /** The store-wide counts, or `null` before the first answer. */
  readonly summary: InvestigationSummary | null
  /** A failed summary, so a page can say the counts are stale. */
  readonly summaryError: ApiError | null
  /** Re-request the summary alone. */
  readonly reloadSummary: () => void
}

/**
 * Load one page of investigations, plus the summary beside it.
 *
 * The summary is a second resource rather than a field of the first: the listing
 * endpoint answers a page, and the summary answers the whole store. Folding them
 * into one value would mean a failed summary hides the rows, which is the wrong
 * trade — the rows are what the operator asked for.
 */
export function useInvestigations(
  options: InvestigationListOptions = {},
): InvestigationListResource {
  const query = options.query ?? {}
  const window = options.window

  const listing = useAsyncResource<InvestigationList>(
    signal => fetchInvestigations(query, window, signal),
    // The filter *values* are the dependency, keyed so a re-render with an
    // equivalent object does not re-request.
    [JSON.stringify(query), window?.limit ?? null, window?.offset ?? null],
    { isEmpty: data => data.investigations.length === 0 },
  )

  const summary = useAsyncResource<InvestigationSummary>(
    signal => fetchInvestigationSummary(signal),
    [],
  )

  return {
    ...listing,
    summary: summary.data,
    summaryError: summary.error,
    reloadSummary: summary.reload,
  }
}

/**
 * Load the closed vocabularies a creation form is built from.
 *
 * Disabled until the form is open, because the listing page does not need them and
 * a request made for a form nobody opened is a request wasted.
 */
export function useInvestigationVocabulary(
  enabled = true,
): AsyncResource<InvestigationVocabulary> {
  return useAsyncResource<InvestigationVocabulary>(
    signal => fetchInvestigationVocabulary(signal),
    [],
    { enabled },
  )
}
