/**
 * What the sequence does and does not contain (M25).
 *
 * This block exists because "the query returned records" is not the same claim as
 * "the sequence is complete", and a reader who cannot see the difference will take
 * a partial view for the whole history. Every value here is the server's own
 * measurement of the records it actually retrieved and supplied.
 *
 * **Four facts are kept apart that are easy to merge and wrong to merge:**
 *
 * * *truncation* — records existed and were withheld;
 * * *undated records* — records existed and had no usable time;
 * * *source state* — a source was read and empty, or could not be read at all;
 * * *retention* — the window reaches past what a source still keeps.
 *
 * Collapsing them into one "some data unavailable" line is the ambiguity the
 * milestone exists to remove. Each gets its own name, and only `empty` is ever
 * allowed to support "nothing happened".
 */

import { AlertTriangle, CheckCircle2, Clock, Database, FileQuestion } from 'lucide-react'
import { C, tint } from '@/lib/tokens'
import { formatTimestamp } from '@/lib/format'
import type { AiSequenceCompleteness, AiSequenceSource, AiSequenceWindow } from '@/types'
import { isUnreadableState, sourceStateColor, sourceStateLabel } from './sequenceLabels'

/** What {@link AiSequenceCoverage} takes. */
export interface AiSequenceCoverageProps {
  readonly window: AiSequenceWindow
  readonly completeness: AiSequenceCompleteness
  readonly sources: readonly AiSequenceSource[]
  /** The recovered M8 device identity, or `null` when none was recovered. */
  readonly deviceKey: string | null
  /** How the identity was recovered, or why it was not. */
  readonly deviceBasis: string
}

/** One labelled statistic. */
function Stat({ label, value, color }: { label: string; value: string; color?: string }) {
  return (
    <div className="min-w-0">
      <div className="text-[10px] uppercase tracking-wide" style={{ color: C.dim }}>
        {label}
      </div>
      <div className="text-sm font-semibold mono truncate" style={{ color: color ?? C.text }}>
        {value}
      </div>
    </div>
  )
}

/** One source's state, with its retention note when the window reached past it. */
function SourceRow({ source }: { source: AiSequenceSource }) {
  const color = sourceStateColor(source.state)
  const unreadable = isUnreadableState(source.state)
  return (
    <li className="flex items-start gap-2 py-1.5">
      <span
        className="mt-1.5 w-1.5 h-1.5 rounded-full shrink-0"
        style={{ backgroundColor: color }}
        aria-hidden
      />
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline gap-2 flex-wrap">
          <span className="text-xs font-medium mono" style={{ color: C.text }}>
            {source.name}
          </span>
          <span className="text-[11px] font-semibold" style={{ color }}>
            {sourceStateLabel(source.state)}
          </span>
        </div>
        {source.note !== '' && (
          <p className="text-[11px] leading-relaxed mt-0.5" style={{ color: C.muted }}>
            {source.note}
          </p>
        )}
        {unreadable && (
          <p className="text-[11px] leading-relaxed mt-0.5" style={{ color: C.warning }}>
            This source could not be read, so nothing can be concluded about its activity.
          </p>
        )}
        {source.retention_note !== '' && (
          <p
            className="flex items-start gap-1 text-[11px] leading-relaxed mt-0.5"
            style={{ color: C.warning }}
          >
            <Clock size={10} className="mt-0.5 shrink-0" />
            {source.retention_note}
          </p>
        )}
      </div>
    </li>
  )
}

/** Render the window, the counts, and one line per source. */
export function AiSequenceCoverage({
  window,
  completeness,
  sources,
  deviceKey,
  deviceBasis,
}: AiSequenceCoverageProps) {
  const truncated = completeness.events_truncated
  return (
    <div
      className="rounded-xl border p-3.5 space-y-3"
      style={{ backgroundColor: C.panel, borderColor: C.border }}
    >
      <h4
        className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide"
        style={{ color: C.faint }}
      >
        <Database size={12} />
        Evidence completeness
      </h4>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-x-4 gap-y-3">
        <Stat
          label="Events included"
          value={`${completeness.events_included} of ${completeness.events_total}`}
          color={truncated ? C.warning : C.text}
        />
        <Stat
          label="Undated"
          value={String(completeness.undated_events)}
          color={completeness.undated_events > 0 ? C.warning : C.text}
        />
        <Stat label="Window start" value={formatTimestamp(window.start)} />
        <Stat label="Window end" value={formatTimestamp(window.end)} />
      </div>

      <div className="flex items-center gap-1.5 text-[11px]" style={{ color: C.muted }}>
        <Clock size={11} style={{ color: C.dim }} />
        Look-back {Math.round(window.lookback_seconds)}s · look-forward{' '}
        {Math.round(window.lookforward_seconds)}s around the anchor alert.
      </div>

      {truncated ? (
        <p
          className="flex items-start gap-1.5 text-xs rounded-lg p-2"
          style={{ backgroundColor: tint(C.warning, 0.1), color: C.warning }}
        >
          <AlertTriangle size={12} className="mt-0.5 shrink-0" />
          <span>
            This analysis used a subset of the retrieved records
            {completeness.truncated_categories.length > 0 && (
              <>
                , losing{' '}
                <span className="mono">{completeness.truncated_categories.join(', ')}</span>
              </>
            )}
            . A subset is not a complete history.
          </span>
        </p>
      ) : (
        <p className="flex items-start gap-1.5 text-xs" style={{ color: C.muted }}>
          <CheckCircle2 size={12} className="mt-0.5 shrink-0" style={{ color: C.success }} />
          <span>
            No retrieved record was withheld: the analysis was shown everything the backend
            collected for this window.
          </span>
        </p>
      )}

      <div className="pt-2.5 border-t space-y-1" style={{ borderColor: C.border }}>
        <p className="text-[10px] uppercase tracking-wide" style={{ color: C.dim }}>
          Source availability
        </p>
        <ul className="divide-y" style={{ borderColor: C.border }}>
          {sources.map((source) => (
            <SourceRow key={source.name} source={source} />
          ))}
        </ul>
      </div>

      <div className="pt-2.5 border-t" style={{ borderColor: C.border }}>
        {deviceKey === null ? (
          <p className="flex items-start gap-1.5 text-[11px]" style={{ color: C.warning }}>
            <FileQuestion size={11} className="mt-0.5 shrink-0" />
            <span>
              No device identity was recovered, so behaviour and anomaly records were not
              associated with this alert.{' '}
              {deviceBasis !== '' && <span style={{ color: C.muted }}>{deviceBasis}</span>}
            </span>
          </p>
        ) : (
          <p className="text-[11px]" style={{ color: C.muted }}>
            Device identity:{' '}
            <span className="mono" style={{ color: C.accent }}>
              {deviceKey}
            </span>
            {deviceBasis !== '' && <span> · {deviceBasis}</span>}
          </p>
        )}
      </div>
    </div>
  )
}
