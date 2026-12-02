/**
 * The investigation lifecycle controls (M26 sections 3.2 and 10B).
 *
 * **The buttons are the server's answer, not a second table.** `allowed_next_states`
 * arrives with the detail payload, and this component renders one button per entry
 * in it. A client-side copy of the transition graph would be a second place for the
 * rule to be wrong, and the server would still be the one refusing.
 *
 * **A refusal is shown, not routed around.** A `409` carries the backend's own
 * sentence naming the move it refused, so it is rendered as-is. Archiving is
 * offered only from `closed`, which the transition list already enforces — but the
 * button is disabled with an explanation rather than hidden, so an operator can see
 * *why* it is not available.
 */

import { Archive, CheckCircle2, ClipboardCheck, Play } from 'lucide-react'
import type { ElementType } from 'react'
import { C, tint } from '@/lib/tokens'
import type { InvestigationDetail, InvestigationStatus } from '@/types'
import type { InvestigationAction, InvestigationWorkspaceActions } from '@/hooks'

/** How each reachable state is reached, and how it is drawn. */
const ACTION_FOR_STATE: Readonly<
  Record<
    InvestigationStatus,
    { action: InvestigationAction; label: string; icon: ElementType }
  >
> = {
  open: { action: 'start', label: 'Start work', icon: Play },
  in_progress: { action: 'start', label: 'Start work', icon: Play },
  under_review: {
    action: 'submit-for-review',
    label: 'Submit for review',
    icon: ClipboardCheck,
  },
  closed: { action: 'close', label: 'Close', icon: CheckCircle2 },
}

interface Props {
  investigation: InvestigationDetail
  actions: InvestigationWorkspaceActions
  onChanged: () => void
  onError: (message: string) => void
}

/** The lifecycle action buttons. */
export default function InvestigationLifecycleActions({
  investigation,
  actions,
  onChanged,
  onError,
}: Props) {
  const run = async (action: InvestigationAction) => {
    const outcome = await actions.transition.run(action)
    if (outcome.ok) {
      onChanged()
      return
    }
    onError(outcome.error.userMessage)
  }

  const canArchive = investigation.status === 'closed' && !investigation.archived
  const busy = actions.transition.isRunning

  return (
    <div className="flex items-center gap-2 flex-wrap">
      {investigation.allowed_next_states.map(state => {
        const entry = ACTION_FOR_STATE[state]
        const Icon = entry.icon
        return (
          <button
            key={state}
            onClick={() => void run(entry.action)}
            disabled={busy || investigation.archived}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-semibold disabled:opacity-40"
            style={{ backgroundColor: tint(C.accent, 0.15), color: C.accent }}
            title={`Move this investigation to ${state}. The server validates the move.`}
          >
            <Icon size={12} />
            {entry.label}
          </button>
        )
      })}

      <button
        onClick={() => void run('archive')}
        disabled={busy || !canArchive}
        className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border disabled:opacity-40"
        style={{ borderColor: C.border, color: C.muted, backgroundColor: C.panel }}
        title={
          investigation.archived
            ? 'This investigation is already filed.'
            : canArchive
              ? 'File this closed investigation away. Its links, notes and analyses stay readable.'
              : 'Only a closed investigation can be archived.'
        }
      >
        <Archive size={12} />
        {investigation.archived ? 'Filed' : 'Archive'}
      </button>

      {investigation.archived && (
        <span className="text-xs" style={{ color: C.warning }}>
          Filed — links, notes and analyses are read-only.
        </span>
      )}
    </div>
  )
}
