/**
 * The create-investigation form (M26 section 6).
 *
 * An inline panel rather than a modal, so an operator can see the listing behind
 * it and abandon it without a second decision. Two properties are deliberate:
 *
 * **The primary alert is optional.** An investigation may be opened before the
 * alert it concerns is known, and requiring one would force the operator to attach
 * the wrong alert just to get started. The field takes an alert *id* rather than a
 * picker because the backend's only ground truth is the id, and a picker would
 * have to read the whole alert store to render.
 *
 * **A duplicate is reported, never blocked.** Two investigations of one alert is a
 * legitimate workflow, so the response's
 * `other_investigations_for_alert` is surfaced as a notice rather than treated as
 * an error (M26 section 6).
 */

import { useState } from 'react'
import { Plus, X } from 'lucide-react'
import { useAction } from '@/hooks'
import { createInvestigation } from '@/services'
import {
  INVESTIGATION_PRIORITIES,
  type Investigation,
  type InvestigationPriority,
} from '@/types'
import { C, tint } from '@/lib/tokens'
import { humanLabel } from './investigationPrimitives'

interface Props {
  onCreated: (created: Investigation, othersForAlert: readonly number[]) => void
  onCancel: () => void
}

/** The create form. */
export default function CreateInvestigationForm({ onCreated, onCancel }: Props) {
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [priority, setPriority] = useState<InvestigationPriority>('normal')
  const [alertInput, setAlertInput] = useState('')
  const [alertError, setAlertError] = useState<string | null>(null)

  const create = useAction<[Parameters<typeof createInvestigation>[0]], Investigation>(
    body => createInvestigation(body),
  )

  const submit = async () => {
    setAlertError(null)
    let primaryAlertId: number | undefined
    if (alertInput.trim() !== '') {
      const parsed = Number.parseInt(alertInput.trim(), 10)
      if (!Number.isFinite(parsed) || parsed < 1) {
        setAlertError('The alert id must be a positive whole number.')
        return
      }
      primaryAlertId = parsed
    }

    const outcome = await create.run({
      title: title.trim(),
      description: description.trim() === '' ? null : description.trim(),
      priority,
      ...(primaryAlertId === undefined ? {} : { primary_alert_id: primaryAlertId }),
    })
    if (!outcome.ok) return

    // The create response carries the other investigations of the same alert, so
    // a re-investigation is reported rather than hidden. It is not part of the
    // `Investigation` type because only this response has it.
    const others = (outcome.value as { other_investigations_for_alert?: number[] })
      .other_investigations_for_alert
    onCreated(outcome.value, others ?? [])
  }

  const canSubmit = title.trim().length > 0 && !create.isRunning

  return (
    <form
      className="rounded-2xl border p-4 space-y-3"
      style={{ backgroundColor: C.card, borderColor: tint(C.accent, 0.35) }}
      onSubmit={event => {
        event.preventDefault()
        void submit()
      }}
    >
      <div className="flex items-center justify-between">
        <h2 className="text-sm font-semibold text-white">New investigation</h2>
        <button
          type="button"
          onClick={onCancel}
          className="p-1 rounded-lg"
          style={{ color: C.faint }}
          title="Close without creating"
        >
          <X size={14} />
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <label className="block lg:col-span-2">
          <span className="text-xs font-medium" style={{ color: C.muted }}>
            Title
          </span>
          <input
            value={title}
            onChange={event => setTitle(event.target.value)}
            maxLength={200}
            placeholder="What are you looking into?"
            className="mt-1 w-full px-3 py-2 rounded-xl text-sm border"
            style={{
              backgroundColor: C.panel,
              borderColor: C.border,
              color: C.text,
              outline: 'none',
            }}
          />
        </label>

        <label className="block">
          <span className="text-xs font-medium" style={{ color: C.muted }}>
            Priority
          </span>
          <select
            value={priority}
            onChange={event => setPriority(event.target.value as InvestigationPriority)}
            className="mt-1 w-full px-3 py-2 rounded-xl text-sm border"
            style={{
              backgroundColor: C.panel,
              borderColor: C.border,
              color: C.text,
              outline: 'none',
            }}
          >
            {INVESTIGATION_PRIORITIES.map(value => (
              <option key={value} value={value}>
                {humanLabel(value)}
              </option>
            ))}
          </select>
        </label>

        <label className="block">
          <span className="text-xs font-medium" style={{ color: C.muted }}>
            Primary alert id <span style={{ color: C.dim }}>(optional)</span>
          </span>
          <input
            value={alertInput}
            onChange={event => setAlertInput(event.target.value)}
            inputMode="numeric"
            placeholder="e.g. 42"
            className="mt-1 w-full px-3 py-2 rounded-xl text-sm border"
            style={{
              backgroundColor: C.panel,
              borderColor: alertError === null ? C.border : C.danger,
              color: C.text,
              outline: 'none',
            }}
          />
          {alertError !== null && (
            <span className="text-xs mt-1 block" style={{ color: C.danger }}>
              {alertError}
            </span>
          )}
        </label>

        <label className="block lg:col-span-2">
          <span className="text-xs font-medium" style={{ color: C.muted }}>
            Description <span style={{ color: C.dim }}>(optional)</span>
          </span>
          <textarea
            value={description}
            onChange={event => setDescription(event.target.value)}
            rows={2}
            maxLength={8000}
            placeholder="What prompted this, and what would settle it?"
            className="mt-1 w-full px-3 py-2 rounded-xl text-sm border resize-y"
            style={{
              backgroundColor: C.panel,
              borderColor: C.border,
              color: C.text,
              outline: 'none',
            }}
          />
        </label>
      </div>

      {create.error !== null && (
        <p
          className="text-xs px-3 py-2 rounded-xl border"
          style={{
            backgroundColor: 'rgba(239,68,68,0.08)',
            borderColor: 'rgba(239,68,68,0.25)',
            color: C.danger,
          }}
        >
          {create.error.userMessage}
        </p>
      )}

      <div className="flex items-center gap-2">
        <button
          type="submit"
          disabled={!canSubmit}
          className="flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold disabled:opacity-40"
          style={{ backgroundColor: tint(C.accent, 0.15), color: C.accent }}
        >
          <Plus size={12} />
          {create.isRunning ? 'Creating…' : 'Create investigation'}
        </button>
        <button
          type="button"
          onClick={onCancel}
          className="px-3 py-2 rounded-xl text-xs font-medium border"
          style={{ borderColor: C.border, color: C.muted, backgroundColor: C.panel }}
        >
          Cancel
        </button>
        <span className="text-xs" style={{ color: C.faint }}>
          Creating a second investigation of the same alert is allowed and will be reported.
        </span>
      </div>
    </form>
  )
}
