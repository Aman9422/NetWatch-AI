"""Persisting and reading saved AI analyses (M26 §4, §5, §7.6, §7.7).

This module owns the one operation the milestone treats as release-blocking: a
**successful generation is persisted in a new, short-lived session, after the
model has finished**.

**Why that ordering is not a detail.** M24 and M25 generation measured 20 seconds
or more. This application runs one SQLite file that packet persistence, connection
flushes, baseline windows, anomaly evaluations and the retention sweep all write
to. Holding a write transaction across a generation would lock that file for the
duration and degrade the monitoring pipeline — a cost paid by a feature that is
supposed to be advisory. So the flow is:

1. validate the investigation and its link (request-scoped session, microseconds),
2. generate, with **no session open**,
3. open a fresh session, insert one row, commit, close.

**What a snapshot is, and what it is not.** A snapshot is the *finished API
payload* for one analysis, serialised verbatim — the same dict the live route
returned. It is not rebuilt later from the database. That is what lets the saved
record show exactly what the operator saw, including the evidence the model was
**given** rather than only the references it **chose to cite** (M26 §4), and what
lets an expired source record stay honestly represented as expired rather than
being silently replaced by whatever the tables hold today.

**Opening a saved analysis never generates anything.** There is no call to
:class:`~app.ai.service.AiService` anywhere in this module, and a test asserts it.

**Failure is reported as failure.** If generation succeeds and the insert does not,
:class:`AnalysisPersistenceError` is raised. The caller must not claim the analysis
was saved, and earlier saved analyses are untouched because nothing was written.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy.exc import SQLAlchemyError

from app.config.settings import settings
from app.models.investigation import (
    ANALYSIS_TYPE_ALERT,
    ANALYSIS_TYPE_SEQUENCE,
    SNAPSHOT_VERSION,
    InvestigationAnalysis,
)
from app.persistence.session_factory import SessionFactory, app_session_factory
from app.repositories.investigation import InvestigationAnalysisRepository

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.ai.analyst.sequence.service import SequenceAnalysisResult
    from app.ai.analyst.service import AnalysisResult

logger = logging.getLogger(__name__)


class AnalysisPersistenceError(RuntimeError):
    """Generation succeeded but the result could not be stored (M26 §5).

    Deliberately **not** an :class:`~app.ai.exceptions.LlmError`: the model did its
    job, and reporting this as an LLM failure would tell an operator to check a
    runtime that worked. The API maps it to a ``500`` naming the save, and the
    message never claims the analysis was retained.
    """


class SnapshotTooLargeError(ValueError):
    """The snapshot exceeds the configured character budget (M26 §6).

    Raised rather than truncated: saving a shortened snapshot while presenting it
    as complete would be exactly the fabrication the milestone forbids.
    """


@dataclass(frozen=True)
class SavedAnalysis:
    """One stored analysis, with its payload decoded for the wire.

    Attributes:
        analysis_id: The row's primary key.
        investigation_id: Which investigation holds it.
        analysis_type: ``alert`` or ``sequence``.
        alert_id: The anchor alert, or ``None`` when that alert has been deleted
            since (the row survives; only the reference is cleared).
        model: The model identifier the runtime reported.
        generated_at: ISO-8601 UTC instant the analysis was produced.
        snapshot_version: Which snapshot format the payload was written in.
        payload: The stored analysis payload, decoded.
        created_at: ISO-8601 UTC instant the row was written.
        snapshot_chars: Size of the stored JSON, for a page to show honestly.
    """

    analysis_id: int
    investigation_id: int
    analysis_type: str
    alert_id: int | None
    model: str
    generated_at: str
    snapshot_version: int
    payload: dict[str, object]
    created_at: str
    snapshot_chars: int


def build_alert_analysis_payload(result: "AnalysisResult") -> dict[str, object]:
    """Return the exact wire payload for one M24 analysis (M26 §4).

    Shared by the live route and the persistence path, so "what the operator saw"
    and "what was saved" are the same dict by construction rather than by two
    similar pieces of code agreeing.

    The payload carries ``completeness`` and ``dropped_sections`` — both measured
    by the server — and it does **not** carry the evidence set itself, which is a
    large internal structure. ``evidence_supplied`` below is the bounded,
    serialisable projection of it that a snapshot keeps.
    """
    from app.schemas.ai_analyst import AiAnalysisData

    payload = AiAnalysisData(
        alert_id=result.alert_id,
        generated_at=result.generated_at or _utc_now_iso(),
        model=result.model,
        analysis=result.analysis,
        completeness=result.completeness,
        dropped_sections=result.dropped_sections,
        prompt_chars=result.prompt_chars,
        output_tokens=result.output_tokens,
        duration_ms=result.duration_ms,
        done_reason=result.done_reason,
    )
    document = payload.model_dump(mode="json")
    # The evidence the model was *given*, which the response schema cannot carry
    # without turning every analysis into a second evidence dump (M26 §4). Bounded
    # to the references and labels, which is what a comparison or an audit needs.
    document["evidence_supplied"] = _evidence_supplied(result)
    return document


def build_sequence_analysis_payload(
    result: "SequenceAnalysisResult",
) -> dict[str, object]:
    """Return the exact wire payload for one M25 analysis (M26 §4).

    ``events`` here *is* the evidence the model was given, so no projection is
    needed: the sequence response already carries the ordered event list, the
    per-source availability and the measured coverage. Persisting this dict
    therefore preserves the supplied sequence, not merely the cited one.
    """
    from app.schemas.ai_sequence import (
        AiSequenceData,
        SequenceEventView,
        SequenceRelationshipView,
        SequenceSourceView,
        SequenceWindowView,
    )

    evidence = result.evidence
    payload = AiSequenceData(
        alert_id=result.alert_id,
        generated_at=result.generated_at or _utc_now_iso(),
        model=result.model,
        window=SequenceWindowView(
            start=evidence.completeness.window_start,
            end=evidence.completeness.window_end,
            lookback_seconds=evidence.window.lookback_seconds,
            lookforward_seconds=evidence.window.lookforward_seconds,
        ),
        events=[_sequence_event_view(event) for event in evidence.ordered_events()],
        undated_events=[
            _sequence_event_view(event) for event in evidence.undated_events
        ],
        sources=[
            SequenceSourceView(
                name=source.name,
                state=source.state,
                note=source.note,
                retention_note=source.retention_note,
            )
            for source in evidence.sources
        ],
        completeness=result.completeness,
        dropped_events=result.dropped_events,
        device_key=evidence.device_key,
        device_basis=evidence.device_basis,
        analysis=result.analysis,
        prompt_chars=result.prompt_chars,
        output_tokens=result.output_tokens,
        duration_ms=result.duration_ms,
        done_reason=result.done_reason,
    )
    return payload.model_dump(mode="json")


class AnalysisPersistenceService:
    """Store and read saved analyses, in sessions it does not share (M26 §5).

    Takes a **session factory**, never a session: the whole point is that the
    write happens in its own short-lived session opened *after* generation, so a
    long generation can never be inside a transaction this class controls.
    """

    def __init__(
        self,
        *,
        session_factory: SessionFactory = app_session_factory,
        snapshot_max_chars: int | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._snapshot_max_chars = int(
            snapshot_max_chars
            if snapshot_max_chars is not None
            else settings.investigation_snapshot_max_chars
        )

    def persist(
        self,
        *,
        investigation_id: int,
        analysis_type: str,
        alert_id: int | None,
        payload: dict[str, object],
        model: str,
        generated_at: str,
    ) -> SavedAnalysis:
        """Insert one saved analysis in a fresh, short-lived session.

        Args:
            investigation_id: The owning investigation. Already validated by the
                caller, which read it in its own short session.
            analysis_type: ``alert`` or ``sequence``.
            alert_id: The anchor alert, or ``None``.
            payload: The exact response dict to store.
            model: The model identifier to record.
            generated_at: ISO-8601 UTC when the analysis was produced.

        Returns:
            The stored analysis, decoded while the session is still open.

        Raises:
            SnapshotTooLargeError: If the serialised payload exceeds the
                configured budget. Raised **before** any write, so nothing is
                saved and no truncation is pretended.
            AnalysisPersistenceError: If the insert fails. Nothing is written;
                the transaction is rolled back and the session closed.
        """
        serialised = json.dumps(payload, ensure_ascii=False, sort_keys=False)
        if len(serialised) > self._snapshot_max_chars:
            raise SnapshotTooLargeError(
                f"This analysis is {len(serialised)} characters when serialised, "
                f"which exceeds the configured snapshot limit of "
                f"{self._snapshot_max_chars}. It was generated but not saved. "
                "Raise INVESTIGATION_SNAPSHOT_MAX_CHARS to store it."
            )

        session = self._session_factory()
        try:
            repository = InvestigationAnalysisRepository(session)
            row = repository.insert(
                investigation_id=int(investigation_id),
                analysis_type=str(analysis_type),
                alert_id=None if alert_id is None else int(alert_id),
                model=str(model or ""),
                generated_at=_parse_timestamp(generated_at),
                snapshot_json=serialised,
                snapshot_version=SNAPSHOT_VERSION,
            )
            # Decoded here, inside the session, rather than returning the row. The
            # insert commits, and this project's sessions expire attributes on
            # commit, so a caller reading ``row.id`` after the session closed would
            # try to refresh through a closed connection. Returning the decoded
            # value makes that lifetime rule impossible to trip over.
            return decode_snapshot(row)
        except SnapshotTooLargeError:
            raise
        except (SQLAlchemyError, ValueError) as exc:
            session.rollback()
            logger.error(
                "Failed to persist %s analysis for investigation %s: %s",
                analysis_type,
                investigation_id,
                type(exc).__name__,
            )
            raise AnalysisPersistenceError(
                "The analysis was generated but could not be saved, so it is not "
                "in this investigation's history. The reason is in the server "
                "log. Previously saved analyses are unaffected."
            ) from exc
        finally:
            session.close()

    def list(
        self,
        investigation_id: int,
        *,
        analysis_types: tuple[str, ...] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[InvestigationAnalysis]:
        """Return one investigation's saved analyses, newest first.

        Reads only: nothing here contacts a model or regenerates anything.
        """
        session = self._session_factory()
        try:
            return InvestigationAnalysisRepository(session).list_analyses(
                int(investigation_id),
                analysis_types=analysis_types,
                limit=limit,
                offset=offset,
            )
        finally:
            session.close()

    def count(
        self,
        investigation_id: int,
        *,
        analysis_types: tuple[str, ...] | None = None,
    ) -> int:
        """Return how many analyses one investigation holds."""
        session = self._session_factory()
        try:
            return InvestigationAnalysisRepository(session).count_analyses(
                int(investigation_id), analysis_types=analysis_types
            )
        finally:
            session.close()

    def get(
        self, investigation_id: int, analysis_id: int
    ) -> InvestigationAnalysis | None:
        """Return one saved analysis, or ``None``.

        Ownership is part of the lookup, so an analysis id belonging to another
        investigation answers exactly as an unknown id does (M26 §7.7).
        """
        session = self._session_factory()
        try:
            return InvestigationAnalysisRepository(
                session
            ).get_for_investigation(
                int(analysis_id), investigation_id=int(investigation_id)
            )
        finally:
            session.close()


def decode_snapshot(row: InvestigationAnalysis) -> SavedAnalysis:
    """Decode a stored row into a wire-ready value.

    A payload that will not parse is reported as an empty document with its size
    preserved rather than raising: one corrupt row must not make an investigation
    unreadable, and the size still tells an operator something was there.
    """
    try:
        payload = json.loads(row.snapshot_json)
    except (TypeError, ValueError):
        logger.warning(
            "Saved analysis %s holds unparseable JSON; reporting it empty",
            row.id,
        )
        payload = {}
    return SavedAnalysis(
        analysis_id=int(row.id),
        investigation_id=int(row.investigation_id),
        analysis_type=str(row.analysis_type),
        alert_id=None if row.alert_id is None else int(row.alert_id),
        model=str(row.model or ""),
        generated_at=_to_iso(row.generated_at),
        snapshot_version=int(row.snapshot_version),
        payload=payload if isinstance(payload, dict) else {"value": payload},
        created_at=_to_iso(row.created_at),
        snapshot_chars=len(row.snapshot_json or ""),
    )


# -- helpers ---------------------------------------------------------------


def _evidence_supplied(result: "AnalysisResult") -> dict[str, object]:
    """Project the evidence set the model was given onto a bounded document.

    Not the whole :class:`~app.ai.analyst.evidence_schemas.EvidenceSet`: a snapshot
    that embedded every record's full detail would duplicate the collector's work
    and could outgrow the snapshot budget. What is kept is what makes the snapshot
    answerable — which references were supplied, under which section, in which
    state, and how many were withheld.

    When the result carries no evidence set (an older caller), this returns an
    empty document with ``available: false`` rather than inventing one.
    """
    evidence = result.evidence
    if evidence is None:
        return {
            "available": False,
            "note": (
                "This analysis did not expose its evidence set, so the records "
                "supplied to the model cannot be listed."
            ),
        }
    sections = []
    for name, section in evidence.sections.items():
        sections.append(
            {
                "name": name,
                "state": section.state,
                "note": section.note,
                "references": [item.reference for item in section.records],
            }
        )
    return {
        "available": True,
        "record_total": evidence.record_total,
        "record_included": evidence.record_included,
        "truncated": evidence.truncated,
        "references": sorted(evidence.references()),
        "sections": sections,
    }


def _sequence_event_view(event):
    """Project one sequence event onto the wire view shared with M25's route."""
    from app.schemas.ai_sequence import (
        SequenceEventView,
        SequenceRelationshipView,
    )

    return SequenceEventView(
        event_id=event.event_id,
        event_type=event.event_type,
        observed_at=event.observed_at,
        end_at=event.end_at,
        relationship=SequenceRelationshipView(
            type=event.relationship.type,
            basis=event.relationship.basis,
            strength=event.relationship.strength,
        ),
        details=dict(event.details),
        undated=event.undated,
    )


def _utc_now_iso() -> str:
    """Return the current UTC instant as ISO-8601."""
    return datetime.now(timezone.utc).isoformat()


def _parse_timestamp(value: str) -> datetime:
    """Return an ISO-8601 instant as a naive UTC datetime for storage.

    A value that will not parse is stored as "now" rather than failing the insert:
    the analysis itself is sound, and a missing timestamp must not cost the
    operator the record. The generated time is already in the payload verbatim,
    so nothing is lost by the column falling back.
    """
    text = str(value or "").strip()
    if not text:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _to_iso(value: datetime | None) -> str:
    """Render a naive-UTC datetime as ISO-8601 with an explicit ``+00:00``."""
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


__all__ = [
    "ANALYSIS_TYPE_ALERT",
    "ANALYSIS_TYPE_SEQUENCE",
    "AnalysisPersistenceError",
    "AnalysisPersistenceService",
    "SavedAnalysis",
    "SnapshotTooLargeError",
    "build_alert_analysis_payload",
    "build_sequence_analysis_payload",
    "decode_snapshot",
]
