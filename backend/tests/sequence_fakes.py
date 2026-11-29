"""Shared builders for the M25 sequence suite.

Every sequence test needs the same three things: a real persisted alert primed
with device evidence, a collector wired to the isolated in-memory engine, and a
validated reply document the service can be handed. They live here so each test
file states only what is *different* about the behaviour it exercises.

**Nothing here mocks a sequence module.** The inventory and collector tests in
particular must exercise the real persistence and retrieval path — an M25 test
that stubbed :class:`SequenceCollector` would prove only that a stub returns what
it was told, while the property under test is exactly that the collector reads
what the database holds.

**The alert is created through `AlertService.process_finding`.** That is the path
production uses, so the `alert_evidence` rows the device-identity recovery reads
are the rows M11.15 actually writes rather than a hand-built shape that might not
match.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from app.ai.analyst.sequence.collector import (
    CollectedSequence,
    CollectorConfig,
    SequenceCollector,
)
from app.ai.analyst.sequence.ordering import to_iso
from app.ai.analyst.sequence.prompts import SequenceAnalysis
from app.ai.analyst.sequence.relationships import AnchorFacts
from app.ai.analyst.sequence.schemas import (
    EVENT_ALERT,
    EventRelationship,
    SequenceCompleteness,
    SequenceEvent,
    SequenceEvidence,
    SequenceWindow,
    SourceAvailability,
)
from app.alerts.queries import AlertQueries
from tests.alert_fakes import (
    ALERT_BASE_TIME,
    DESTINATION_DEVICE_ID,
    DESTINATION_IP,
    OTHER_SOURCE_IP,
    SOURCE_DEVICE_ID,
    SOURCE_IP,
    make_finding,
    make_service as make_alert_service,
)

#: The anchor's observation instant, as naive UTC — what the store returns and
#: what every comparison in M25 uses.
ANCHOR_AT = datetime(2026, 1, 1, 12, 0, 0)

#: The M8 keys the seeded finding's devices resolve to.
SOURCE_DEVICE_KEY = SOURCE_DEVICE_ID
DESTINATION_DEVICE_KEY = DESTINATION_DEVICE_ID


# -- seeding ---------------------------------------------------------------


def seed_alert(session_factory: Callable[[], Session], **overrides: Any) -> int:
    """Create one alert through the real persistence path and return its id.

    **Only the source device is supplied by default.** A finding that names both
    ends writes two device evidence rows, and :func:`resolve_identity` correctly
    refuses to guess which end is the subject — so a two-ended alert has *no*
    recoverable identity and its anomalies and baseline windows come back
    ``identity_unavailable``. That is the right behaviour, and a test that wants
    the join to succeed has to supply one device deliberately.

    Callers wanting the ambiguous case pass ``destination_device_id`` explicitly.
    """
    values: dict[str, Any] = {"source_device_id": SOURCE_DEVICE_ID}
    values.update(overrides)
    outcome = make_alert_service(session_factory).process_finding(make_finding(**values))
    assert outcome.alert is not None
    return int(outcome.alert.alert_id or 0)


def seed_ambiguous_alert(
    session_factory: Callable[[], Session], **overrides: Any
) -> int:
    """Create an alert whose evidence names two different devices.

    Used by the tests that assert ambiguity is refused rather than guessed at.
    """
    values: dict[str, Any] = {
        "source_device_id": SOURCE_DEVICE_ID,
        "destination_device_id": DESTINATION_DEVICE_ID,
    }
    values.update(overrides)
    return seed_alert(session_factory, **values)


def seed_alert_at(
    session_factory: Callable[[], Session], *, offset_seconds: float, **overrides: Any
) -> int:
    """Create a distinct alert ``offset_seconds`` away from the anchor instant.

    Two things are varied so the new finding is genuinely a *second* alert:

    * the timestamp, so it lands where the test needs it;
    * the source address, because M11 folds repeated findings for the same rule
      and endpoints inside the deduplication window into one alert row. Without
      this a "neighbour" is silently the anchor, and a test asserting two events
      would be testing deduplication instead of retrieval.
    """
    overrides.setdefault("timestamp", ALERT_BASE_TIME + offset_seconds)
    overrides.setdefault("source_ip", OTHER_SOURCE_IP)
    return seed_alert(session_factory, **overrides)


# -- collector -------------------------------------------------------------


def collector_for(
    session_factory: Callable[[], Session], **config: Any
) -> SequenceCollector:
    """Build a collector over the isolated database."""
    return SequenceCollector(
        queries=AlertQueries(session_factory=session_factory),
        session_factory=session_factory,
        config=CollectorConfig(**config) if config else None,
    )


def collect_for(
    session_factory: Callable[[], Session], alert_id: int, **config: Any
) -> CollectedSequence:
    """Collect and assert the anchor was found.

    ``collect`` returns ``None`` for an absent alert, which every caller here has
    already ruled out. Asserting once keeps each test to the property it is about
    and lets a type checker see a non-optional value.
    """
    collected = collector_for(session_factory, **config).collect(alert_id)
    assert collected is not None
    return collected


# -- event builders --------------------------------------------------------
#
# Hand-built events are used by the ordering, relationship and prompt tests,
# which are about a rule rather than about retrieval. The collector tests do not
# use them: that suite reads whatever the database actually holds.


def relationship(
    *, kind: str = "device", basis: str = "exact_device_key_match", strength: str = "strong"
) -> EventRelationship:
    """Build one relationship classification."""
    return EventRelationship(type=kind, basis=basis, strength=strength)


def make_event(
    event_id: str = "alert:2",
    *,
    event_type: str = EVENT_ALERT,
    occurred_at: datetime | None = ANCHOR_AT,
    end_at: str | None = None,
    relationship_row: EventRelationship | None = None,
    details: dict[str, object] | None = None,
    undated: bool = False,
) -> SequenceEvent:
    """Build one sequence event, defaulting to a dated alert."""
    return SequenceEvent(
        event_id=event_id,
        event_type=event_type,
        occurred_at=occurred_at,
        observed_at=to_iso(occurred_at),
        end_at=end_at,
        relationship=relationship_row
        or relationship(kind="anchor", basis="anchor_alert", strength="direct"),
        details=details or {},
        undated=undated,
    )


def anchor_facts(*, alert_id: int = 1, **overrides: Any) -> AnchorFacts:
    """Build the anchor identifiers a relationship rule consults."""
    values: dict[str, Any] = {
        "alert_id": alert_id,
        "correlation_key": f"port_scan|{SOURCE_IP}|{DESTINATION_IP}|TCP|mac:aa|dd|-",
        "device_key": SOURCE_DEVICE_KEY,
        "source_ip": SOURCE_IP,
        "destination_ip": DESTINATION_IP,
        "connection_id": None,
    }
    values.update(overrides)
    return AnchorFacts(**values)


def make_evidence(
    *,
    alert_id: int = 1,
    events: list[SequenceEvent] | None = None,
    undated_events: list[SequenceEvent] | None = None,
    sources: list[SourceAvailability] | None = None,
    device_key: str | None = SOURCE_DEVICE_KEY,
    device_basis: str = "mac_identity_from_alert_evidence",
) -> SequenceEvidence:
    """Build a complete sequence evidence set for the prompt and service tests.

    The anchor is always ``alert:{alert_id}`` and always present, because that is
    the one guarantee :class:`SequenceEvidence` makes.
    """
    anchor = make_event(
        f"alert:{alert_id}",
        occurred_at=ANCHOR_AT,
        relationship_row=relationship(kind="anchor", basis="anchor_alert", strength="direct"),
    )
    dated = list(events or [])
    undated = list(undated_events or [])
    start = ANCHOR_AT - timedelta(hours=1)
    end = ANCHOR_AT + timedelta(minutes=15)
    availability = sources or [
        SourceAvailability(name="alerts", state="available", note="1 record(s) retrieved."),
        SourceAvailability(name="connections", state="empty", note=""),
        SourceAvailability(name="anomalies", state="empty", note=""),
        SourceAvailability(name="baselines", state="empty", note=""),
    ]
    total = len(dated) + len(undated) + 1

    return SequenceEvidence(
        alert_id=alert_id,
        anchor=anchor,
        window=SequenceWindow(
            start=start, end=end, lookback_seconds=3600.0, lookforward_seconds=900.0
        ),
        events=dated,
        undated_events=undated,
        sources=availability,
        completeness=SequenceCompleteness(
            window_start=to_iso(start) or "",
            window_end=to_iso(end) or "",
            events_total=total,
            events_included=total,
            events_truncated=False,
            undated_events=len(undated),
            truncated_categories=[],
            sources={source.name: source.state for source in availability},
        ),
        dropped_events=[],
        device_key=device_key,
        device_basis=device_basis,
    )


# -- reply documents -------------------------------------------------------


def analysis_document(**overrides: Any) -> dict[str, Any]:
    """Return a schema-valid reply document, with fields overridable.

    A plain dict rather than a model, so a test can produce a *deliberately*
    invalid reply — a fabricated reference, a missing section, an over-long
    statement — without a validator refusing to build the object it is trying to
    hand the parser.
    """
    document: dict[str, Any] = {
        "executive_summary": "Three records span four minutes around the anchor.",
        "timeline": [
            {"event_id": "alert:1", "statement": "The anchor was recorded here."},
            {"event_id": "alert:2", "statement": "A second alert followed."},
        ],
        "key_observations": [
            {
                "statement": "Two alerts name the same source address.",
                "evidence_references": ["alert:1", "alert:2"],
            }
        ],
        "relationship_analysis": [
            {
                "statement": "The records share a recovered device.",
                "evidence_references": ["alert:1", "alert:2"],
                "relationship_strength": "strong",
            }
        ],
        "possible_patterns": ["Possible reconnaissance."],
        "changes_and_anomalies": [],
        "unknowns": ["No anomaly evaluation covered this window."],
        "recommended_investigation": ["Review other alerts from this address."],
        "assessment_limitations": "Advisory assistance, not a verdict.",
        "confidence_basis": "The anchor is present; anomalies were not readable.",
    }
    document.update(overrides)
    return document


def analysis_model(**overrides: Any) -> SequenceAnalysis:
    """Return a validated reply model, for citation tests."""
    return SequenceAnalysis.model_validate(analysis_document(**overrides))


__all__ = [
    "ANCHOR_AT",
    "DESTINATION_DEVICE_KEY",
    "OTHER_SOURCE_IP",
    "SOURCE_DEVICE_KEY",
    "SOURCE_IP",
    "analysis_document",
    "analysis_model",
    "anchor_facts",
    "collect_for",
    "collector_for",
    "make_evidence",
    "make_event",
    "relationship",
    "seed_alert",
    "seed_alert_at",
    "seed_ambiguous_alert",
]
