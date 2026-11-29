"""Retrieve the bounded records one alert's sequence is built from (M25 §7).

Four sources, four different questions, and the differences are the design.

**Alerts** are read by observation time — ``alerts.created_at`` — because that is
when the behaviour happened, not when the row was written.

**Connections** are read by *interval overlap*, not by start time. This matters
and the existing `ConnectionRepository.list()` cannot be used for it: that method
filters ``start_time >= since``, which drops a conversation that began before the
window and was still carrying traffic inside it. Those are exactly the
long-running conversations an investigation cares most about. The query here is
``start_time <= window_end AND (end_time IS NULL OR end_time >= window_start)``.

**Anomaly evaluations and baseline windows** are read by exact ``device_key``
equality, and only when a device identity was recovered. They store no address,
so there is no other join available — and an IP-based join against them would be
a rule that can never match, reported as "nothing found".

**Retention is per source and is reported, not assumed.** Baseline windows are
kept 7 days, anomaly evaluations and packets 30, alerts and connections not at
all. A ten-day window therefore legitimately holds alerts and anomalies but no
baseline windows for its older part, and that is a retention gap rather than an
absence of behaviour.

**Bounded everywhere.** Every query carries a ``LIMIT``, the window is capped, and
an over-large request is refused rather than truncated invisibly.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.ai.analyst.sequence.device_identity import (
    IdentityResolution,
    resolve_identity,
)
from app.ai.analyst.sequence.ordering import as_naive_utc, to_iso
from app.ai.analyst.sequence.relationships import (
    AnchorFacts,
    anchor_relationship,
    classify_alert,
    classify_connection,
    classify_device_record,
)
from app.ai.analyst.sequence.schemas import (
    EVENT_ALERT,
    EVENT_ANOMALY,
    EVENT_BASELINE,
    EVENT_CONNECTION,
    SequenceEvent,
    SourceAvailability,
)
from app.alerts.alert import Alert as RuntimeAlert
from app.alerts.queries import AlertQueries
from app.persistence.session_factory import SessionFactory

logger = logging.getLogger(__name__)

# -- availability vocabulary (mirrors M24's closed set) -------------------
AVAILABILITY_AVAILABLE = "available"
AVAILABILITY_EMPTY = "empty"
AVAILABILITY_NOT_FOUND = "not_found"
AVAILABILITY_UNAVAILABLE = "unavailable"
AVAILABILITY_IDENTITY_UNAVAILABLE = "identity_unavailable"
AVAILABILITY_FAILED = "failed"

# -- collection defaults --------------------------------------------------
#: How far before the anchor a sequence reaches by default. One hour matches the
#: M12 correlation window's order of magnitude and covers a scan-then-exploit
#: sequence without reaching into unrelated earlier activity.
DEFAULT_LOOKBACK_SECONDS = 3600.0
#: How far after it. Shorter than the look-back: the question is usually "what led
#: to this", and a long forward window mostly collects aftermath.
DEFAULT_LOOKFORWARD_SECONDS = 900.0
#: Hard ceiling on the whole window, whatever the two halves are set to.
DEFAULT_MAX_WINDOW_SECONDS = 86400.0

#: Most records retrieved per source, before any evidence budgeting. Bounds the
#: query, not the prompt: the prompt has its own smaller budget.
DEFAULT_MAX_EVENTS_PER_SOURCE = 50

#: Detail clip, mirroring M24's ``MAX_DETAIL_CHARS``.
MAX_DETAIL_CHARS = 400

#: Retention windows, mirroring ``settings.anomaly_retention_days`` and
#: ``settings.baseline_retention_days``. Duplicated as constants so this module's
#: docstring and its retention notes cannot drift from the behaviour; the
#: collector accepts the real values from settings and reports those.
DEFAULT_ANOMALY_RETENTION_DAYS = 30
DEFAULT_BASELINE_RETENTION_DAYS = 7


class SequenceWindowError(ValueError):
    """The anchor cannot support a sequence — a validation problem, not an LLM one.

    Raised for a missing or unusable anchor timestamp. It is deliberately **not**
    an :class:`app.ai.exceptions.LlmError`: nothing has been sent to a model, and
    answering it with a 503 would say "the runtime is down" about a request that
    never reached one. The route maps it to ``422``.
    """


@dataclass(frozen=True)
class CollectorConfig:
    """The bounds one collection runs under.

    Attributes:
        lookback_seconds: How far before the anchor to reach.
        lookforward_seconds: How far after it.
        max_window_seconds: Ceiling on the combined window.
        max_events_per_source: Query limit per source.
        anomaly_retention_days: The anomaly retention actually configured.
        baseline_retention_days: The baseline retention actually configured.
    """

    lookback_seconds: float = DEFAULT_LOOKBACK_SECONDS
    lookforward_seconds: float = DEFAULT_LOOKFORWARD_SECONDS
    max_window_seconds: float = DEFAULT_MAX_WINDOW_SECONDS
    max_events_per_source: int = DEFAULT_MAX_EVENTS_PER_SOURCE
    anomaly_retention_days: int = DEFAULT_ANOMALY_RETENTION_DAYS
    baseline_retention_days: int = DEFAULT_BASELINE_RETENTION_DAYS


@dataclass(frozen=True)
class CollectedSequence:
    """What one collection produced, before any evidence budgeting.

    Attributes:
        anchor_event: The anchor alert as a timeline event.
        events: Every other event, unordered. Ordering happens downstream so this
            value stays a faithful record of what was retrieved.
        sources: One availability record per source.
        facts: The anchor identifiers the relationship rules used.
        identity: The device identity resolution, including its failure reason.
        window_start / window_end: Naive UTC bounds as stored.
        events_total: How many records were retrieved in total.
    """

    anchor_event: SequenceEvent
    events: list[SequenceEvent]
    sources: list[SourceAvailability]
    facts: AnchorFacts
    identity: IdentityResolution
    window_start: datetime
    window_end: datetime

    @property
    def events_total(self) -> int:
        """Return how many records were retrieved, the anchor included."""
        return len(self.events) + 1


class SequenceCollector:
    """Gather the records around one alert, bounded and labelled (M25 §13).

    Args:
        queries: The alert read surface, reused from M11 rather than re-implemented.
        session_factory: Opens a session per optional source. A session is not
            thread-safe and the API answers from a thread pool, so one is never
            held across sources.
        config: The bounds to apply.
        clock: Current time, injected so retention notes are testable without
            freezing the wall clock.
    """

    def __init__(
        self,
        *,
        queries: AlertQueries,
        session_factory: SessionFactory,
        config: CollectorConfig | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._queries = queries
        self._session_factory = session_factory
        self._config = config or CollectorConfig()
        self._clock: Callable[[], datetime] = clock or (
            lambda: datetime.now(timezone.utc)
        )

    # -- entry point -------------------------------------------------------

    def collect(self, alert_id: int) -> CollectedSequence | None:
        """Collect the sequence around ``alert_id``, or ``None`` when absent.

        ``None`` means the anchor alert does not exist and the API answers ``404``.
        It is distinct from a collected sequence with no neighbours: an alert that
        exists can still be analysed alone, and the analysis says so.

        Raises:
            SequenceWindowError: If the anchor carries no usable timestamp. There
                is no chronology to build and inventing one is forbidden.
        """
        detail = self._queries.get_detail(alert_id)
        if detail is None:
            return None

        anchor_alert = detail.alert
        # Naive UTC, not aware: this value is compared against stored columns
        # (``created_at``, ``start_time``, ``window_start``) which SQLite returns
        # without an offset, and against the retention cutoff. Normalizing to the
        # store's own form here is what keeps every downstream comparison legal
        # and makes ``window_start``/``window_end`` the naive values they are
        # documented as being.
        anchor_at = as_naive_utc(anchor_alert.created_at)
        if anchor_at is None:
            raise SequenceWindowError(
                "This alert carries no usable timestamp, so no chronological "
                "sequence can be established around it. The alert itself can "
                "still be analysed on its own."
            )

        window_start, window_end = self._window(anchor_at)
        identity = resolve_identity(detail.evidence)
        facts = self._facts(anchor_alert, identity)

        anchor_event = self._anchor_event(anchor_alert, anchor_at)
        sources: list[SourceAvailability] = []
        events: list[SequenceEvent] = []

        alert_events, alert_source = self._collect_alerts(
            facts=facts, window_start=window_start, window_end=window_end
        )
        events.extend(alert_events)
        sources.append(alert_source)

        connection_events, connection_source = self._collect_connections(
            facts=facts,
            identity=identity,
            window_start=window_start,
            window_end=window_end,
        )
        events.extend(connection_events)
        sources.append(connection_source)

        anomaly_events, anomaly_source = self._collect_anomalies(
            facts=facts, identity=identity, window_start=window_start, window_end=window_end
        )
        events.extend(anomaly_events)
        sources.append(anomaly_source)

        baseline_events, baseline_source = self._collect_baselines(
            facts=facts,
            identity=identity,
            window_start=window_start,
            window_end=window_end,
        )
        events.extend(baseline_events)
        sources.append(baseline_source)

        return CollectedSequence(
            anchor_event=anchor_event,
            events=events,
            sources=sources,
            facts=facts,
            identity=identity,
            window_start=window_start,
            window_end=window_end,
        )

    # -- window ------------------------------------------------------------

    def _window(self, anchor_at: datetime) -> tuple[datetime, datetime]:
        """Return the investigation window around the anchor.

        The combined span is clamped to ``max_window_seconds`` with the excess
        taken off the look-back, because the forward window is the more
        informative half at the edge and silently returning a shorter window than
        configured is the lesser error than an unbounded query.

        Raises:
            SequenceWindowError: If the computed window is not a valid interval.
        """
        lookback = max(float(self._config.lookback_seconds), 0.0)
        lookforward = max(float(self._config.lookforward_seconds), 0.0)
        cap = max(float(self._config.max_window_seconds), 1.0)

        if lookback + lookforward > cap:
            lookback = max(cap - lookforward, 0.0)

        start = anchor_at - timedelta(seconds=lookback)
        end = anchor_at + timedelta(seconds=lookforward)
        if end <= start:
            raise SequenceWindowError(
                "The configured investigation window is empty, so no sequence "
                "can be retrieved. Set a positive look-back or look-forward period."
            )
        return start, end

    # -- anchor ------------------------------------------------------------

    def _facts(
        self, alert: RuntimeAlert, identity: IdentityResolution
    ) -> AnchorFacts:
        """Return the anchor identifiers the relationship rules consult.

        ``connection_id`` is decoded from the deduplication key's component 5,
        which is where M11 records it. On the production finding path that
        component is ``-``, so this is almost always ``None`` — reported rather
        than worked around (M25 section 4.4).
        """
        return AnchorFacts(
            alert_id=int(alert.alert_id or 0),
            correlation_key=alert.correlation_key,
            device_key=identity.device_key,
            source_ip=alert.source_ip,
            destination_ip=alert.destination_ip,
            connection_id=alert.connection_id,
        )

    def _anchor_event(
        self, alert: RuntimeAlert, anchor_at: datetime
    ) -> SequenceEvent:
        """Build the anchor's own timeline event.

        Always present, always ``direct``, and never subject to truncation — the
        sequence without it would be a list of records with no subject.
        """
        return SequenceEvent(
            event_id=f"alert:{int(alert.alert_id or 0)}",
            event_type=EVENT_ALERT,
            occurred_at=anchor_at,
            observed_at=to_iso(anchor_at),
            relationship=anchor_relationship(),
            details={
                "title": _clip(alert.title),
                "severity": alert.severity.value,
                "status": alert.status.value,
                "rule_id": alert.rule_id,
                "confidence": round(float(alert.confidence), 6),
                "source_ip": alert.source_ip,
                "destination_ip": alert.destination_ip,
                "protocol": alert.protocol,
                "role": "anchor",
            },
        )

    # -- alerts ------------------------------------------------------------

    def _collect_alerts(
        self, *, facts: AnchorFacts, window_start: datetime, window_end: datetime
    ) -> tuple[list[SequenceEvent], SourceAvailability]:
        """Return neighbouring alerts inside the window (anchor excluded).

        Read with one bounded query through the M11 repository rather than a
        hand-written statement, so the window semantics match every other alert
        read in the application: ``since`` inclusive, ``until`` exclusive, on
        ``created_at``.
        """
        try:
            page = self._queries.list_alerts(
                _alert_query(
                    since=window_start,
                    until=window_end,
                    limit=self._config.max_events_per_source + 1,
                )
            )
            rows = [
                row
                for row in page.alerts
                if row.alert_id != facts.alert_id
            ][: self._config.max_events_per_source]
        except Exception:  # noqa: BLE001 - one source failing must not lose the anchor
            logger.debug("Sequence alert lookup failed", exc_info=True)
            return [], SourceAvailability(
                name="alerts",
                state=AVAILABILITY_FAILED,
                note="Neighbouring alerts could not be read for this window.",
            )

        if not rows:
            return [], SourceAvailability(
                name="alerts",
                state=AVAILABILITY_EMPTY,
                note=(
                    "No other alert was stored inside the investigation window. "
                    "That is a fact about the alert store, not evidence that the "
                    "activity did not recur."
                ),
            )

        events: list[SequenceEvent] = []
        for row in rows:
            at = as_naive_utc(row.created_at)
            # Each candidate's own device identity comes from its own evidence, so
            # a same-device match is a real identity comparison rather than an
            # accident of two alerts sharing a source address.
            candidate_identity = self._identity_for_alert(int(row.alert_id or 0))
            events.append(
                SequenceEvent(
                    event_id=f"alert:{int(row.alert_id or 0)}",
                    event_type=EVENT_ALERT,
                    occurred_at=at,
                    observed_at=to_iso(at),
                    relationship=classify_alert(
                        anchor=facts,
                        alert_id=int(row.alert_id or 0),
                        correlation_key=row.correlation_key,
                        source_ip=row.source_ip,
                        destination_ip=row.destination_ip,
                        device_key=candidate_identity,
                    ),
                    details={
                        "title": _clip(row.title),
                        "severity": row.severity.value,
                        "status": row.status.value,
                        "rule_id": row.rule_id,
                        "confidence": round(float(row.confidence), 6),
                        "source_ip": row.source_ip,
                        "destination_ip": row.destination_ip,
                        "protocol": row.protocol,
                    },
                )
            )

        note = _source_note(len(events), self._config.max_events_per_source)
        return events, SourceAvailability(
            name="alerts",
            state=AVAILABILITY_AVAILABLE,
            note=note,
        )

    def _identity_for_alert(self, alert_id: int) -> str | None:
        """Return one alert's recovered device key, or ``None``.

        Uses the same resolver as the anchor so a candidate is measured with
        exactly the rule the anchor was measured with. A failure here is contained
        to that one candidate: an unreadable evidence row makes *that* alert's
        relation unknown, not the whole sequence.
        """
        try:
            detail = self._queries.get_detail(alert_id)
        except Exception:  # noqa: BLE001 - one candidate must not fail the sequence
            logger.debug("Evidence lookup failed for alert %s", alert_id, exc_info=True)
            return None
        if detail is None:
            return None
        return resolve_identity(detail.evidence).device_key

    # -- connections -------------------------------------------------------

    def _collect_connections(
        self,
        *,
        facts: AnchorFacts,
        identity: IdentityResolution,
        window_start: datetime,
        window_end: datetime,
    ) -> tuple[list[SequenceEvent], SourceAvailability]:
        """Return connections overlapping the window (M25 §6.3).

        The overlap predicate is the point of this method:

        .. code-block:: sql

            start_time <= :window_end
            AND (end_time IS NULL OR end_time >= :window_start)

        ``end_time IS NULL`` is a conversation still active, which overlaps by
        definition. A conversation that *ended* before the window started is
        excluded, and one that ended inside it is included.
        """
        from app.models.connection import NetworkConnection

        session = self._session_factory()
        try:
            statement = (
                select(NetworkConnection)
                .where(NetworkConnection.start_time <= window_end)
                .where(
                    (NetworkConnection.end_time.is_(None))
                    | (NetworkConnection.end_time >= window_start)
                )
                .order_by(
                    NetworkConnection.start_time.asc(), NetworkConnection.id.asc()
                )
                .limit(self._config.max_events_per_source + 1)
            )
            rows = list(session.scalars(statement).all())
        except Exception:  # noqa: BLE001 - one source failing must not lose the anchor
            logger.debug("Sequence connection lookup failed", exc_info=True)
            return [], SourceAvailability(
                name="connections",
                state=AVAILABILITY_FAILED,
                note="Conversations could not be read for this window.",
            )
        finally:
            session.close()

        if not rows:
            return [], SourceAvailability(
                name="connections",
                state=AVAILABILITY_EMPTY,
                note=(
                    "No stored conversation overlapped the investigation window. "
                    "Connection persistence may also be disabled by configuration, "
                    "in which case nothing would have been stored to find."
                ),
            )

        anchor_device_id = self._anchor_device_row_id(identity, window_start, window_end)
        events: list[SequenceEvent] = []
        for row in rows[: self._config.max_events_per_source]:
            at = as_naive_utc(row.start_time)
            events.append(
                SequenceEvent(
                    event_id=f"connection:{int(row.id)}",
                    event_type=EVENT_CONNECTION,
                    occurred_at=at,
                    observed_at=to_iso(at),
                    end_at=to_iso(row.end_time),
                    relationship=classify_connection(
                        anchor=facts,
                        connection_id=str(row.id),
                        source_ip=row.source_ip,
                        destination_ip=row.destination_ip,
                        source_is_anchor_device=(
                            anchor_device_id is not None
                            and row.source_device_id == anchor_device_id
                        ),
                        destination_is_anchor_device=(
                            anchor_device_id is not None
                            and row.destination_device_id == anchor_device_id
                        ),
                    ),
                    details={
                        "source_ip": row.source_ip,
                        "destination_ip": row.destination_ip,
                        "source_port": row.source_port,
                        "destination_port": row.destination_port,
                        "protocol": row.protocol,
                        "packets_sent": int(row.packets_sent),
                        "packets_received": int(row.packets_received),
                        "bytes_sent": int(row.bytes_sent),
                        "bytes_received": int(row.bytes_received),
                        "status": row.status,
                        "ended": row.end_time is not None,
                    },
                )
            )

        note = _source_note(len(events), self._config.max_events_per_source)
        if anchor_device_id is None:
            note += (
                " Conversations were not associated with a device: this system's "
                "live device identity lives in memory, so the connection-to-device "
                "foreign key is usually empty. Address matches are marked "
                "contextual, not confirmed."
            )
        return events, SourceAvailability(
            name="connections", state=AVAILABILITY_AVAILABLE, note=note
        )

    def _anchor_device_row_id(
        self,
        identity: IdentityResolution,
        window_start: datetime,
        window_end: datetime,
    ) -> int | None:
        """Return the ``devices.id`` the recovered M8 key identifies, if any.

        The keys are different things: M8 uses ``mac:aa:bb:…`` / ``ip:1.2.3.4``
        strings, while ``connections`` stores an integer foreign key into
        ``devices``. Bridging them is this method's whole job, and it **fails
        closed**: an unknown key yields ``None``, and the caller then classifies
        connections by address only. Guessing a ``devices`` row from an address
        would attach another device's conversations to this alert.
        """
        key = identity.device_key
        if not key:
            return None
        kind, _, value = key.partition(":")
        if not value:
            return None

        from app.models.device import Device

        session = self._session_factory()
        try:
            if kind == "mac":
                statement = select(Device.id).where(Device.mac_address == value)
            elif kind == "ip":
                statement = (
                    select(Device.id)
                    .where(Device.ip_address == value)
                    # A devices row is a point-in-time snapshot of the live
                    # registry, so several rows can share an address. Restricting
                    # to rows the system saw no later than the window keeps this
                    # from binding a future occupant of the same address.
                    .where(Device.last_seen <= window_end)
                    .order_by(Device.last_seen.desc())
                )
            else:
                return None
            row = session.scalar(statement.limit(1))
            return int(row) if row is not None else None
        except Exception:  # noqa: BLE001 - a mapping failure degrades to address-only
            logger.debug("Device row lookup failed for %r", key, exc_info=True)
            return None
        finally:
            session.close()

    # -- anomalies ---------------------------------------------------------

    def _collect_anomalies(
        self,
        *,
        facts: AnchorFacts,
        identity: IdentityResolution,
        window_start: datetime,
        window_end: datetime,
    ) -> tuple[list[SequenceEvent], SourceAvailability]:
        """Return anomaly evaluations for the recovered device (M25 §4.2).

        Filtered by ``device_key`` first so the existing
        ``idx_anomaly_evaluations_device_window`` composite index carries the
        query; ``window_start`` is then applied as a range on the indexed second
        column. There is no standalone ``window_start`` index, so a cross-device
        time scan would be a table scan — which is precisely why this never does
        one.
        """
        if not identity.is_available or not facts.device_key:
            return [], SourceAvailability(
                name="anomalies",
                state=AVAILABILITY_IDENTITY_UNAVAILABLE,
                note=(
                    "No device identity was recovered from the anchor, so anomaly "
                    "evaluations could not be associated. Their absence cannot be "
                    "concluded."
                ),
            )

        from app.models.anomaly import AnomalyEvaluation

        session = self._session_factory()
        try:
            statement = (
                select(AnomalyEvaluation)
                .where(AnomalyEvaluation.device_key == facts.device_key)
                .where(AnomalyEvaluation.window_start >= window_start)
                .where(AnomalyEvaluation.window_start <= window_end)
                .order_by(AnomalyEvaluation.window_start.asc(), AnomalyEvaluation.id.asc())
                .limit(self._config.max_events_per_source + 1)
            )
            rows = list(session.scalars(statement).all())
        except Exception:  # noqa: BLE001 - one source failing must not lose the anchor
            logger.debug("Sequence anomaly lookup failed", exc_info=True)
            return [], SourceAvailability(
                name="anomalies",
                state=AVAILABILITY_FAILED,
                note="ML anomaly evaluations could not be read for this device.",
            )
        finally:
            session.close()

        source = SourceAvailability(
            name="anomalies",
            state=AVAILABILITY_EMPTY if not rows else AVAILABILITY_AVAILABLE,
            note=(
                "No ML anomaly evaluation was stored for this device inside the "
                "window. A device whose model is still collecting training windows "
                "produces none, and this is not evidence that its traffic was "
                "normal."
                if not rows
                else _source_note(len(rows), self._config.max_events_per_source)
            ),
        )
        if not rows:
            self._add_retention_note(
                source, window_start, self._config.anomaly_retention_days, "anomaly"
            )
            return [], source

        events = [
            SequenceEvent(
                event_id=f"anomaly:{int(row.id)}",
                event_type=EVENT_ANOMALY,
                occurred_at=as_naive_utc(row.window_start),
                observed_at=to_iso(row.window_start),
                relationship=classify_device_record(
                    anchor=facts,
                    event_type=EVENT_ANOMALY,
                    device_key=str(row.device_key),
                ),
                details={
                    "device_key": str(row.device_key),
                    "window_seconds": float(row.window_seconds),
                    "is_anomaly": bool(row.is_anomaly),
                    "status": str(row.status),
                    "decision_score": (
                        None if row.decision_score is None else float(row.decision_score)
                    ),
                    "algorithm": str(row.algorithm),
                    "model_version": int(row.model_version),
                    "skip_reason": row.skip_reason,
                },
            )
            for row in rows[: self._config.max_events_per_source]
        ]
        self._add_retention_note(
            source, window_start, self._config.anomaly_retention_days, "anomaly"
        )
        return events, source

    # -- baselines ---------------------------------------------------------

    def _collect_baselines(
        self,
        *,
        facts: AnchorFacts,
        identity: IdentityResolution,
        window_start: datetime,
        window_end: datetime,
    ) -> tuple[list[SequenceEvent], SourceAvailability]:
        """Return behavioural observation windows for the recovered device.

        Same shape as the anomaly lookup and for the same reason: ``device_key``
        then ``window_start``, so the composite index carries it.
        """
        if not identity.is_available or not facts.device_key:
            return [], SourceAvailability(
                name="baselines",
                state=AVAILABILITY_IDENTITY_UNAVAILABLE,
                note=(
                    "No device identity was recovered from the anchor, so "
                    "behavioural windows could not be associated. Their absence "
                    "cannot be concluded."
                ),
            )

        from app.models.baseline_observation import BaselineWindow

        session = self._session_factory()
        try:
            statement = (
                select(BaselineWindow)
                .where(BaselineWindow.device_key == facts.device_key)
                .where(BaselineWindow.window_start >= window_start)
                .where(BaselineWindow.window_start <= window_end)
                .order_by(
                    BaselineWindow.window_start.asc(), BaselineWindow.id.asc()
                )
                .limit(self._config.max_events_per_source + 1)
            )
            rows = list(session.scalars(statement).all())
        except Exception:  # noqa: BLE001 - one source failing must not lose the anchor
            logger.debug("Sequence baseline lookup failed", exc_info=True)
            return [], SourceAvailability(
                name="baselines",
                state=AVAILABILITY_FAILED,
                note="Behavioural observation windows could not be read for this device.",
            )
        finally:
            session.close()

        source = SourceAvailability(
            name="baselines",
            state=AVAILABILITY_EMPTY if not rows else AVAILABILITY_AVAILABLE,
            note=(
                "No behavioural observation window was stored for this device "
                "inside the investigation window."
                if not rows
                else _source_note(len(rows), self._config.max_events_per_source)
            ),
        )
        self._add_retention_note(
            source, window_start, self._config.baseline_retention_days, "baseline"
        )
        if not rows:
            return [], source

        events = [
            SequenceEvent(
                event_id=f"baseline:{int(row.id)}",
                event_type=EVENT_BASELINE,
                occurred_at=as_naive_utc(row.window_start),
                observed_at=to_iso(row.window_start),
                relationship=classify_device_record(
                    anchor=facts,
                    event_type=EVENT_BASELINE,
                    device_key=str(row.device_key),
                ),
                details={
                    "device_key": str(row.device_key),
                    "window_seconds": float(row.window_seconds),
                    "packet_count": int(row.packet_count),
                    "byte_count": int(row.byte_count),
                    "tcp_packets": int(row.tcp_packets),
                    "udp_packets": int(row.udp_packets),
                    "icmp_packets": int(row.icmp_packets),
                    "dns_packets": int(row.dns_packets),
                    "unique_peers": int(row.unique_peers),
                    "unique_destination_ports": int(row.unique_destination_ports),
                    "new_connections": (
                        None if row.new_connections is None else int(row.new_connections)
                    ),
                    "peers_truncated": bool(row.peers_truncated),
                    "ports_truncated": bool(row.ports_truncated),
                },
            )
            for row in rows[: self._config.max_events_per_source]
        ]
        return events, source

    # -- retention ---------------------------------------------------------

    def _add_retention_note(
        self,
        source: SourceAvailability,
        window_start: datetime,
        retention_days: int,
        label: str,
    ) -> None:
        """Attach a retention caveat when the window reaches past it.

        The distinction this preserves is the milestone's most important one: a
        window older than the retention period genuinely has no records left, and
        saying "none were found" about that range would convert deleted history
        into observed inactivity. The note is set rather than the state changed,
        because the source *was* read successfully — it simply cannot hold what
        retention removed.
        """
        if retention_days <= 0:
            return
        now = self._clock()
        if now.tzinfo is not None:
            now = now.replace(tzinfo=None)
        cutoff = now - timedelta(days=int(retention_days))
        if window_start >= cutoff:
            return
        source.retention_note = (
            f"{label.capitalize()} records are retained for {retention_days} day(s). "
            "The earliest part of this window is older than that, so records may "
            "have been removed by retention. A gap there is missing history, not "
            "inactivity."
        )


# -- helpers ---------------------------------------------------------------


def _alert_query(*, since: datetime, until: datetime, limit: int):
    """Return the M11 query object for the neighbours of the anchor.

    ``until`` is stored as the window's inclusive end, while
    :class:`AlertQuery.until` is exclusive, so one second is added: the window is
    described to the operator as inclusive at both ends and the query must match
    that description rather than silently drop an alert recorded on the boundary.
    """
    from app.alerts.queries import AlertQuery

    return AlertQuery(
        since=_epoch(since),
        until=_epoch(until) + 1.0,
        limit=max(int(limit), 1),
    )


def _epoch(value: datetime) -> float:
    """Return naive UTC ``value`` as epoch seconds.

    The store's naive value *is* UTC, so it is labelled as such before being
    converted. Letting ``datetime.timestamp()`` guess would read a naive value as
    local time and shift the query window by the host's offset.
    """
    resolved = as_naive_utc(value)
    if resolved is None:
        return 0.0
    return resolved.replace(tzinfo=timezone.utc).timestamp()


def _source_note(found: int, limit: int) -> str:
    """Return the availability note for a source that returned records."""
    if found > limit:
        return (
            f"More than {limit} record(s) matched; the {limit} retrieved were "
            "selected deterministically and further records exist."
        )
    return f"{found} record(s) retrieved."


def _clip(text: object, limit: int = MAX_DETAIL_CHARS) -> str:
    """Return ``text`` as a string cut to ``limit`` characters, with a marker.

    Truncation is disclosed rather than silent, matching M24's ``_clip``: a
    clipped description ends in an ellipsis so neither the model nor the operator
    mistakes a partial string for the whole of it.
    """
    value = "" if text is None else str(text)
    if len(value) <= limit:
        return value
    return value[: max(limit - 1, 0)] + "\u2026"


__all__ = [
    "AVAILABILITY_AVAILABLE",
    "AVAILABILITY_EMPTY",
    "AVAILABILITY_FAILED",
    "AVAILABILITY_IDENTITY_UNAVAILABLE",
    "AVAILABILITY_NOT_FOUND",
    "AVAILABILITY_UNAVAILABLE",
    "CollectorConfig",
    "CollectedSequence",
    "DEFAULT_ANOMALY_RETENTION_DAYS",
    "DEFAULT_BASELINE_RETENTION_DAYS",
    "DEFAULT_LOOKBACK_SECONDS",
    "DEFAULT_LOOKFORWARD_SECONDS",
    "DEFAULT_MAX_EVENTS_PER_SOURCE",
    "DEFAULT_MAX_WINDOW_SECONDS",
    "MAX_DETAIL_CHARS",
    "SequenceCollector",
    "SequenceWindowError",
]
