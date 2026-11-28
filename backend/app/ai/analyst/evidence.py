"""Retrieve, bound and label the evidence behind one alert (M24)."""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from typing import Protocol

from app.ai.analyst.evidence_schemas import (
    AVAILABILITY_AVAILABLE,
    AVAILABILITY_EMPTY,
    AVAILABILITY_FAILED,
    AVAILABILITY_IDENTITY_UNAVAILABLE,
    AVAILABILITY_NOT_FOUND,
    AVAILABILITY_UNAVAILABLE,
    REQUIRED_SECTIONS,
    SECTION_PRIORITY,
    EvidenceItem,
    EvidenceSection,
    EvidenceSet,
)
from app.alerts.alert import Alert
from app.alerts.queries import AlertQueries
from app.alerts.timestamps import to_iso_timestamp
from app.persistence.session_factory import SessionFactory

logger = logging.getLogger(__name__)

DEFAULT_MAX_EVIDENCE_RECORDS = 12
DEFAULT_MAX_RELATED_RECORDS = 3
MAX_DETAIL_CHARS = 600

#: Record types offered first, because they are the detector's own account of what
#: it saw. Packet and connection references follow: they are the traffic the digest
#: describes, and a reader needs the description before the frames.
EVIDENCE_TYPE_ORDER: tuple[str, ...] = (
    "rule",
    "behavioral",
    "device",
    "connection",
    "packet",
)


class CorrelationLookup(Protocol):
    """The one correlation read this collector needs, as a structural type.

    Declared here rather than importing ``CorrelationEngine`` so the collector can
    be constructed in a test without a correlation layer at all. The engine's
    ``incidents_for_*`` methods satisfy it; a test can pass a list instead.

    Returning an iterable of opaque incidents keeps the collector independent of
    the incident model's own fields while still letting it say how many related
    incidents exist and what they are.
    """

    def incidents_for_source(
        self, source_ip: str, *, limit: int = ...
    ) -> Iterable[object]: ...

    def incidents_for_connection(
        self, connection_id: str, *, limit: int = ...
    ) -> Iterable[object]: ...


class AlertEvidenceCollector:
    """Gather one alert's supportable evidence, bounded and labelled (M24).

    Every lookup is a read. A failure in one section is contained to that section
    and reported as ``failed``, so a missing rule catalogue cannot prevent the
    alert's own facts from being analysed - the same containment M11 applies to
    evidence resolution, and for the same reason: partial evidence that says it is
    partial beats no evidence at all.

    Args:
        queries: The alert read surface. Required: without it there is nothing to
            analyse, so this is a constructor dependency rather than an optional.
        session_factory: Opens a session per optional lookup. A session is not
            thread-safe and the API serves requests from a thread pool, so one is
            never held across calls.
        max_evidence_records: Most evidence records offered to the model.
        max_related_records: Most anomaly evaluations and correlation incidents
            reported. Both are context, not the subject.
    """

    def __init__(
        self,
        *,
        queries: AlertQueries,
        session_factory: SessionFactory,
        max_evidence_records: int = DEFAULT_MAX_EVIDENCE_RECORDS,
        max_related_records: int = DEFAULT_MAX_RELATED_RECORDS,
        correlation: CorrelationLookup | None = None,
    ) -> None:
        self._queries = queries
        self._session_factory = session_factory
        self._max_evidence_records = max(int(max_evidence_records), 1)
        self._max_related_records = max(int(max_related_records), 1)
        self._correlation = correlation

    def collect(self, alert_id: int) -> EvidenceSet | None:
        """Return the bounded evidence set for one alert, or None when it is absent.

        ``None`` means the alert does not exist, which the API answers as ``404``.
        It is deliberately distinct from an empty set: an alert with no supporting
        records exists and can still be analysed, with the analyst saying so.
        """
        detail = self._queries.get_detail(alert_id)
        if detail is None:
            return None

        alert = detail.alert
        device_key = self._device_key(detail.evidence)

        sections: dict[str, EvidenceSection] = {
            "alert": self._alert_section(alert),
            "evidence_records": self._evidence_section(
                detail.evidence, self._max_evidence_records
            ),
            "rule": self._rule_section(alert),
            "device": self._device_section(alert, detail.evidence),
            "risk": self._risk_section(alert_id),
            "anomaly": self._anomaly_section(alert_id),
            "correlation": self._correlation_section(alert),
            "baseline": self._baseline_section(device_key),
        }

        included = sum(
            1 for item in sections["evidence_records"].records if item.reference
        )
        return EvidenceSet(
            alert_id=alert_id,
            sections=sections,
            record_total=len(detail.evidence),
            record_included=included,
            truncated=included < len(detail.evidence),
        )

    # -- the alert itself --------------------------------------------------

    def _alert_section(self, alert: Alert) -> EvidenceSection:
        """Describe the alert's own persisted fields.

        The alert section is always available once the alert exists, so truncation
        never removes it. Note what is deliberately not read here:
        source_device_id and destination_device_id. Those fields exist on the
        runtime model, but Alert.from_record never populates them from a stored row,
        so they are always None through this path. Device identity is recovered from
        persisted evidence instead, in _device_section.
        """
        details: dict[str, object] = {
            "rule_id": alert.rule_id,
            "title": alert.title,
            "severity": alert.severity.value,
            "status": alert.status.value,
            "confidence": round(float(alert.confidence), 6),
            "evidence_count": int(alert.evidence_count),
        }
        for name, value in (
            ("source_ip", alert.source_ip),
            ("destination_ip", alert.destination_ip),
            ("protocol", alert.protocol),
            ("connection_id", alert.connection_id),
            ("finding_id", alert.finding_id),
            ("correlation_key", alert.correlation_key),
        ):
            if value is not None:
                details[name] = value
        if alert.description:
            details["description"] = _clip(alert.description, MAX_DETAIL_CHARS)

        return EvidenceSection(
            name="alert",
            state=AVAILABILITY_AVAILABLE,
            note="The alert record itself, as stored by the alert engine.",
            records=[
                EvidenceItem(
                    reference=f"alert:{alert.alert_id}",
                    source="alert",
                    label=alert.title,
                    details=details,
                    observed_at=to_iso_timestamp(alert.created_at),
                )
            ],
        )

    # -- the records the detector attached ---------------------------------

    def _evidence_section(
        self, records: tuple[object, ...], limit: int
    ) -> EvidenceSection:
        """Describe the alert's stored evidence rows, in a fixed priority order.

        Records are ordered by type - the detector's own account first, then the
        device, then the traffic references - and within a type by row id, so the
        same alert always produces the same selection. Determinism matters here
        because the analysis cites these rows: two runs over the same data must
        offer the same citations or a stored analysis becomes unreproducible.
        """
        if not records:
            return EvidenceSection(
                name="evidence_records",
                state=AVAILABILITY_EMPTY,
                note=(
                    "This alert carries no supporting evidence records. That is a "
                    "fact about how it was raised, not a sign the activity did not "
                    "happen."
                ),
            )

        ordered = sorted(
            records,
            key=lambda row: (
                _type_rank(str(getattr(row, "evidence_type", ""))),
                int(getattr(row, "id", 0) or 0),
            ),
        )
        items: list[EvidenceItem] = []
        for row in ordered[:limit]:
            document = _parse_document(getattr(row, "evidence_data", None))
            item = EvidenceItem(
                reference=f"evidence:{int(getattr(row, 'id', 0) or 0)}",
                source=str(getattr(row, "evidence_type", "evidence")),
                label=str(getattr(row, "evidence_type", "evidence")),
                details=document,
                observed_at=to_iso_timestamp(getattr(row, "created_at", None)),
            )
            items.append(item)

        dropped = len(ordered) - len(items)
        note = f"{len(items)} of {len(ordered)} stored evidence record(s) are shown."
        if dropped > 0:
            note += f" {dropped} further record(s) were withheld to keep the prompt bounded."
        return EvidenceSection(
            name="evidence_records",
            state=AVAILABILITY_AVAILABLE,
            note=note,
            records=items,
        )

    # -- device identity, recovered from persisted evidence ----------------

    def _device_key(self, records: tuple[object, ...]) -> str | None:
        """Return an M21/M22 device key, or None when identity is unrecoverable.

        Device evidence carries an address but not the MAC-first key M21 and M22
        index by. An ip: key is therefore the best this can do, and it is returned
        only when a device record supplies an address. A key built from a guess
        would make the baseline lookup answer confidently about the wrong device,
        which is worse than reporting that identity is unavailable.
        """
        for row in records:
            if str(getattr(row, "evidence_type", "")) != "device":
                continue
            document = _parse_document(getattr(row, "evidence_data", None))
            address = document.get("ip_address")
            if isinstance(address, str) and address.strip():
                return f"ip:{address.strip()}"
        return None

    def _device_section(
        self, alert: Alert, records: tuple[object, ...]
    ) -> EvidenceSection:
        """Describe the devices this alert resolved, from stored evidence.

        Read from evidence rows rather than from the alert's own device id fields,
        which the alert read path never populates. A device reported here is one an
        evidence row recorded, which is a fact this system can stand behind.
        """
        items: list[EvidenceItem] = []
        for row in records:
            if str(getattr(row, "evidence_type", "")) != "device":
                continue
            document = _parse_document(getattr(row, "evidence_data", None))
            device_id = document.get("device_id")
            if not isinstance(device_id, str) or not device_id.strip():
                continue
            items.append(
                EvidenceItem(
                    reference=f"device:{device_id.strip()}",
                    source="device",
                    label=str(document.get("role", "device")),
                    details={
                        key: value
                        for key, value in document.items()
                        if key in {"device_id", "role", "ip_address"}
                    },
                    observed_at=to_iso_timestamp(getattr(row, "created_at", None)),
                )
            )
        if items:
            return EvidenceSection(
                name="device",
                state=AVAILABILITY_AVAILABLE,
                note="Device identities recorded in this alert's evidence.",
                records=items,
            )
        return EvidenceSection(
            name="device",
            state=AVAILABILITY_EMPTY,
            note=(
                "No device identity was recorded in this alert's evidence. The alert "
                "may name addresses, but this system does not treat an address as a "
                "device on its own."
            ),
        )

    # -- the detection rule ------------------------------------------------

    def _rule_section(self, alert: Alert) -> EvidenceSection:
        """Describe the detection rule that raised this alert, when catalogued.

        The rule id is recovered from the deduplication key, so it is always known;
        the catalogue row may not exist. That distinction is preserved: a rule the
        catalogue does not hold is reported as not_found with the id still named, so
        the analyst can say which detector fired even when it cannot describe that
        detector's configuration.
        """
        rule_key = (alert.rule_id or "").strip()
        if not rule_key:
            return EvidenceSection(
                name="rule",
                state=AVAILABILITY_UNAVAILABLE,
                note="This alert carries no detector rule identifier.",
            )

        session = self._session_factory()
        try:
            from app.repositories.detection_rule import DetectionRuleRepository

            row = DetectionRuleRepository(session).get_by_rule_key(rule_key)
        except Exception:  # noqa: BLE001 - a section failure must not lose the alert
            logger.debug("Rule lookup failed for %r", rule_key, exc_info=True)
            return EvidenceSection(
                name="rule",
                state=AVAILABILITY_FAILED,
                note=(
                    "The detection rule catalogue could not be read, so this rule's "
                    "details are unavailable."
                ),
            )
        finally:
            session.close()

        if row is None:
            return EvidenceSection(
                name="rule",
                state=AVAILABILITY_NOT_FOUND,
                note=(
                    "The detector id was recorded on the alert, but the rule "
                    "catalogue holds no row for it, so its configuration cannot be "
                    "described."
                ),
            )

        details: dict[str, object] = {
            "rule_key": str(getattr(row, "rule_key", rule_key)),
            "rule_name": str(getattr(row, "rule_name", "") or ""),
            "detection_type": str(getattr(row, "detection_type", "") or ""),
            "severity": str(getattr(row, "severity", "") or ""),
        }
        description = getattr(row, "description", None)
        if isinstance(description, str) and description:
            details["description"] = _clip(description, MAX_DETAIL_CHARS)
        window = getattr(row, "time_window_seconds", None)
        if isinstance(window, int):
            details["time_window_seconds"] = window

        return EvidenceSection(
            name="rule",
            state=AVAILABILITY_AVAILABLE,
            note="The catalogued detection rule this alert was raised by.",
            records=[
                EvidenceItem(
                    reference=f"rule:{rule_key}",
                    source="rule",
                    label=str(getattr(row, "rule_name", rule_key)),
                    details=details,
                )
            ],
        )

    # -- the persisted risk score ------------------------------------------

    def _risk_section(self, alert_id: int) -> EvidenceSection:
        """Report the risk score already stored on the alert row.

        Read from ``alerts.risk_score``, which M12.24 writes through
        ``IncidentRiskWriter``. The band is derived with the project's own
        :func:`app.risk.bands.band_for`, so the label beside the number cannot
        disagree with the thresholds the rest of the application uses.

        What this deliberately does not do is explain the score. There is no
        persisted contribution breakdown, and inventing one would be the exact
        fabrication the milestone forbids, so the note says the breakdown is
        unavailable rather than implying the model should reconstruct it.
        """
        session = self._session_factory()
        try:
            from app.repositories.alert import AlertRepository

            row = AlertRepository(session).get(alert_id)
            score = None if row is None else getattr(row, "risk_score", None)
        except Exception:  # noqa: BLE001 - a section failure must not lose the alert
            logger.debug("Risk lookup failed for alert %s", alert_id, exc_info=True)
            return EvidenceSection(
                name="risk",
                state=AVAILABILITY_FAILED,
                note="The stored risk score could not be read for this alert.",
            )
        finally:
            session.close()

        if not isinstance(score, int):
            return EvidenceSection(
                name="risk",
                state=AVAILABILITY_UNAVAILABLE,
                note="No stored risk score was available for this alert.",
            )

        from app.risk.bands import band_for, band_label

        band = band_for(score)
        return EvidenceSection(
            name="risk",
            state=AVAILABILITY_AVAILABLE,
            note=(
                "The risk score this system already recorded for the alert. The "
                "individual contributions behind it are not persisted, so they "
                "cannot be explained."
            ),
            records=[
                EvidenceItem(
                    reference=f"risk:{alert_id}",
                    source="risk",
                    label=band_label(band),
                    details={
                        "risk_score": int(score),
                        "risk_band": band.value,
                        "contribution_breakdown": "unavailable",
                    },
                )
            ],
        )

    # -- the ML verdict ----------------------------------------------------

    def _anomaly_section(self, alert_id: int) -> EvidenceSection:
        """Report any anomaly evaluation linked to this alert (M22.10).

        The link is ``anomaly_evaluations.alert_id``, which M22.11 writes when an
        anomalous window raises an alert. It is a plain integer rather than a
        foreign key, so a lookup that finds nothing is reported as ``empty``: a
        detector-raised alert genuinely has no ML verdict, and that is a fact about
        the alert rather than a gap in this collector.

        The decision score is passed through unmodified. It is Isolation Forest's
        raw output, lower meaning more unusual, and it is not a probability; the
        note says so rather than leaving a reader to assume otherwise.
        """
        session = self._session_factory()
        try:
            from sqlalchemy import select

            from app.models.anomaly import AnomalyEvaluation

            rows = list(
                session.scalars(
                    select(AnomalyEvaluation)
                    .where(AnomalyEvaluation.alert_id == int(alert_id))
                    .order_by(AnomalyEvaluation.id)
                    .limit(self._max_related_records)
                ).all()
            )
            records = [
                EvidenceItem(
                    reference=f"anomaly:{int(row.id)}",
                    source="anomaly",
                    label=str(row.status),
                    details={
                        "device_key": str(row.device_key),
                        "window_start": to_iso_timestamp(row.window_start),
                        "decision_score": row.decision_score,
                        "is_anomaly": bool(row.is_anomaly),
                        "status": str(row.status),
                        "model_version": int(row.model_version),
                        "algorithm": str(row.algorithm),
                    },
                    observed_at=to_iso_timestamp(row.created_at),
                )
                for row in rows
            ]
        except Exception:  # noqa: BLE001 - a section failure must not lose the alert
            logger.debug(
                "Anomaly lookup failed for alert %s", alert_id, exc_info=True
            )
            return EvidenceSection(
                name="anomaly",
                state=AVAILABILITY_FAILED,
                note="The ML anomaly records could not be read for this alert.",
            )
        finally:
            session.close()

        if not records:
            return EvidenceSection(
                name="anomaly",
                state=AVAILABILITY_EMPTY,
                note=(
                    "No ML anomaly evaluation is linked to this alert. A "
                    "detector-raised alert normally has none, and this is not "
                    "evidence that the traffic was behaviourally normal."
                ),
            )
        return EvidenceSection(
            name="anomaly",
            state=AVAILABILITY_AVAILABLE,
            note=(
                "The ML evaluation that produced this alert. The decision score is "
                "the model's raw output, where lower is more unusual; it is not a "
                "probability, and an anomaly is a deviation from learned behaviour "
                "rather than proof of malicious activity."
            ),
            records=records,
        )

    # -- correlation, which is volatile ------------------------------------

    def _correlation_section(self, alert: Alert) -> EvidenceSection:
        """Report related correlated incidents, best-effort (M12.22).

        Correlation context lives only in the in-memory ``IncidentRegistry``: it is
        capped, expires on ``correlation_retention_seconds`` and is lost on
        restart. The four outcomes are therefore kept distinct, because collapsing
        them is how an analyst ends up writing "no related activity" about a source
        that was never read:

        * no correlation layer wired - ``unavailable``;
        * the registry could not be read - ``failed``;
        * the alert carries no address or conversation to search by -
          ``identity_unavailable``;
        * the search ran and found nothing - ``empty``.
        """
        if self._correlation is None:
            return EvidenceSection(
                name="correlation",
                state=AVAILABILITY_UNAVAILABLE,
                note=(
                    "Correlation state is unavailable, so whether related activity "
                    "exists cannot be determined from this evidence."
                ),
            )

        found: list[object] = []
        searched = False
        try:
            if alert.source_ip:
                searched = True
                found.extend(
                    self._correlation.incidents_for_source(
                        alert.source_ip, limit=self._max_related_records
                    )
                )
            if alert.connection_id:
                searched = True
                found.extend(
                    self._correlation.incidents_for_connection(
                        alert.connection_id, limit=self._max_related_records
                    )
                )
        except Exception:  # noqa: BLE001 - correlation is best-effort context
            logger.debug(
                "Correlation lookup failed for alert %s",
                alert.alert_id,
                exc_info=True,
            )
            return EvidenceSection(
                name="correlation",
                state=AVAILABILITY_FAILED,
                note=(
                    "Correlation retrieval failed, so whether related activity "
                    "exists cannot be determined."
                ),
            )

        if not searched:
            return EvidenceSection(
                name="correlation",
                state=AVAILABILITY_IDENTITY_UNAVAILABLE,
                note=(
                    "This alert carries neither a source address nor a conversation "
                    "reference, so related incidents could not be looked up. Their "
                    "absence cannot be concluded."
                ),
            )

        records = [
            EvidenceItem(
                reference=f"incident:{str(getattr(incident, 'incident_id', ''))}",
                source="correlation",
                label=str(getattr(incident, "title", "") or "incident"),
                details={
                    "incident_id": str(getattr(incident, "incident_id", "")),
                    "risk_score": int(getattr(incident, "risk_score", 0) or 0),
                    "event_count": int(getattr(incident, "event_count", 0) or 0),
                    "correlation_rule_ids": [
                        str(value)
                        for value in (
                            getattr(incident, "correlation_rule_ids", ()) or ()
                        )
                    ],
                },
            )
            for incident in found[: self._max_related_records]
        ]
        if not records:
            return EvidenceSection(
                name="correlation",
                state=AVAILABILITY_EMPTY,
                note=(
                    "Correlation state was read and held no incident related to this "
                    "alert. Correlation is volatile, so this describes the current "
                    "in-memory state rather than the full history."
                ),
            )
        return EvidenceSection(
            name="correlation",
            state=AVAILABILITY_AVAILABLE,
            note=(
                "Correlated incidents currently held in memory that involve this "
                "alert's addresses or conversation. Correlation state is volatile: "
                "it is bounded, expires, and is lost on restart."
            ),
            records=records,
        )

    # -- the behavioural baseline ------------------------------------------

    def _baseline_section(self, device_key: str | None) -> EvidenceSection:
        """Report the M21 behavioural profile for a reliably identified device.

        Three outcomes, kept apart on purpose: the device could not be identified,
        the identity was usable but no profile exists, and a profile was read. Only
        an ``ip:`` key is ever constructed, and only from an address an evidence row
        actually recorded. A MAC-first key is never guessed, because a wrong key
        would describe a different device's behaviour with full confidence.
        """
        if not device_key:
            return EvidenceSection(
                name="baseline",
                state=AVAILABILITY_IDENTITY_UNAVAILABLE,
                note=(
                    "No reliable device identity was available, so a behavioural "
                    "baseline could not be looked up. This is not evidence that no "
                    "baseline exists."
                ),
            )

        from app.baselines.store import BaselineStore

        try:
            profile = BaselineStore(
                session_factory=self._session_factory
            ).get_profile(device_key)
        except Exception:  # noqa: BLE001 - a section failure must not lose the alert
            logger.debug(
                "Baseline lookup failed for %r", device_key, exc_info=True
            )
            return EvidenceSection(
                name="baseline",
                state=AVAILABILITY_FAILED,
                note="The behavioural baseline store could not be read.",
            )

        if profile is None:
            return EvidenceSection(
                name="baseline",
                state=AVAILABILITY_NOT_FOUND,
                note=(
                    f"No behavioural baseline is stored for {device_key}. The device "
                    "may simply not have been observed enough yet."
                ),
            )

        return EvidenceSection(
            name="baseline",
            state=AVAILABILITY_AVAILABLE,
            note=(
                "The behavioural profile this system has learned for the identified "
                "device. An address-derived key is weaker than a MAC-derived one."
            ),
            records=[
                EvidenceItem(
                    reference=f"baseline:{profile.device_key}",
                    source="baseline",
                    label=f"{profile.learning_state} profile",
                    details={
                        "device_key": profile.device_key,
                        "identity_kind": profile.identity_kind,
                        "learning_state": profile.learning_state,
                        "sample_count": int(profile.sample_count),
                        "window_seconds": float(profile.window_seconds),
                        "first_observed_at": to_iso_timestamp(
                            profile.first_observed_at
                        ),
                        "last_observed_at": to_iso_timestamp(
                            profile.last_observed_at
                        ),
                    },
                )
            ],
        )


# -- module helpers --------------------------------------------------------


def _clip(text: object, limit: int) -> str:
    """Return ``text`` as a string, cut to ``limit`` characters with a marker.

    Truncation is disclosed rather than silent: a clipped description ends in an
    ellipsis so neither the model nor the operator can mistake a partial string for
    the whole of it.
    """
    value = "" if text is None else str(text)
    if len(value) <= limit:
        return value
    return value[: max(limit - 1, 0)] + "\u2026"


def _parse_document(raw: object) -> dict[str, object]:
    """Return a stored evidence document as a mapping.

    ``alert_evidence.evidence_data`` is JSON text written by M11. A row that will
    not parse is reported as empty rather than raising: one malformed document must
    not make an otherwise readable alert unanalysable. A non-mapping document is
    wrapped under ``value`` so its content still reaches the model without
    pretending the schema was what it is not.
    """
    if isinstance(raw, dict):
        return dict(raw)
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        logger.debug("An evidence document could not be parsed", exc_info=True)
        return {}
    if isinstance(parsed, dict):
        return parsed
    return {"value": parsed}


def _type_rank(evidence_type: str) -> int:
    """Return a record type's position in :data:`EVIDENCE_TYPE_ORDER`.

    An unknown type sorts after every known one, so a type added by a later
    milestone is still offered - just last - rather than silently dropped.
    """
    normalized = evidence_type.strip().lower()
    try:
        return EVIDENCE_TYPE_ORDER.index(normalized)
    except ValueError:
        return len(EVIDENCE_TYPE_ORDER)


__all__ = [
    "AlertEvidenceCollector",
    "CorrelationLookup",
    "DEFAULT_MAX_EVIDENCE_RECORDS",
    "DEFAULT_MAX_RELATED_RECORDS",
    "EVIDENCE_TYPE_ORDER",
    "MAX_DETAIL_CHARS",
    "REQUIRED_SECTIONS",
    "SECTION_PRIORITY",
]
