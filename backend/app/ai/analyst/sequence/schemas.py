"""The sequence evidence shape: four event types, one honest timeline (M25).

M24 answered a question about *one* alert. M25 answers a question about the
records around it, and that raises a problem M24 never had: the sources are not
alike. An alert has endpoints and a rule. An anomaly evaluation has a
``device_key`` and counters, and deliberately no address at all. A connection is
an interval, not an instant. Forcing all four into one uniform record would mean
either inventing fields a source does not have or discarding fields it does.

So this module does three things M24's ``evidence_schemas`` did not need:

**Every event carries its own timestamp semantics.** ``occurred_at`` is the
source's *observation* time — ``alerts.created_at``, ``connections.start_time``,
``anomaly_evaluations.window_start``, ``baseline_windows.window_start``. It is
never a row-write time. :attr:`SequenceEvent.end_at` exists only for connections,
because a connection is the one source here that is an interval.

**Every event carries a relationship it did not choose for itself.** The
relationship is assigned by :mod:`app.ai.analyst.sequence.relationships` from
persisted identifiers, and travels with the event into the prompt. The model is
told what the backend decided and may not revise it — that is the whole reason
the field is on the event rather than in the prose.

**Availability is per source, using M24's closed vocabulary.** ``empty``,
``unavailable``, ``identity_unavailable`` and ``failed`` are four different
answers and this module keeps them apart, exactly as M24's evidence contract
does. A ten-day window that contains alerts but no baseline windows reports a
*retention* limitation, never an absence of behaviour.

**What the model may cite.** :meth:`SequenceEvidence.references` is the single
source of truth: it is derived from the events that actually reached the prompt,
so a citation to an event truncation removed is rejected rather than accepted.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

# -- event type vocabulary ------------------------------------------------

#: A stored alert. One row is one timeline event, however many evidence rows
#: support it (M25 section 3.3).
EVENT_ALERT = "alert"
#: An aggregated M9 conversation. An interval, not an instant.
EVENT_CONNECTION = "connection"
#: An M22 anomaly evaluation for one completed observation window.
EVENT_ANOMALY = "anomaly"
#: An M21 behavioural observation window.
EVENT_BASELINE = "baseline"

#: The four supported timeline categories, in the order they are collected.
#: Findings, incidents, evidence rows, rules and packets are deliberately absent:
#: the first two are volatile, the next two are attributes rather than events, and
#: packets are excluded by M25 section 3.1.
EVENT_TYPES: tuple[str, ...] = (
    EVENT_ALERT,
    EVENT_CONNECTION,
    EVENT_ANOMALY,
    EVENT_BASELINE,
)

# -- relationship vocabulary ----------------------------------------------

#: An explicit persisted relationship. The anchor itself, or an event the anchor
#: names directly.
RELATIONSHIP_DIRECT = "direct"
#: A verified identity relationship — the same device key, the same deduplication
#: key, or a verified device foreign key.
RELATIONSHIP_STRONG = "strong"
#: Included for context. A shared address is this, and only this: an IP address
#: does not prove two records concern the same physical device (M25 section 5).
RELATIONSHIP_CONTEXTUAL = "contextual"
#: The event is in the window but no relationship could be established.
RELATIONSHIP_UNKNOWN = "unknown"

#: The four strengths, strongest first. Declared as a tuple so the truncation
#: order and the page's rendering order are the same list.
RELATIONSHIP_STRENGTHS: tuple[str, ...] = (
    RELATIONSHIP_DIRECT,
    RELATIONSHIP_STRONG,
    RELATIONSHIP_CONTEXTUAL,
    RELATIONSHIP_UNKNOWN,
)

#: Relationship *kinds*, which say what the records share, as opposed to how
#: strongly they are believed to share it.
RELATIONSHIP_KIND_ANCHOR = "anchor"
RELATIONSHIP_KIND_DEVICE = "device"
RELATIONSHIP_KIND_CORRELATION_KEY = "correlation_key"
RELATIONSHIP_KIND_NETWORK_ENDPOINT = "network_endpoint"
RELATIONSHIP_KIND_TEMPORAL = "temporal"

# -- the two event sub-shapes ---------------------------------------------

#: Sentinel standing in for a component the deduplication key rendered as absent.
#: Mirrors ``app.alerts.dedup.ABSENT_COMPONENT`` without importing it, so this
#: module stays a leaf.
_ABSENT_COMPONENT = "-"
_KEY_SEPARATOR = "|"


class EventRelationship(BaseModel):
    """Why one event was included, in the backend's own terms (M25 section 5).

    Attributes:
        type: What the records share — ``anchor``, ``device``,
            ``correlation_key``, ``network_endpoint`` or ``temporal``.
        basis: The specific persisted fact that justifies it, e.g.
            ``exact_device_key_match`` or ``same_correlation_key``. A stable
            string rather than a sentence, so a page can group by it.
        strength: One of :data:`RELATIONSHIP_STRENGTHS`.
    """

    type: str
    basis: str
    strength: str = RELATIONSHIP_UNKNOWN

    @property
    def is_direct(self) -> bool:
        """Return True when this is an explicit persisted relationship."""
        return self.strength == RELATIONSHIP_DIRECT

    @property
    def is_verified(self) -> bool:
        """Return True for a direct or strong relationship.

        The one predicate truncation uses to decide what must survive: an event
        the backend can justify outranks one that merely happens to be nearby.
        """
        return self.strength in (RELATIONSHIP_DIRECT, RELATIONSHIP_STRONG)


class SequenceEvent(BaseModel):
    """One record on the timeline, with its provenance attached.

    Attributes:
        event_id: Stable reference the model must cite, e.g. ``alert:12``,
            ``connection:7``, ``anomaly:88``, ``baseline:41``. The prefix is the
            event type, so a reference cannot be mistaken for another source's
            record even when the numeric ids collide.
        event_type: One of :data:`EVENT_TYPES`.
        occurred_at: The source's own **observation** timestamp, as naive UTC —
            what SQLite returns for a ``DateTime`` column. ``None`` when the
            source carries no usable timestamp, which is reported separately
            rather than defaulted to "now".
        observed_at: ``occurred_at`` rendered as ISO-8601 with ``+00:00``, for
            the wire and the prompt. Kept beside the datetime so neither the page
            nor the model has to format a timestamp itself.
        end_at: The end of a connection's interval, or ``None`` for an instant
            event. Never used as a second timeline entry — one connection is one
            event (M25 section 6.3).
        relationship: Why this event is here.
        details: Event-specific fields. Bounded by the collector, and never
            containing a packet payload, a credential or an address a source does
            not actually store — an anomaly record has no IP and this mapping
            never invents one.
        undated: True when the event has no usable timestamp. Such an event is
            excluded from the ordered timeline and reported in a separate undated
            section, because placing it anywhere in the order would be a
            fabricated chronology.
    """

    event_id: str
    event_type: str
    occurred_at: datetime | None = None
    observed_at: str | None = None
    end_at: str | None = None
    relationship: EventRelationship
    details: dict[str, object] = Field(default_factory=dict)
    undated: bool = False

    @property
    def sort_key(self) -> tuple[object, ...]:
        """Return a total ordering key for this event.

        Total because it ends in ``event_id``: two records with the same
        timestamp — which SQLite's second-resolution ``DateTime`` makes common —
        still have a defined relative order, so two runs over the same data
        produce the same timeline (M25 section 6.2).
        """
        stamp = self.occurred_at or datetime.min
        return (stamp, self.event_id)


class SourceAvailability(BaseModel):
    """What one source lookup found, using M24's closed vocabulary.

    Attributes:
        name: The source name — ``alerts``, ``connections``, ``anomalies``,
            ``baselines``.
        state: ``available``, ``empty``, ``not_found``, ``unavailable``,
            ``identity_unavailable`` or ``failed``.
        note: One sentence explaining the state in words a reader can use. For a
            non-``available`` state this says why, so neither the model nor the
            operator has to infer it.
        retention_note: Set when the requested window reaches past this source's
            retention period, so a gap is attributed to retention rather than to
            inactivity (M25 section 7).
    """

    name: str
    state: str
    note: str = ""
    retention_note: str = ""


class SequenceWindow(BaseModel):
    """The bounded interval the sequence covers (M25 section 7).

    Attributes:
        start: Inclusive start, naive UTC.
        end: Inclusive end, naive UTC.
        lookback_seconds: How far before the anchor the window reaches.
        lookforward_seconds: How far after it.
    """

    start: datetime
    end: datetime
    lookback_seconds: float = 0.0
    lookforward_seconds: float = 0.0


class SequenceCompleteness(BaseModel):
    """What the sequence does and does not contain, measured not asked for.

    Every value here is calculated by the collector from the records it actually
    retrieved. The model is asked about the sequence, never about its own
    coverage, so it cannot overstate what it was shown — the same rule M24
    applies to its completeness block.

    Attributes:
        window_start: ISO-8601 window start.
        window_end: ISO-8601 window end.
        events_total: How many records the sources returned, before truncation.
        events_included: How many reached the prompt.
        events_truncated: True when anything was withheld.
        undated_events: How many records had no usable timestamp.
        truncated_categories: Event types that lost records, so a partial
            sequence names what is partial rather than reporting a total.
        sources: Source name to availability state.
    """

    window_start: str
    window_end: str
    events_total: int = 0
    events_included: int = 0
    events_truncated: bool = False
    undated_events: int = 0
    truncated_categories: list[str] = Field(default_factory=list)
    sources: dict[str, str] = Field(default_factory=dict)


class SequenceEvidence(BaseModel):
    """Everything the sequence analysis is built from (M25 section 9).

    One value carries the anchor, the window, the events, the availability of
    each source and the measured coverage, so "what the model was told" and "what
    the model may cite" cannot drift apart.

    Attributes:
        alert_id: The anchor alert.
        anchor: The anchor alert's own event, always included and never dropped.
        window: The bounded investigation window.
        events: The timeline, ordered by the backend. Excludes undated events.
        undated_events: Records with no usable timestamp, kept out of the order.
        sources: One availability record per source, in collection order.
        completeness: The measured coverage block.
        dropped_events: Event ids withheld to fit the evidence budget, in drop
            order. Non-empty means the analysis used a subset.
        device_key: The recovered M8 device identity, or ``None``.
        device_basis: How the device identity was recovered, for the page.
    """

    alert_id: int
    anchor: SequenceEvent
    window: SequenceWindow
    events: list[SequenceEvent] = Field(default_factory=list)
    undated_events: list[SequenceEvent] = Field(default_factory=list)
    sources: list[SourceAvailability] = Field(default_factory=list)
    completeness: SequenceCompleteness
    dropped_events: list[str] = Field(default_factory=list)
    device_key: str | None = None
    device_basis: str = ""

    def ordered_events(self) -> list[SequenceEvent]:
        """Return every dated event, anchor included, in backend order.

        The anchor is merged in rather than assumed to be first: an anchor can sit
        anywhere in the window, and the page must render the same order the model
        was given.
        """
        events = [self.anchor, *self.events]
        return sorted(events, key=lambda event: event.sort_key)

    def references(self) -> frozenset[str]:
        """Return every event reference the model is allowed to cite.

        The single source of truth for citation validation. Derived from the
        events that actually reached the prompt, so a reference to a record
        truncation removed is rejected rather than silently accepted — which is
        the whole point of validating against a set rather than a pattern.
        """
        return frozenset(
            event.event_id
            for event in (self.anchor, *self.events, *self.undated_events)
        )

    def availability(self, name: str) -> str:
        """Return one source's state, or ``unavailable`` when it was not asked."""
        for source in self.sources:
            if source.name == name:
                return source.state
        return "unavailable"

    def events_of_type(self, event_type: str) -> list[SequenceEvent]:
        """Return the dated events of one type, in order."""
        return [
            event
            for event in self.ordered_events()
            if event.event_type == event_type
        ]


def key_component(correlation_key: str | None, index: int) -> str | None:
    """Return one component of an alert deduplication key, or ``None``.

    The key is ``rule_id | source_ip | destination_ip | protocol | device_id |
    connection_id`` (M11.9), so this is how a persisted row recovers facts the
    ``alerts`` table has no column for. ``None`` is returned for a missing key, an
    index the key is too short to have, and a component the builder rendered as
    ``-`` — the three cases are the same answer here: this record does not carry
    the value.

    Duplicated from :mod:`app.alerts.alert` deliberately. Importing that module
    would pull the whole alert package into the sequence over an anaemic
    six-line helper, and this module is a leaf by design.
    """
    if not correlation_key:
        return None
    parts = correlation_key.split(_KEY_SEPARATOR)
    if index >= len(parts):
        return None
    value = parts[index]
    return None if value == _ABSENT_COMPONENT else value


__all__ = [
    "EVENT_ALERT",
    "EVENT_ANOMALY",
    "EVENT_BASELINE",
    "EVENT_CONNECTION",
    "EVENT_TYPES",
    "RELATIONSHIP_CONTEXTUAL",
    "RELATIONSHIP_DIRECT",
    "RELATIONSHIP_KIND_ANCHOR",
    "RELATIONSHIP_KIND_CORRELATION_KEY",
    "RELATIONSHIP_KIND_DEVICE",
    "RELATIONSHIP_KIND_NETWORK_ENDPOINT",
    "RELATIONSHIP_KIND_TEMPORAL",
    "RELATIONSHIP_STRENGTHS",
    "RELATIONSHIP_STRONG",
    "RELATIONSHIP_UNKNOWN",
    "EventRelationship",
    "SequenceCompleteness",
    "SequenceEvent",
    "SequenceEvidence",
    "SequenceWindow",
    "SourceAvailability",
    "key_component",
]
