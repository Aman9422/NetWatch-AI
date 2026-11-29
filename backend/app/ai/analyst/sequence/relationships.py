"""Classify why each event belongs in the sequence (M25 section 5).

This is the module the milestone turns on. The tempting implementation is one
function that asks "does this event share an IP with the anchor?" and labels the
answer "related". That is wrong for a reason worth stating plainly: **the sources
do not all have addresses.** ``anomaly_evaluations`` and ``baseline_windows``
store counters and a ``device_key`` and deliberately no peer, port or address at
all. An IP rule applied to them matches nothing, silently, and a reader concludes
those sources held nothing — when in truth the rule could never have matched.

So classification is per source type, and each source is asked only the question
its records can actually answer:

* **Alerts** share a *device* (through recovered identity) or a *correlation key*
  (the M11 deduplication key — the same rule against the same endpoints). A
  shared address alone is only ever ``contextual``.
* **Connections** join a recovered device through a verified foreign key, or by
  the conversation id the anchor names. Nothing else.
* **Anomalies** and **baseline windows** join by exact ``device_key`` equality.
  That is the only join they can support, and it is exact rather than fuzzy.

**Temporal proximity establishes nothing.** It is not a relationship type that
grants strength here; an event that is merely nearby is ``contextual`` at best and
``unknown`` in general. The M12 correlation engine reached the same conclusion
for the same reason (``correlation_min_anchor_strength`` deliberately excludes
proximity), and the sequence must not be more credulous than the detector.

**A note on what "strong" means.** It means *verified identity*, not *important*.
A same-device anomaly is strong because the device key is an exact string match
against a persisted identity. A shared source IP is contextual because a NAT
gateway makes it nearly meaningless. Neither label is a judgement about the
traffic.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.ai.analyst.sequence.schemas import (
    EVENT_ALERT,
    EVENT_ANOMALY,
    EVENT_BASELINE,
    EVENT_CONNECTION,
    RELATIONSHIP_CONTEXTUAL,
    RELATIONSHIP_DIRECT,
    RELATIONSHIP_KIND_ANCHOR,
    RELATIONSHIP_KIND_CORRELATION_KEY,
    RELATIONSHIP_KIND_DEVICE,
    RELATIONSHIP_KIND_NETWORK_ENDPOINT,
    RELATIONSHIP_KIND_TEMPORAL,
    RELATIONSHIP_STRONG,
    RELATIONSHIP_UNKNOWN,
    EventRelationship,
)

# -- basis vocabulary -----------------------------------------------------
#: The event *is* the anchor.
BASIS_ANCHOR = "anchor_alert"
#: An alert folded into the same M11 deduplication key as the anchor: same rule,
#: same endpoints, inside the deduplication window.
BASIS_SAME_CORRELATION_KEY = "same_correlation_key"
#: A record whose recovered device key equals the anchor's.
BASIS_EXACT_DEVICE_KEY = "exact_device_key_match"
#: A connection whose source device row is the anchor's recovered device.
BASIS_CONNECTION_SOURCE_DEVICE = "connection_source_device_fk"
#: A connection whose destination device row is the anchor's recovered device.
BASIS_CONNECTION_DESTINATION_DEVICE = "connection_destination_device_fk"
#: A connection the anchor names by id.
BASIS_EXPLICIT_CONNECTION_ID = "explicit_connection_id"
#: A shared address. Weak by construction.
BASIS_SHARED_SOURCE_IP = "shared_source_ip"
BASIS_SHARED_DESTINATION_IP = "shared_destination_ip"
#: In the window, no identified relationship.
BASIS_TEMPORAL_ONLY = "temporal_proximity_only"


@dataclass(frozen=True)
class AnchorFacts:
    """The anchor's identifiers, as one value.

    Passed rather than five positional arguments so a caller cannot transpose the
    device key and the connection id — a mistake that would silently classify
    against the wrong identifier.

    Attributes:
        alert_id: The anchor's row id.
        correlation_key: The anchor's M11 deduplication key, when it has one.
        device_key: The recovered M8 device key, when identity was recovered.
        source_ip / destination_ip: The anchor's endpoints, when recorded.
        connection_id: The conversation the anchor names, when it names one. This
            comes from component 5 of the deduplication key and is almost always
            absent on the production path (M25 section 4.4).
    """

    alert_id: int
    correlation_key: str | None = None
    device_key: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    connection_id: str | None = None


def anchor_relationship() -> EventRelationship:
    """Return the relationship of the anchor to itself.

    ``direct`` because it is the event everything else is measured against — not
    because it is corroborated. It is the one record the sequence is guaranteed
    to contain.
    """
    return EventRelationship(
        type=RELATIONSHIP_KIND_ANCHOR,
        basis=BASIS_ANCHOR,
        strength=RELATIONSHIP_DIRECT,
    )


def classify_alert(
    *,
    anchor: AnchorFacts,
    alert_id: int,
    correlation_key: str | None,
    source_ip: str | None,
    destination_ip: str | None,
    device_key: str | None,
) -> EventRelationship:
    """Classify one alert against the anchor.

    Precedence is deliberate and is applied in this order:

    1. **Same deduplication key** → strong. Same detector, same endpoints, same
       device, inside the window. This is the engine's own statement that the
       records describe one incident.
    2. **Same recovered device key** → strong. An exact identity match.
    3. **Shared source or destination address** → contextual. Deliberately not
       stronger: behind NAT a shared address says almost nothing, and M25 section
       7E requires that an IP match is never presented as proof of same-device.
    4. Otherwise **unknown**. Present in the window, nothing established.

    Args:
        anchor: The anchor's identifiers.
        alert_id: The candidate alert's row id.
        correlation_key: The candidate's deduplication key.
        source_ip / destination_ip: The candidate's endpoints.
        device_key: The candidate's recovered device key, when one was recovered.
    """
    if alert_id == anchor.alert_id:
        return anchor_relationship()

    if (
        anchor.correlation_key
        and correlation_key
        and correlation_key == anchor.correlation_key
    ):
        return EventRelationship(
            type=RELATIONSHIP_KIND_CORRELATION_KEY,
            basis=BASIS_SAME_CORRELATION_KEY,
            strength=RELATIONSHIP_STRONG,
        )

    if anchor.device_key and device_key and device_key == anchor.device_key:
        return EventRelationship(
            type=RELATIONSHIP_KIND_DEVICE,
            basis=BASIS_EXACT_DEVICE_KEY,
            strength=RELATIONSHIP_STRONG,
        )

    shared = _shared_address(
        anchor=anchor, source_ip=source_ip, destination_ip=destination_ip
    )
    if shared is not None:
        return shared

    return EventRelationship(
        type=RELATIONSHIP_KIND_TEMPORAL,
        basis=BASIS_TEMPORAL_ONLY,
        strength=RELATIONSHIP_UNKNOWN,
    )


def classify_connection(
    *,
    anchor: AnchorFacts,
    connection_id: str,
    source_ip: str | None,
    destination_ip: str | None,
    source_is_anchor_device: bool = False,
    destination_is_anchor_device: bool = False,
) -> EventRelationship:
    """Classify one connection against the anchor.

    Two relationships are available and both are ``strong`` because both rest on a
    persisted identifier rather than an inference:

    * the anchor names this conversation by id (rare — see M25 section 4.4);
    * a **verified** device foreign key on the connection row equals the anchor's
      recovered device.

    The device flags are computed by the caller from the persisted
    ``connections.source_device_id`` / ``destination_device_id`` against the
    device row the recovered key identifies. They are booleans rather than raw ids
    because resolving an M8 string key to a ``devices.id`` integer is the
    collector's job and doing it twice would give two chances to disagree.

    A shared address is contextual, as it is for alerts. A connection that is
    merely inside the window is unknown.
    """
    if anchor.connection_id and connection_id == anchor.connection_id:
        return EventRelationship(
            type=RELATIONSHIP_KIND_DEVICE,
            basis=BASIS_EXPLICIT_CONNECTION_ID,
            strength=RELATIONSHIP_STRONG,
        )

    if anchor.device_key and (source_is_anchor_device or destination_is_anchor_device):
        return EventRelationship(
            type=RELATIONSHIP_KIND_DEVICE,
            basis=(
                BASIS_CONNECTION_SOURCE_DEVICE
                if source_is_anchor_device
                else BASIS_CONNECTION_DESTINATION_DEVICE
            ),
            strength=RELATIONSHIP_STRONG,
        )

    shared = _shared_address(
        anchor=anchor, source_ip=source_ip, destination_ip=destination_ip
    )
    if shared is not None:
        return shared

    return EventRelationship(
        type=RELATIONSHIP_KIND_TEMPORAL,
        basis=BASIS_TEMPORAL_ONLY,
        strength=RELATIONSHIP_UNKNOWN,
    )


def classify_device_record(
    *, anchor: AnchorFacts, event_type: str, device_key: str
) -> EventRelationship:
    """Classify an anomaly evaluation or a baseline window against the anchor.

    These two sources are treated identically because they are structurally
    identical for this purpose: both store an M8 ``device_key`` and a window
    start, and neither stores an address, a port or a peer. The only question
    either can answer is "is this the same identity?", so that is the only
    question asked.

    An exact match is ``strong``. Anything else is ``unknown`` — **not**
    ``contextual``, because there is no weaker shared attribute to be contextual
    *about*. A different device's anomaly is not weak evidence of a relationship;
    it is evidence of no relationship.

    Args:
        anchor: The anchor's identifiers. Its ``device_key`` must be set; the
            collector does not call this when identity was unavailable.
        event_type: ``anomaly`` or ``baseline``, for the refusal message only.
        device_key: The record's own key. Exact string equality is the test — no
            normalisation, because the keys were normalised by M8 when written.
    """
    if anchor.device_key and device_key == anchor.device_key:
        return EventRelationship(
            type=RELATIONSHIP_KIND_DEVICE,
            basis=BASIS_EXACT_DEVICE_KEY,
            strength=RELATIONSHIP_STRONG,
        )
    return EventRelationship(
        type=RELATIONSHIP_KIND_DEVICE,
        basis=f"different_device_key_{event_type}",
        strength=RELATIONSHIP_UNKNOWN,
    )


def _shared_address(
    *,
    anchor: AnchorFacts,
    source_ip: str | None,
    destination_ip: str | None,
) -> EventRelationship | None:
    """Return a contextual relationship for a shared address, or ``None``.

    Source match is checked before destination so the basis names the more
    specific fact when both hold. Both produce ``contextual`` and never anything
    stronger: an address identifies a location on a network at an instant, not a
    device, and on a routed path it identifies the next hop rather than the peer —
    the M8 identity limitation M15 documented and M16 carried forward.
    """
    if anchor.source_ip and source_ip and source_ip == anchor.source_ip:
        return EventRelationship(
            type=RELATIONSHIP_KIND_NETWORK_ENDPOINT,
            basis=BASIS_SHARED_SOURCE_IP,
            strength=RELATIONSHIP_CONTEXTUAL,
        )
    if (
        anchor.destination_ip
        and destination_ip
        and destination_ip == anchor.destination_ip
    ):
        return EventRelationship(
            type=RELATIONSHIP_KIND_NETWORK_ENDPOINT,
            basis=BASIS_SHARED_DESTINATION_IP,
            strength=RELATIONSHIP_CONTEXTUAL,
        )
    return None


#: Which event types may be classified at all, so a typo cannot silently classify
#: a record as contextual when no rule exists for it.
CLASSIFIABLE_EVENT_TYPES: tuple[str, ...] = (
    EVENT_ALERT,
    EVENT_CONNECTION,
    EVENT_ANOMALY,
    EVENT_BASELINE,
)


__all__ = [
    "BASIS_ANCHOR",
    "BASIS_CONNECTION_DESTINATION_DEVICE",
    "BASIS_CONNECTION_SOURCE_DEVICE",
    "BASIS_EXACT_DEVICE_KEY",
    "BASIS_EXPLICIT_CONNECTION_ID",
    "BASIS_SAME_CORRELATION_KEY",
    "BASIS_SHARED_DESTINATION_IP",
    "BASIS_SHARED_SOURCE_IP",
    "BASIS_TEMPORAL_ONLY",
    "CLASSIFIABLE_EVENT_TYPES",
    "AnchorFacts",
    "anchor_relationship",
    "classify_alert",
    "classify_connection",
    "classify_device_record",
]
