"""Which records an investigation may link to, and how strongly (M26 §3.3).

An investigation is only useful if it can point at the evidence behind it, and
the honest scope of "evidence" is *persisted* records. This module is the closed
vocabulary for both halves of a link: which record types are allowed, and how
strongly the operator asserts the record is related.

**Five link types, and why exactly these.**

* ``alert`` — the primary record an investigation usually starts from.
* ``connection`` — an aggregated M9 conversation.
* ``anomaly_evaluation`` — one M22 verdict.
* ``baseline_window`` — one M21 observation window.
* ``device`` — an M8 device *row*, and only when that row exists.

**What is deliberately absent, and why.**

``incident`` is not a link type. A
:class:`~app.correlation.incident.CorrelatedIncident` lives in the in-memory
``IncidentRegistry``: it is bounded, expires on ``correlation_retention_seconds``,
and is lost on restart. A persisted foreign key or a durable ``incident_id``
would therefore dangle the moment the process restarted, which is worse than not
offering the link — it would look like a record that had been deleted when in
fact it never existed in a table.

``finding`` is not a link type either. M10 findings live in the in-memory
``FindingHistory`` deque with the same volatility, and M11 already gives every
alert a ``finding_id`` trail to the finding that raised it.

``packet`` is not a link type. M25 deliberately excludes packets from a timeline
because they are high-volume observations rather than security events, and a
packet link would make an investigation a packet bookmark list.

**Relationships reuse M25's vocabulary exactly** — ``direct``, ``strong``,
``contextual``, ``unknown`` — so an operator who has read a sequence timeline
already knows what these four words mean. Nothing here promotes a relationship:
the strength stored is the strength the operator chose, and the link service
never upgrades one on their behalf.
"""

from __future__ import annotations

#: A stored M11 alert.
LINK_TYPE_ALERT = "alert"
#: An aggregated M9 conversation.
LINK_TYPE_CONNECTION = "connection"
#: An M22 anomaly evaluation.
LINK_TYPE_ANOMALY_EVALUATION = "anomaly_evaluation"
#: An M21 behavioural observation window.
LINK_TYPE_BASELINE_WINDOW = "baseline_window"
#: An M8 device row (not an M8 registry key — a persisted ``devices`` row).
LINK_TYPE_DEVICE = "device"

#: Every allowed link type, in the order a page should offer them. The two most
#: common come first so a picker does not lead with the rarest.
LINK_TYPES: tuple[str, ...] = (
    LINK_TYPE_ALERT,
    LINK_TYPE_CONNECTION,
    LINK_TYPE_ANOMALY_EVALUATION,
    LINK_TYPE_BASELINE_WINDOW,
    LINK_TYPE_DEVICE,
)

#: Link types whose referenced record id is an integer primary key.
#:
#: Every currently supported type is integer-valued. The predicate exists so a
#: future type carrying a string key (an M8 ``mac:`` device key, say) can be
#: added without the repository silently coercing it with ``int()``.
INTEGER_LINK_TYPES: frozenset[str] = frozenset(LINK_TYPES)

#: The relationship strengths, strongest first. Mirrors
#: :data:`app.ai.analyst.sequence.schemas.RELATIONSHIP_STRENGTHS` exactly.
RELATIONSHIP_DIRECT = "direct"
RELATIONSHIP_STRONG = "strong"
RELATIONSHIP_CONTEXTUAL = "contextual"
RELATIONSHIP_UNKNOWN = "unknown"

RELATIONSHIP_STRENGTHS: tuple[str, ...] = (
    RELATIONSHIP_DIRECT,
    RELATIONSHIP_STRONG,
    RELATIONSHIP_CONTEXTUAL,
    RELATIONSHIP_UNKNOWN,
)

#: The strength an operator gets when they do not choose one. ``contextual``
#: rather than ``direct``: a link defaults to the weakest honest claim, and
#: asserting a direct relationship is something a person must actually do.
DEFAULT_RELATIONSHIP_STRENGTH = RELATIONSHIP_CONTEXTUAL


class InvalidLinkError(ValueError):
    """Raised when a link type or relationship strength is not supported.

    Carries ``field`` so the API can name the parameter that failed, the pattern
    :class:`app.api.common.errors.ApiError` uses.
    """

    def __init__(self, message: str, *, field: str = "link_type") -> None:
        self.field = field
        super().__init__(message)


def validate_link_type(value: object) -> str:
    """Return a validated link type.

    Raises:
        InvalidLinkError: If ``value`` is not one of :data:`LINK_TYPES`. Naming
            the supported set in the message is what makes the refusal actionable
            rather than merely negative.
    """
    text = str(value).strip().lower()
    if text not in LINK_TYPES:
        allowed = ", ".join(LINK_TYPES)
        raise InvalidLinkError(
            f"Unknown link type: {value!r} (expected one of: {allowed})",
            field="link_type",
        )
    return text


def validate_relationship_strength(value: object) -> str:
    """Return a validated relationship strength, applying the default.

    A blank or absent value becomes :data:`DEFAULT_RELATIONSHIP_STRENGTH`; an
    unrecognised one is refused.

    Raises:
        InvalidLinkError: If ``value`` is not one of
            :data:`RELATIONSHIP_STRENGTHS`.
    """
    text = str(value or "").strip().lower()
    if not text:
        return DEFAULT_RELATIONSHIP_STRENGTH
    if text not in RELATIONSHIP_STRENGTHS:
        allowed = ", ".join(RELATIONSHIP_STRENGTHS)
        raise InvalidLinkError(
            f"Unknown relationship strength: {value!r} "
            f"(expected one of: {allowed})",
            field="relationship_strength",
        )
    return text


def is_integer_link_type(value: object) -> bool:
    """Return True when the link type's record id is an integer primary key."""
    return str(value).strip().lower() in INTEGER_LINK_TYPES


__all__ = [
    "DEFAULT_RELATIONSHIP_STRENGTH",
    "INTEGER_LINK_TYPES",
    "InvalidLinkError",
    "LINK_TYPES",
    "LINK_TYPE_ALERT",
    "LINK_TYPE_ANOMALY_EVALUATION",
    "LINK_TYPE_BASELINE_WINDOW",
    "LINK_TYPE_CONNECTION",
    "LINK_TYPE_DEVICE",
    "RELATIONSHIP_CONTEXTUAL",
    "RELATIONSHIP_DIRECT",
    "RELATIONSHIP_STRENGTHS",
    "RELATIONSHIP_STRONG",
    "RELATIONSHIP_UNKNOWN",
    "is_integer_link_type",
    "validate_link_type",
    "validate_relationship_strength",
]
