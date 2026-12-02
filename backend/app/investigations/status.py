"""Investigation lifecycle: four states and the moves between them (M26 §3.2).

An investigation is an operator's own record of something they decided to look
into. Its lifecycle is deliberately shorter than an alert's, because it describes
a piece of *work* rather than a security conclusion:

    open ──► in_progress ──► under_review ──► closed

Four states, one direction, no reopen. Every edge is listed in
:data:`VALID_TRANSITIONS` and every move goes through :func:`validate_transition`,
which is the same shape :mod:`app.alerts.status` and
:mod:`app.correlation.status` already use. One rule set, applied in one place.

**Why there is no reopen.** Neither alerts nor incidents can be reopened: both
documents argue that reopening means editing a conclusion already recorded.
An investigation *could* defensibly be reopened, and this module says so out loud
— but it deliberately does not, because a milestone that adds no reopen edge
cannot accidentally ship a half-defined one, and reopening is a decision worth
making explicitly rather than as a side effect. A new investigation is the honest
way to look at the same alert again, and the schema permits any number of them.

**Archival is not a status.** It is a nullable ``archived_at`` timestamp, and it
is only reachable from ``closed``. Making it a fifth state would have given one
fact — "this work is finished and filed away" — two representations that could
disagree. :func:`validate_archive` is the separate rule for it.
"""

from __future__ import annotations

from enum import Enum


class InvestigationStatus(str, Enum):
    """The four investigation states (M26 §3.2)."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    UNDER_REVIEW = "under_review"
    CLOSED = "closed"


class InvalidInvestigationTransition(ValueError):
    """Raised when a lifecycle move is not allowed.

    Carries ``current`` and ``target`` so a caller can report which move was
    refused without parsing the sentence — the pattern
    :class:`app.alerts.status.InvalidStatusTransition` established.
    """

    def __init__(self, current: str, target: str) -> None:
        self.current = current
        self.target = target
        allowed = ", ".join(allowed_targets(current)) or "nothing"
        super().__init__(
            f"Cannot move an investigation from {current!r} to {target!r} "
            f"(allowed from {current!r}: {allowed})"
        )


class InvalidArchiveError(ValueError):
    """Raised when archiving is attempted from a state that may not be archived.

    Distinct from :class:`InvalidInvestigationTransition` on purpose: archiving
    is not a lifecycle move, so a caller that catches one should not silently
    catch the other.
    """

    def __init__(self, current: str) -> None:
        self.current = current
        super().__init__(
            "Only a closed investigation can be archived; this one is "
            f"{current!r}. Close it first."
        )


#: Every state an investigation may be written with, in lifecycle order.
STATUS_VALUES: tuple[str, ...] = tuple(status.value for status in InvestigationStatus)

#: The allowed transitions, keyed by current state. ``closed`` maps to an empty
#: set: nothing may follow it, which is what makes a reopen impossible rather
#: than merely discouraged.
VALID_TRANSITIONS: dict[str, frozenset[str]] = {
    InvestigationStatus.OPEN.value: frozenset(
        {InvestigationStatus.IN_PROGRESS.value}
    ),
    InvestigationStatus.IN_PROGRESS.value: frozenset(
        {InvestigationStatus.UNDER_REVIEW.value}
    ),
    InvestigationStatus.UNDER_REVIEW.value: frozenset(
        {InvestigationStatus.CLOSED.value}
    ),
    InvestigationStatus.CLOSED.value: frozenset(),
}

#: States that still need attention: an investigation in one of these counts
#: towards "open work" queries.
ACTIVE_STATUSES: frozenset[str] = frozenset(
    {
        InvestigationStatus.OPEN.value,
        InvestigationStatus.IN_PROGRESS.value,
        InvestigationStatus.UNDER_REVIEW.value,
    }
)

#: States that end an investigation's life. Nothing may follow them.
TERMINAL_STATUSES: frozenset[str] = frozenset({InvestigationStatus.CLOSED.value})

#: The one state from which archiving is permitted (M26 §3.2).
ARCHIVABLE_STATUSES: frozenset[str] = frozenset({InvestigationStatus.CLOSED.value})


def from_value(value: InvestigationStatus | str) -> InvestigationStatus:
    """Return the investigation status named by ``value``.

    Raises:
        ValueError: If ``value`` is not one of the four states. A typo must never
            be stored as a status, which is why this raises rather than defaults.
    """
    if isinstance(value, InvestigationStatus):
        return value
    text = str(value).strip().lower()
    if text not in STATUS_VALUES:
        allowed = ", ".join(STATUS_VALUES)
        raise ValueError(
            f"Unknown investigation status: {value!r} (expected one of: {allowed})"
        )
    return InvestigationStatus(text)


def allowed_targets(current: InvestigationStatus | str) -> tuple[str, ...]:
    """Return the states reachable from ``current``, in lifecycle order.

    Raises:
        ValueError: If ``current`` is not a known state.
    """
    value = from_value(current).value
    reachable = VALID_TRANSITIONS[value]
    return tuple(status for status in STATUS_VALUES if status in reachable)


def is_valid_transition(
    current: InvestigationStatus | str, target: InvestigationStatus | str
) -> bool:
    """Return True when ``current`` may move to ``target``.

    A move to the *same* state is accepted as an explicit no-op, matching M11 and
    M12: re-marking an investigation as in progress changes nothing and is not an
    error.

    Raises:
        ValueError: If either argument is not a known state.
    """
    current_value = from_value(current).value
    target_value = from_value(target).value
    if current_value == target_value:
        return True
    return target_value in VALID_TRANSITIONS[current_value]


def validate_transition(
    current: InvestigationStatus | str, target: InvestigationStatus | str
) -> bool:
    """Validate a lifecycle move and report whether it changes anything.

    Returns:
        ``True`` when the move changes the state, ``False`` when it is a no-op on
        an already-matching state.

    Raises:
        ValueError: If either argument is not a known state.
        InvalidInvestigationTransition: If the move is not allowed.
    """
    current_value = from_value(current).value
    target_value = from_value(target).value
    if current_value == target_value:
        return False
    if target_value not in VALID_TRANSITIONS[current_value]:
        raise InvalidInvestigationTransition(current_value, target_value)
    return True


def validate_archive(current: InvestigationStatus | str) -> None:
    """Confirm an investigation may be archived (M26 §3.2).

    Raises:
        ValueError: If ``current`` is not a known state.
        InvalidArchiveError: If the investigation is not closed.
    """
    value = from_value(current).value
    if value not in ARCHIVABLE_STATUSES:
        raise InvalidArchiveError(value)


def is_terminal(status: InvestigationStatus | str) -> bool:
    """Return True when no further lifecycle move is possible.

    Raises:
        ValueError: If ``status`` is not a known state.
    """
    return from_value(status).value in TERMINAL_STATUSES


def is_active(status: InvestigationStatus | str) -> bool:
    """Return True when an investigation in this state still needs attention.

    Raises:
        ValueError: If ``status`` is not a known state.
    """
    return from_value(status).value in ACTIVE_STATUSES


__all__ = [
    "ACTIVE_STATUSES",
    "ARCHIVABLE_STATUSES",
    "InvalidArchiveError",
    "InvalidInvestigationTransition",
    "InvestigationStatus",
    "STATUS_VALUES",
    "TERMINAL_STATUSES",
    "VALID_TRANSITIONS",
    "allowed_targets",
    "from_value",
    "is_active",
    "is_terminal",
    "is_valid_transition",
    "validate_archive",
    "validate_transition",
]
