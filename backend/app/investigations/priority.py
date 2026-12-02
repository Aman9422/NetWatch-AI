"""Investigation priority: a closed four-value vocabulary (M26 §3.1).

Priority is an operator's own triage label, never a computed severity. It exists
so a list of investigations can be ordered by what the operator thinks matters,
which is a different question from an alert's severity (M11.4) or an incident's
risk score (M12.14). Those are the system's judgements; this is the human's.

**Four values, ordered.** ``urgent`` > ``high`` > ``normal`` > ``low``. Declared
as a tuple so the page's ordering, the API's filter validation and the database's
CHECK constraint are all the same list in the same order — three renderings of one
decision rather than three chances to disagree.

**``normal`` is the default.** An investigation created without an explicit
priority is ordinary work, not urgent work: defaulting to ``high`` would make
every investigation look important and the field worthless.

**What this module deliberately does not do.** It does not compute a priority,
infer one from an alert's severity, or map a risk score onto it. All three would
be the system asserting the operator's judgement.
"""

from __future__ import annotations

#: Every priority value, most important first.
PRIORITY_VALUES: tuple[str, ...] = ("urgent", "high", "normal", "low")

#: The priority an investigation gets when none is supplied.
DEFAULT_PRIORITY = "normal"

#: Rank per value, so "high and above" is expressible as a filter. Higher rank
#: means more important.
PRIORITY_RANK: dict[str, int] = {
    "low": 1,
    "normal": 2,
    "high": 3,
    "urgent": 4,
}


class InvalidPriorityError(ValueError):
    """Raised when a priority value is not one of the four supported values."""

    def __init__(self, value: object) -> None:
        self.value = value
        allowed = ", ".join(PRIORITY_VALUES)
        super().__init__(
            f"Unknown investigation priority: {value!r} (expected one of: {allowed})"
        )


def normalize_priority(value: str | None) -> str:
    """Return a validated priority value, applying the default when absent.

    Args:
        value: The requested priority, or ``None``/blank for the default.

    Returns:
        One of :data:`PRIORITY_VALUES`, lower-cased.

    Raises:
        InvalidPriorityError: If ``value`` is not one of the four values. A typo
            must not be stored as a priority, so this refuses rather than
            defaulting — silently turning ``"hihg"`` into ``normal`` would
            discard the operator's intent while looking like it worked.
    """
    if value is None:
        return DEFAULT_PRIORITY
    text = str(value).strip().lower()
    if not text:
        return DEFAULT_PRIORITY
    if text not in PRIORITY_RANK:
        raise InvalidPriorityError(value)
    return text


def priority_rank(value: str) -> int:
    """Return the rank of a priority value, higher meaning more important.

    Raises:
        InvalidPriorityError: If ``value`` is not one of the four values.
    """
    return PRIORITY_RANK[normalize_priority(value)]


def priorities_at_or_above(minimum: str) -> tuple[str, ...]:
    """Return every priority at or above ``minimum``, most important first.

    Used to turn "high and above" into one ``IN`` clause rather than a
    rank-valued column, which SQLite would not index usefully here.

    Raises:
        InvalidPriorityError: If ``minimum`` is not one of the four values.
    """
    threshold = priority_rank(minimum)
    return tuple(
        value for value in PRIORITY_VALUES if PRIORITY_RANK[value] >= threshold
    )


__all__ = [
    "DEFAULT_PRIORITY",
    "InvalidPriorityError",
    "PRIORITY_RANK",
    "PRIORITY_VALUES",
    "normalize_priority",
    "priorities_at_or_above",
    "priority_rank",
]
