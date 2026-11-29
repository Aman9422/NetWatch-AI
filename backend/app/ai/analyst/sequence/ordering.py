"""Order a sequence it can justify, and report what it could not (M25 section 6).

Chronology is the one thing M25 adds that M24 never needed, and it is the easiest
part of the milestone to get subtly wrong. Three traps, and this module exists to
close all three:

**Every timestamp in this system is naive UTC.** ``mixins.utcnow()`` builds an
aware datetime, but SQLite stores a ``DateTime`` as wall time and drops the
offset, so what comes back has ``tzinfo is None`` — ``app.alerts.timestamps``
documents this and every repository in the project relies on it. Comparing a
naive value from the database with an aware one from ``datetime.now(timezone.utc)``
raises, and comparing two naive values as though one were local silently shifts
the whole timeline. :func:`as_utc` therefore treats a naive value *as* UTC, which
is what it is, and never guesses a zone for it.

**A missing timestamp is not "now" and not "the oldest".** An event with no
usable timestamp is excluded from the order entirely and reported separately.
Placing it at either end of the timeline would assert an ordering the record does
not support, and an operator reading a chronology will believe it.

**A connection is an interval.** It is ordered by its start and carries its end
beside it. It is never split into a "started" event and an "ended" event: that
would double the record and invent an event nobody observed.

**No precision is claimed that the store cannot support.** SQLite's second
resolution means two records frequently share a timestamp, so the ordering key
always ends in the event id. That makes the order total and reproducible without
pretending to a precision the data does not have — and
:func:`ordering_limitation` says so in words the analysis can quote.
"""

from __future__ import annotations

from datetime import datetime, timezone

from app.ai.analyst.sequence.schemas import (
    EVENT_CONNECTION,
    SequenceEvent,
)

#: What this module states about the accuracy of its own ordering. Copied into the
#: prompt so the model cannot claim a precision the store does not provide.
ORDERING_LIMITATION = (
    "All timestamps are stored as naive UTC and rendered with +00:00. Sources "
    "share no measured clock offset, so ordering is accurate to the stored "
    "timestamp and no finer. Records with identical timestamps are ordered by "
    "their stable identifiers."
)

#: What is said when some events could not be placed in the order at all.
UNDATED_LIMITATION = (
    "One or more records carried no usable timestamp and were excluded from the "
    "chronological order. They are listed separately and their position relative "
    "to the other events is unknown."
)


def as_utc(value: datetime | None) -> datetime | None:
    """Return ``value`` as a UTC-aware datetime, or ``None`` when unusable.

    A naive value is treated as UTC — not as local time, and not as an error —
    because that is what the store returns for a column written by
    ``to_utc_datetime`` or the ``utcnow`` default. An aware value is converted
    rather than trusted, so a source that somehow carried a zone is compared
    correctly instead of raising ``TypeError`` at the first sort.

    Args:
        value: A stored datetime, or ``None``.

    Returns:
        A timezone-aware UTC datetime, or ``None`` when the input is ``None`` or
        not a datetime at all.
    """
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def as_naive_utc(value: datetime | None) -> datetime | None:
    """Return ``value`` as a naive UTC datetime, or ``None`` when unusable.

    This is the form everything downstream of the collector uses, and the
    distinction from :func:`as_utc` is not cosmetic. A sequence is retrieved by
    comparing its window against **stored** columns — ``alerts.created_at``,
    ``connections.start_time``, ``anomaly_evaluations.window_start`` — and SQLite
    returns those with ``tzinfo is None``. Handing an aware bound to one of those
    comparisons raises ``TypeError: can't compare offset-naive and offset-aware
    datetimes``, which is a retrieval failure dressed as a model failure.

    So the stored form is the working form: normalize to naive UTC on the way in,
    compare like with like, and re-attach the offset once at the wire boundary in
    :func:`to_iso`. That also keeps :attr:`SequenceEvent.occurred_at` and
    :class:`SequenceWindow` faithful to what they document themselves as holding.

    Args:
        value: A stored or computed datetime, or ``None``.

    Returns:
        A naive UTC datetime, or ``None`` when the input is unusable.
    """
    resolved = as_utc(value)
    return None if resolved is None else resolved.replace(tzinfo=None)


def to_iso(value: datetime | None) -> str | None:
    """Render a stored datetime as ISO-8601 with an explicit ``+00:00``.

    Explicit rather than omitted: ``2026-11-28T08:30:00`` with no offset reads as
    local time to a client, and the API's whole convention is that times are UTC.
    Rendering the offset makes the payload unambiguous even to a reader who does
    not know the convention.

    Args:
        value: A stored datetime, or ``None``.

    Returns:
        ISO-8601 text, or ``None`` when there is no usable timestamp.
    """
    resolved = as_utc(value)
    return None if resolved is None else resolved.isoformat()


def ordering_key(event: SequenceEvent) -> tuple[datetime, str]:
    """Return the total ordering key for one event.

    A tuple of the normalized timestamp and the event id. The id is the
    tie-breaker, which is what makes the order total: two events recorded in the
    same second still sort the same way on every run, so a re-analysis of
    unchanged data produces an unchanged timeline.

    An event with no timestamp sorts *before* everything, but it never reaches a
    sort — :func:`partition` keeps undated events out of the ordered list, so this
    branch exists only to keep the key's type total rather than to be relied on.
    """
    stamp = as_utc(event.occurred_at) or datetime.min.replace(tzinfo=timezone.utc)
    return (stamp, event.event_id)


def partition(
    events: list[SequenceEvent],
) -> tuple[list[SequenceEvent], list[SequenceEvent]]:
    """Split ``events`` into a dated, ordered list and an undated list.

    Args:
        events: The events the collector produced, in any order.

    Returns:
        ``(dated, undated)``. ``dated`` is sorted by :func:`ordering_key` and
        every member has a usable timestamp. ``undated`` keeps collection order
        and every member has :attr:`SequenceEvent.undated` set — so the flag and
        the split cannot disagree.

    The undated list is returned rather than dropped because "this record exists
    but I cannot place it in time" is a fact the analysis must be able to report,
    and dropping it silently would make the sequence look complete.
    """
    dated: list[SequenceEvent] = []
    undated: list[SequenceEvent] = []

    for event in events:
        if as_utc(event.occurred_at) is None:
            undated.append(event.model_copy(update={"undated": True}))
            continue
        if event.undated:
            # A flag set by the collector without a matching absent timestamp is
            # reconciled to the timestamp rather than trusted, so the marked list
            # and the timestamp evidence cannot disagree.
            dated.append(event.model_copy(update={"undated": False}))
            continue
        dated.append(event)

    dated.sort(key=ordering_key)
    return dated, undated


def interval_note(event: SequenceEvent) -> str:
    """Return one sentence describing an event's extent, for the prompt.

    A connection is the only source here that spans time, so it is the only one
    that gets an interval sentence. Everything else is an instant and gets an
    empty string — inventing an interval for an alert would be the same error as
    inventing its timestamp.
    """
    if event.event_type != EVENT_CONNECTION or not event.end_at:
        return ""
    return f"It began at {event.observed_at} and ended at {event.end_at}."


def ordering_limitation(has_undated: bool) -> str:
    """Return the ordering caveat the analysis should state.

    Args:
        has_undated: Whether any event was excluded from the order.

    Returns:
        The caveat sentence, with the undated clause appended when it applies.
    """
    if has_undated:
        return f"{ORDERING_LIMITATION} {UNDATED_LIMITATION}"
    return ORDERING_LIMITATION


__all__ = [
    "ORDERING_LIMITATION",
    "UNDATED_LIMITATION",
    "as_naive_utc",
    "as_utc",
    "interval_note",
    "ordering_key",
    "ordering_limitation",
    "partition",
    "to_iso",
]
