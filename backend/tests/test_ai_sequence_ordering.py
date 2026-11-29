"""Chronological ordering and timestamp semantics (M25 §6, §19.5).

Three traps this suite exists to catch:

* **Naive UTC read as local time.** Every stored timestamp has ``tzinfo is None``,
  because SQLite drops the offset. Comparing it against an aware value raises;
  comparing two naive values as though one were local shifts the whole timeline.
* **A missing timestamp defaulted to something.** An event with no usable time is
  excluded and reported, never placed at either end of the order.
* **A connection split into two events.** A connection is one event with an
  extent, ordered by its start.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from app.ai.analyst.sequence.ordering import (
    ORDERING_LIMITATION,
    UNDATED_LIMITATION,
    as_utc,
    interval_note,
    ordering_key,
    ordering_limitation,
    partition,
    to_iso,
)
from app.ai.analyst.sequence.schemas import (
    EVENT_ALERT,
    EVENT_CONNECTION,
    SequenceEvent,
)
from tests.sequence_fakes import relationship


def event(
    event_id: str,
    at: datetime | None,
    *,
    event_type: str = EVENT_ALERT,
    end_at: str | None = None,
    undated: bool = False,
) -> SequenceEvent:
    """Build a minimal event for an ordering assertion."""
    return SequenceEvent(
        event_id=event_id,
        event_type=event_type,
        occurred_at=at,
        observed_at=to_iso(at),
        end_at=end_at,
        relationship=relationship(),
        undated=undated,
    )


# -- normalisation ---------------------------------------------------------


def test_a_naive_timestamp_is_treated_as_utc() -> None:
    """A naive value gains UTC rather than an assumed local zone."""
    resolved = as_utc(datetime(2026, 1, 1, 12, 0, 0))

    assert resolved is not None
    assert resolved.tzinfo is timezone.utc
    assert resolved.hour == 12


def test_an_aware_timestamp_is_converted_not_trusted() -> None:
    """An aware value from elsewhere is converted to UTC."""
    eastern = timezone(timedelta(hours=-5))
    resolved = as_utc(datetime(2026, 1, 1, 7, 0, 0, tzinfo=eastern))

    assert resolved is not None
    assert resolved.hour == 12
    assert resolved.tzinfo is timezone.utc


def test_none_is_none_rather_than_an_error() -> None:
    """A missing timestamp yields ``None``; it is not defaulted."""
    assert as_utc(None) is None
    assert to_iso(None) is None


def test_iso_rendering_carries_an_explicit_offset() -> None:
    """The wire form names ``+00:00`` so a client cannot read it as local."""
    assert to_iso(datetime(2026, 1, 1, 12, 0, 0)) == "2026-01-01T12:00:00+00:00"


# -- ordering --------------------------------------------------------------


def test_events_are_ordered_chronologically() -> None:
    """The earliest record comes first, whatever order they were collected in."""
    dated, undated = partition(
        [
            event("alert:3", datetime(2026, 1, 1, 12, 5, 0)),
            event("alert:1", datetime(2026, 1, 1, 11, 0, 0)),
            event("alert:2", datetime(2026, 1, 1, 12, 0, 0)),
        ]
    )

    assert [item.event_id for item in dated] == ["alert:1", "alert:2", "alert:3"]
    assert undated == []


def test_identical_timestamps_break_ties_by_stable_identifier() -> None:
    """SQLite's second resolution makes ties common, so the order must be total.

    Two runs over unchanged data must produce the same timeline, which is what
    makes a re-analysis comparable to the first.
    """
    same = datetime(2026, 1, 1, 12, 0, 0)
    first, _ = partition(
        [event("connection:9", same), event("alert:4", same), event("anomaly:2", same)]
    )
    second, _ = partition(
        [event("anomaly:2", same), event("connection:9", same), event("alert:4", same)]
    )

    order = [item.event_id for item in first]
    assert order == sorted(order)
    assert [item.event_id for item in second] == order


def test_an_event_with_no_timestamp_is_excluded_and_flagged() -> None:
    """A missing time is reported separately rather than placed anywhere."""
    dated, undated = partition(
        [event("alert:1", datetime(2026, 1, 1, 12, 0, 0)), event("alert:2", None)]
    )

    assert [item.event_id for item in dated] == ["alert:1"]
    assert [item.event_id for item in undated] == ["alert:2"]
    # The flag and the split cannot disagree: exclusion sets it.
    assert undated[0].undated is True
    assert dated[0].undated is False


def test_an_undated_flag_without_a_missing_timestamp_is_reconciled() -> None:
    """A collector that set the flag on a dated event is corrected to the time.

    The timestamp is the evidence and the flag is a claim about it, so a
    disagreement is resolved in favour of the timestamp rather than trusted.
    """
    dated, undated = partition(
        [event("alert:1", datetime(2026, 1, 1, 12, 0, 0), undated=True)]
    )

    assert undated == []
    assert [item.event_id for item in dated] == ["alert:1"]
    assert dated[0].undated is False


def test_the_undated_list_keeps_collection_order() -> None:
    """Excluded records are neither sorted nor silently dropped."""
    _, undated = partition(
        [event("alert:8", None), event("alert:3", None), event("alert:5", None)]
    )

    assert [item.event_id for item in undated] == ["alert:8", "alert:3", "alert:5"]


def test_a_connection_is_ordered_by_its_start() -> None:
    """An interval is placed by when it began, not when it ended."""
    dated, _ = partition(
        [
            event("alert:2", datetime(2026, 1, 1, 12, 0, 0)),
            event(
                "connection:1",
                datetime(2026, 1, 1, 11, 30, 0),
                event_type=EVENT_CONNECTION,
                end_at="2026-01-01T12:30:00+00:00",
            ),
        ]
    )

    assert [item.event_id for item in dated] == ["connection:1", "alert:2"]
    # One connection is one event; its end is carried, never split into a second.
    assert dated[0].end_at == "2026-01-01T12:30:00+00:00"


def test_an_out_of_order_insertion_does_not_change_the_result() -> None:
    """The order is derived from timestamps, not from insertion order."""
    events = [
        event("alert:1", datetime(2026, 1, 1, 12, 30, 0)),
        event("alert:2", datetime(2026, 1, 1, 11, 30, 0)),
        event("alert:3", datetime(2026, 1, 1, 12, 0, 0)),
    ]
    forward, _ = partition(list(events))
    backward, _ = partition(list(reversed(events)))

    assert [item.event_id for item in forward] == ["alert:2", "alert:3", "alert:1"]
    assert [item.event_id for item in backward] == [item.event_id for item in forward]


def test_distinct_records_with_similar_timestamps_are_both_kept() -> None:
    """Deduplication is by identifier, never by resemblance."""
    dated, _ = partition(
        [
            event("alert:1", datetime(2026, 1, 1, 12, 0, 0)),
            event("alert:2", datetime(2026, 1, 1, 12, 0, 1)),
        ]
    )

    assert len(dated) == 2


def test_the_ordering_key_is_a_total_tuple() -> None:
    """The key ends in the identifier, so it can order any two events."""
    early = event("alert:1", datetime(2026, 1, 1, 12, 0, 0))
    late = event("alert:2", datetime(2026, 1, 1, 12, 0, 1))

    assert ordering_key(early) < ordering_key(late)
    assert ordering_key(early) != ordering_key(late)


# -- interval and limitation reporting ------------------------------------


def test_a_connection_gets_an_interval_sentence() -> None:
    """The prompt is told the extent of an interval event."""
    note = interval_note(
        event(
            "connection:1",
            datetime(2026, 1, 1, 11, 30, 0),
            event_type=EVENT_CONNECTION,
            end_at="2026-01-01T12:30:00+00:00",
        )
    )

    assert "began at" in note
    assert "ended at" in note


def test_an_instant_event_gets_no_interval_sentence() -> None:
    """Inventing an extent for an alert would be inventing a timestamp."""
    assert interval_note(event("alert:1", datetime(2026, 1, 1, 12, 0, 0))) == ""


def test_an_open_connection_gets_no_end_sentence() -> None:
    """A connection with no ``end_time`` is still active, not ended."""
    note = interval_note(
        event(
            "connection:1",
            datetime(2026, 1, 1, 11, 30, 0),
            event_type=EVENT_CONNECTION,
            end_at=None,
        )
    )

    assert note == ""


def test_the_ordering_limitation_names_the_undated_case_only_when_it_applies() -> None:
    """The caveat grows a clause rather than always overstating the problem."""
    assert ordering_limitation(False) == ORDERING_LIMITATION
    combined = ordering_limitation(True)
    assert combined == f"{ORDERING_LIMITATION} {UNDATED_LIMITATION}"
    assert "position relative" in combined


def test_the_ordering_limitation_denies_millisecond_precision() -> None:
    """The sentence says what the store cannot support, so the model cannot claim it."""
    assert "no finer" in ORDERING_LIMITATION
    assert "stable identifiers" in ORDERING_LIMITATION
