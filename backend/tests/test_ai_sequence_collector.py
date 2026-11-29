"""Inventory and retrieval through real persistence (M25 §3, §7, §19.1, §19.3, §19.6).

This is the milestone's mandatory inventory suite. Every alert, connection,
anomaly evaluation and baseline window here is created through the application's
own persistence path and then read back by the real :class:`SequenceCollector` —
nothing is stubbed. A stubbed collector would prove only that a stub returns what
it was told, while the property under test is that the collector reads what the
database holds.

The connection tests carry the second mandatory property: interval-overlap reads
must not miss a conversation that began before the window and was still carrying
traffic inside it.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from app.ai.analyst.sequence.collector import (
    AVAILABILITY_AVAILABLE,
    AVAILABILITY_EMPTY,
    AVAILABILITY_IDENTITY_UNAVAILABLE,
    SequenceWindowError,
)
from app.ai.analyst.sequence.schemas import (
    EVENT_ALERT,
    EVENT_ANOMALY,
    EVENT_BASELINE,
    EVENT_CONNECTION,
)
from tests.alert_fakes import SOURCE_DEVICE_ID
from tests.sequence_fakes import (
    ANCHOR_AT,
    collect_for,
    collector_for,
    seed_alert,
    seed_alert_at,
    seed_ambiguous_alert,
)


# -- helpers ---------------------------------------------------------------


def add_connection(
    session_factory,
    *,
    start: datetime,
    end: datetime | None,
    source_ip: str = "10.0.0.5",
    destination_ip: str = "10.0.0.6",
) -> int:
    """Insert a real ``connections`` row and return its id.

    Only columns the model actually declares are set. An earlier draft set a
    ``connection_key`` the table does not have, which raised at construction
    rather than at query time — worth noting because it is exactly the kind of
    invented field this milestone forbids in the evidence and nearly introduced
    into the fixture.
    """
    from app.models.connection import NetworkConnection

    session = session_factory()
    try:
        row = NetworkConnection(
            protocol="TCP",
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=1,
            destination_port=2,
            start_time=start,
            end_time=end,
            status="active" if end is None else "closed",
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return int(row.id)
    finally:
        session.close()


def add_anomaly(session_factory, *, device_key: str, at: datetime) -> int:
    """Insert a real ``anomaly_evaluations`` row and return its id."""
    from app.models.anomaly import AnomalyEvaluation

    session = session_factory()
    try:
        row = AnomalyEvaluation(
            device_key=device_key,
            window_start=at,
            window_seconds=60.0,
            algorithm="isolation_forest",
            model_version=1,
            feature_schema_version=1,
            training_sample_count=100,
            decision_score=-0.4,
            is_anomaly=True,
            status="scored",
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return int(row.id)
    finally:
        session.close()


def add_baseline_window(session_factory, *, device_key: str, at: datetime) -> int:
    """Insert a real ``baseline_windows`` row and return its id."""
    from app.models.baseline_observation import BaselineWindow

    session = session_factory()
    try:
        row = BaselineWindow(
            device_key=device_key,
            window_start=at,
            window_seconds=60.0,
            packet_count=120,
            byte_count=9000,
            tcp_packets=100,
            udp_packets=20,
            icmp_packets=0,
            dns_packets=5,
            unique_peers=3,
            unique_destination_ports=4,
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return int(row.id)
    finally:
        session.close()


# -- the anchor ------------------------------------------------------------


def test_the_anchor_is_always_present_and_direct(session_factory) -> None:
    """A sequence without its subject would be a list of records with no anchor."""
    alert_id = seed_alert(session_factory)

    collected = collect_for(session_factory, alert_id)

    assert collected.anchor_event.event_id == f"alert:{alert_id}"
    assert collected.anchor_event.event_type == EVENT_ALERT
    assert collected.anchor_event.relationship.strength == "direct"
    assert collected.anchor_event.details["role"] == "anchor"
    assert collected.events_total >= 1


def test_an_absent_alert_is_none(session_factory) -> None:
    """A missing anchor is ``None``, distinct from a sequence with no neighbours."""
    assert collector_for(session_factory).collect(999_999) is None


def test_the_anchor_timestamp_comes_from_created_at(session_factory) -> None:
    """Observation time, not the evidence row's write time."""
    alert_id = seed_alert(session_factory)

    collected = collect_for(session_factory, alert_id)

    assert collected.anchor_event.occurred_at is not None
    assert collected.anchor_event.occurred_at.year == 2026


# -- alerts ----------------------------------------------------------------


def test_a_neighbouring_alert_is_retrieved(session_factory) -> None:
    """An alert inside the window is a timeline event."""
    anchor = seed_alert(session_factory)
    neighbour = seed_alert_at(session_factory, offset_seconds=-600)

    collected = collect_for(session_factory, anchor)
    alerts = [event for event in collected.events if event.event_type == EVENT_ALERT]

    assert [event.event_id for event in alerts] == [f"alert:{neighbour}"]
    assert collected.sources[0].name == "alerts"
    assert collected.sources[0].state == AVAILABILITY_AVAILABLE


def test_an_alert_outside_the_window_is_not_retrieved(session_factory) -> None:
    """The window is a real bound, not a decoration."""
    anchor = seed_alert(session_factory)
    seed_alert_at(session_factory, offset_seconds=-7200)

    collected = collect_for(session_factory, anchor, lookback_seconds=3600.0)

    assert all(event.event_type != EVENT_ALERT for event in collected.events)


def test_multiple_evidence_rows_do_not_create_duplicate_alert_events(
    session_factory,
) -> None:
    """Alert evidence rows are attributes of one alert, never timeline events.

    A repeated finding inside the deduplication window folds into the existing
    alert row and appends evidence; the sequence must still show one event.
    """
    from tests.alert_fakes import (
        SOURCE_DEVICE_ID,
        make_finding,
        make_service as make_alert_service,
    )

    anchor = seed_alert(session_factory)
    # The repeat finding must be the *same* observation as the anchor's, device
    # included. ``device_id`` is a deduplication-key component (M11.9), so omitting
    # it here produces a key that differs from the anchor's and creates a genuinely
    # second alert — correct product behaviour, but not the duplicate this test is
    # about. Only the timestamp moves, which is what a repeated observation of the
    # same incident looks like.
    make_alert_service(session_factory).process_finding(
        make_finding(
            timestamp=1_767_268_700.0,
            source_device_id=SOURCE_DEVICE_ID,
        )
    )

    collected = collect_for(session_factory, anchor)
    alert_ids = [
        event.event_id
        for event in (collected.anchor_event, *collected.events)
        if event.event_type == EVENT_ALERT
    ]

    assert len(alert_ids) == len(set(alert_ids))
    assert all(event_id == f"alert:{anchor}" for event_id in alert_ids)


def test_an_empty_alert_source_says_it_is_the_store_not_the_network(
    session_factory,
) -> None:
    """``empty`` is a fact about the database, and the note says so."""
    anchor = seed_alert(session_factory)

    collected = collect_for(session_factory, anchor)
    alerts_source = next(s for s in collected.sources if s.name == "alerts")

    assert alerts_source.state == AVAILABILITY_EMPTY
    assert "not evidence that the activity did not recur" in alerts_source.note


# -- connections: the overlap predicate -----------------------------------


def test_a_connection_starting_inside_the_window_is_retrieved(session_factory) -> None:
    """The simple case still has to work."""
    anchor = seed_alert(session_factory)
    connection_id = add_connection(
        session_factory,
        start=ANCHOR_AT - timedelta(minutes=5),
        end=ANCHOR_AT - timedelta(minutes=4),
    )

    collected = collect_for(session_factory, anchor)
    connections = [e for e in collected.events if e.event_type == EVENT_CONNECTION]

    assert [e.event_id for e in connections] == [f"connection:{connection_id}"]


def test_a_connection_that_started_before_the_window_and_ended_inside_is_retrieved(
    session_factory,
) -> None:
    """**The property this milestone exists to protect.**

    ``ConnectionRepository.list()`` filters ``start_time >= since``, which drops
    this conversation — and a long-running conversation that began before the
    window is exactly what an investigation cares most about.
    """
    anchor = seed_alert(session_factory)
    connection_id = add_connection(
        session_factory,
        start=ANCHOR_AT - timedelta(days=2),
        end=ANCHOR_AT - timedelta(minutes=10),
    )

    collected = collect_for(session_factory, anchor)
    connections = [e for e in collected.events if e.event_type == EVENT_CONNECTION]

    assert [e.event_id for e in connections] == [f"connection:{connection_id}"]


def test_a_connection_spanning_the_whole_window_is_retrieved(session_factory) -> None:
    """An interval enclosing the window overlaps it."""
    anchor = seed_alert(session_factory)
    connection_id = add_connection(
        session_factory,
        start=ANCHOR_AT - timedelta(days=1),
        end=ANCHOR_AT + timedelta(days=1),
    )

    collected = collect_for(session_factory, anchor)
    connections = [e for e in collected.events if e.event_type == EVENT_CONNECTION]

    assert [e.event_id for e in connections] == [f"connection:{connection_id}"]


def test_a_connection_ending_before_the_window_is_excluded(session_factory) -> None:
    """An overlap predicate that included this would be no predicate at all."""
    anchor = seed_alert(session_factory)
    add_connection(
        session_factory,
        start=ANCHOR_AT - timedelta(days=2),
        end=ANCHOR_AT - timedelta(days=1),
    )

    collected = collect_for(session_factory, anchor)

    assert [e for e in collected.events if e.event_type == EVENT_CONNECTION] == []


def test_a_connection_starting_after_the_window_is_excluded(session_factory) -> None:
    """The forward bound is a real bound."""
    anchor = seed_alert(session_factory)
    add_connection(
        session_factory,
        start=ANCHOR_AT + timedelta(days=1),
        end=ANCHOR_AT + timedelta(days=2),
    )

    collected = collect_for(session_factory, anchor, lookforward_seconds=900.0)

    assert [e for e in collected.events if e.event_type == EVENT_CONNECTION] == []


def test_an_open_connection_is_retrieved_and_carries_no_end(session_factory) -> None:
    """``end_time IS NULL`` means still active, which overlaps by definition."""
    anchor = seed_alert(session_factory)
    connection_id = add_connection(
        session_factory,
        start=ANCHOR_AT - timedelta(days=1),
        end=None,
    )

    collected = collect_for(session_factory, anchor)
    connections = [e for e in collected.events if e.event_type == EVENT_CONNECTION]

    assert [e.event_id for e in connections] == [f"connection:{connection_id}"]
    assert connections[0].end_at is None
    assert connections[0].details["ended"] is False


def test_a_connection_is_one_event_with_an_extent(session_factory) -> None:
    """Its start and end are not two timeline entries."""
    anchor = seed_alert(session_factory)
    add_connection(
        session_factory,
        start=ANCHOR_AT - timedelta(minutes=20),
        end=ANCHOR_AT - timedelta(minutes=10),
    )

    collected = collect_for(session_factory, anchor)
    connections = [e for e in collected.events if e.event_type == EVENT_CONNECTION]

    assert len(connections) == 1
    assert connections[0].end_at is not None
    assert connections[0].occurred_at is not None


def test_connection_details_carry_no_invented_fields(session_factory) -> None:
    """Every detail is a column the row actually has."""
    anchor = seed_alert(session_factory)
    add_connection(
        session_factory,
        start=ANCHOR_AT - timedelta(minutes=20),
        end=ANCHOR_AT - timedelta(minutes=10),
    )

    collected = collect_for(session_factory, anchor)
    connection = next(e for e in collected.events if e.event_type == EVENT_CONNECTION)

    assert set(connection.details) == {
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "protocol",
        "packets_sent",
        "packets_received",
        "bytes_sent",
        "bytes_received",
        "status",
        "ended",
    }


# -- anomalies and baselines: the device_key join -------------------------


def test_an_anomaly_for_the_recovered_device_is_retrieved(session_factory) -> None:
    """The exact ``device_key`` join, through the real table."""
    anchor = seed_alert(session_factory)
    anomaly_id = add_anomaly(
        session_factory,
        device_key=SOURCE_DEVICE_ID,
        at=ANCHOR_AT - timedelta(minutes=30),
    )

    collected = collect_for(session_factory, anchor)
    anomalies = [e for e in collected.events if e.event_type == EVENT_ANOMALY]

    assert [e.event_id for e in anomalies] == [f"anomaly:{anomaly_id}"]
    assert anomalies[0].relationship.strength == "strong"
    assert anomalies[0].relationship.basis == "exact_device_key_match"


def test_an_anomaly_for_another_device_is_not_joined(session_factory) -> None:
    """The join is exact, so a foreign device's record is not offered at all.

    It is not "weakly related": the collector asks the database only for the
    recovered key, so another device's evaluation never becomes a candidate.
    """
    anchor = seed_alert(session_factory)
    anomaly_id = add_anomaly(
        session_factory,
        device_key="mac:FF:FF:FF:FF:FF:FF",
        at=ANCHOR_AT - timedelta(minutes=30),
    )

    collected = collect_for(session_factory, anchor)

    assert all(e.event_id != f"anomaly:{anomaly_id}" for e in collected.events)


def test_a_baseline_window_for_the_recovered_device_is_retrieved(
    session_factory,
) -> None:
    """The same exact join against the behavioural table."""
    anchor = seed_alert(session_factory)
    baseline_id = add_baseline_window(
        session_factory,
        device_key=SOURCE_DEVICE_ID,
        at=ANCHOR_AT - timedelta(minutes=45),
    )

    collected = collect_for(session_factory, anchor)
    baselines = [e for e in collected.events if e.event_type == EVENT_BASELINE]

    assert [e.event_id for e in baselines] == [f"baseline:{baseline_id}"]
    assert baselines[0].relationship.strength == "strong"


def test_anomaly_and_baseline_details_carry_no_network_fields(
    session_factory,
) -> None:
    """These records store no address, so none may be invented for them."""
    anchor = seed_alert(session_factory)
    add_anomaly(session_factory, device_key=SOURCE_DEVICE_ID, at=ANCHOR_AT)
    add_baseline_window(session_factory, device_key=SOURCE_DEVICE_ID, at=ANCHOR_AT)

    collected = collect_for(session_factory, anchor)
    forbidden = {
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "protocol",
    }

    for event in collected.events:
        if event.event_type in (EVENT_ANOMALY, EVENT_BASELINE):
            assert not (set(event.details) & forbidden)


def test_without_an_identity_the_behaviour_sources_are_identity_unavailable(
    session_factory,
) -> None:
    """The distinction the milestone rests on.

    The alert has no device evidence, so the two behaviour sources cannot be
    associated — which is *not* the same as holding no activity.
    """
    anchor = seed_alert(
        session_factory, source_device_id=None, destination_device_id=None
    )

    collected = collect_for(session_factory, anchor)
    states = {source.name: source.state for source in collected.sources}

    assert states["anomalies"] == AVAILABILITY_IDENTITY_UNAVAILABLE
    assert states["baselines"] == AVAILABILITY_IDENTITY_UNAVAILABLE
    assert collected.identity.is_available is False
    assert collected.identity.basis == "no_device_evidence"


def test_two_device_identities_leave_the_behaviour_sources_unassociated(
    session_factory,
) -> None:
    """Ambiguous evidence is refused rather than guessed at."""
    anchor = seed_ambiguous_alert(session_factory)

    collected = collect_for(session_factory, anchor)
    states = {source.name: source.state for source in collected.sources}

    # The finding names both ends, so which is the subject is not established.
    assert collected.identity.is_available is False
    assert collected.identity.basis == "ambiguous_device_identity"
    assert states["anomalies"] == AVAILABILITY_IDENTITY_UNAVAILABLE


# -- window and bounds -----------------------------------------------------


def test_an_empty_window_is_refused(session_factory) -> None:
    """A zero-width window cannot support a chronology."""
    anchor = seed_alert(session_factory)

    with pytest.raises(SequenceWindowError):
        collect_for(
            session_factory,
            anchor,
            lookback_seconds=0.0,
            lookforward_seconds=0.0,
        )


def test_the_maximum_window_clamps_the_look_back(session_factory) -> None:
    """An unbounded window is refused by shortening it, not by querying it."""
    anchor = seed_alert(session_factory)

    collected = collect_for(
        session_factory,
        anchor,
        lookback_seconds=999_999.0,
        lookforward_seconds=900.0,
        max_window_seconds=3600.0,
    )
    span = (collected.window_end - collected.window_start).total_seconds()

    assert span <= 3600.0
