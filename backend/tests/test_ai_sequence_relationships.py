"""Per-source relationship classification (M25 §5, §19.4).

The property under test is that **classification is per source type**. The
tempting implementation — one function asking "does this share an IP?" — is wrong
because ``anomaly_evaluations`` and ``baseline_windows`` store no address at all,
so an IP rule applied to them would match nothing and be reported as "nothing
found".

The other property is strength: temporal proximity and a shared address are never
promoted above ``contextual``, and an anomaly for a *different* device is
``unknown`` rather than weakly related.
"""

from __future__ import annotations

import pytest

from app.ai.analyst.sequence.relationships import (
    BASIS_ANCHOR,
    BASIS_CONNECTION_DESTINATION_DEVICE,
    BASIS_CONNECTION_SOURCE_DEVICE,
    BASIS_EXACT_DEVICE_KEY,
    BASIS_EXPLICIT_CONNECTION_ID,
    BASIS_SAME_CORRELATION_KEY,
    BASIS_SHARED_DESTINATION_IP,
    BASIS_SHARED_SOURCE_IP,
    BASIS_TEMPORAL_ONLY,
    anchor_relationship,
    classify_alert,
    classify_connection,
    classify_device_record,
)
from app.ai.analyst.sequence.schemas import (
    EVENT_ANOMALY,
    EVENT_BASELINE,
    RELATIONSHIP_CONTEXTUAL,
    RELATIONSHIP_DIRECT,
    RELATIONSHIP_STRONG,
    RELATIONSHIP_UNKNOWN,
    EventRelationship,
)
from tests.sequence_fakes import SOURCE_DEVICE_KEY, anchor_facts

SHARED_KEY = "port_scan|192.168.1.10|8.8.8.8|TCP|mac:aa|dd|-"
OTHER_IP_A = "10.9.9.9"
OTHER_IP_B = "10.9.9.8"


def test_the_anchor_is_direct_to_itself() -> None:
    """The one record the sequence is guaranteed to contain."""
    relationship = anchor_relationship()

    assert relationship.strength == RELATIONSHIP_DIRECT
    assert relationship.basis == BASIS_ANCHOR
    assert relationship.is_direct is True
    assert relationship.is_verified is True


def test_an_alert_that_is_the_anchor_classifies_as_the_anchor() -> None:
    """Reaching the anchor by id yields its own relationship, not a neighbour's."""
    relationship = classify_alert(
        anchor=anchor_facts(alert_id=7),
        alert_id=7,
        correlation_key=None,
        source_ip=None,
        destination_ip=None,
        device_key=None,
    )

    assert relationship.strength == RELATIONSHIP_DIRECT
    assert relationship.basis == BASIS_ANCHOR


def test_a_shared_correlation_key_is_strong() -> None:
    """Same detector, same endpoints, same dedup window: the engine's own claim."""
    relationship = classify_alert(
        anchor=anchor_facts(correlation_key=SHARED_KEY),
        alert_id=2,
        correlation_key=SHARED_KEY,
        source_ip=None,
        destination_ip=None,
        device_key=None,
    )

    assert relationship.strength == RELATIONSHIP_STRONG
    assert relationship.basis == BASIS_SAME_CORRELATION_KEY
    assert relationship.is_verified is True


def test_a_shared_recovered_device_key_is_strong() -> None:
    """An exact identity match, measured on both alerts' own evidence."""
    relationship = classify_alert(
        anchor=anchor_facts(correlation_key=None),
        alert_id=2,
        correlation_key=None,
        source_ip=OTHER_IP_A,
        destination_ip=OTHER_IP_B,
        device_key=SOURCE_DEVICE_KEY,
    )

    assert relationship.strength == RELATIONSHIP_STRONG
    assert relationship.basis == BASIS_EXACT_DEVICE_KEY


def test_a_shared_source_address_is_contextual_only() -> None:
    """An address is a location at an instant, not a device."""
    relationship = classify_alert(
        anchor=anchor_facts(correlation_key=None, device_key=None),
        alert_id=2,
        correlation_key=None,
        source_ip="192.168.1.10",
        destination_ip=OTHER_IP_B,
        device_key=None,
    )

    assert relationship.strength == RELATIONSHIP_CONTEXTUAL
    assert relationship.basis == BASIS_SHARED_SOURCE_IP
    assert relationship.is_verified is False
    # The kind names what is shared: an endpoint, not a device.
    assert relationship.type == "network_endpoint"


def test_a_shared_destination_address_is_contextual_only() -> None:
    """As above, for the other end, and named as the other end."""
    relationship = classify_alert(
        anchor=anchor_facts(correlation_key=None, device_key=None),
        alert_id=2,
        correlation_key=None,
        source_ip=OTHER_IP_A,
        destination_ip="8.8.8.8",
        device_key=None,
    )

    assert relationship.strength == RELATIONSHIP_CONTEXTUAL
    assert relationship.basis == BASIS_SHARED_DESTINATION_IP


def test_an_unrelated_alert_in_the_window_is_unknown() -> None:
    """Present in the window, nothing established."""
    relationship = classify_alert(
        anchor=anchor_facts(correlation_key=None, device_key=None),
        alert_id=2,
        correlation_key="other_rule|10.9.9.9|10.9.9.8|UDP|mac:zz|dd|-",
        source_ip=OTHER_IP_A,
        destination_ip=OTHER_IP_B,
        device_key=None,
    )

    assert relationship.strength == RELATIONSHIP_UNKNOWN
    assert relationship.basis == BASIS_TEMPORAL_ONLY


def test_the_correlation_key_outranks_a_shared_address() -> None:
    """Precedence is applied in the documented order."""
    relationship = classify_alert(
        anchor=anchor_facts(correlation_key=SHARED_KEY),
        alert_id=2,
        correlation_key=SHARED_KEY,
        source_ip="192.168.1.10",
        destination_ip="8.8.8.8",
        device_key=None,
    )

    assert relationship.basis == BASIS_SAME_CORRELATION_KEY
    assert relationship.strength == RELATIONSHIP_STRONG


@pytest.mark.parametrize(
    ("anchor_key", "candidate_key"),
    [(None, "some|key"), ("some|key", None), (None, None)],
)
def test_a_missing_key_on_either_side_never_matches(
    anchor_key: str | None, candidate_key: str | None
) -> None:
    """Two missing keys are not a shared key."""
    relationship = classify_alert(
        anchor=anchor_facts(correlation_key=anchor_key, device_key=None),
        alert_id=2,
        correlation_key=candidate_key,
        source_ip=OTHER_IP_A,
        destination_ip=OTHER_IP_B,
        device_key=None,
    )

    assert relationship.basis != BASIS_SAME_CORRELATION_KEY


def test_a_verified_source_device_foreign_key_is_strong() -> None:
    """Rests on a persisted identifier, not an inference."""
    relationship = classify_connection(
        anchor=anchor_facts(),
        connection_id="41",
        source_ip=OTHER_IP_A,
        destination_ip=OTHER_IP_B,
        source_is_anchor_device=True,
    )

    assert relationship.strength == RELATIONSHIP_STRONG
    assert relationship.basis == BASIS_CONNECTION_SOURCE_DEVICE


def test_a_verified_destination_device_foreign_key_is_strong() -> None:
    """The other end, named as the other end."""
    relationship = classify_connection(
        anchor=anchor_facts(),
        connection_id="41",
        source_ip=OTHER_IP_A,
        destination_ip=OTHER_IP_B,
        destination_is_anchor_device=True,
    )

    assert relationship.strength == RELATIONSHIP_STRONG
    assert relationship.basis == BASIS_CONNECTION_DESTINATION_DEVICE


def test_an_explicit_connection_id_is_strong() -> None:
    """When the anchor actually names a conversation, that is an identifier."""
    relationship = classify_connection(
        anchor=anchor_facts(connection_id="41"),
        connection_id="41",
        source_ip=None,
        destination_ip=None,
    )

    assert relationship.strength == RELATIONSHIP_STRONG
    assert relationship.basis == BASIS_EXPLICIT_CONNECTION_ID


def test_a_connection_sharing_only_an_address_is_contextual() -> None:
    """Same rule as an alert: an address is not an identity."""
    relationship = classify_connection(
        anchor=anchor_facts(device_key=None),
        connection_id="41",
        source_ip="192.168.1.10",
        destination_ip=OTHER_IP_B,
    )

    assert relationship.strength == RELATIONSHIP_CONTEXTUAL
    assert relationship.basis == BASIS_SHARED_SOURCE_IP


def test_an_unverified_device_mapping_is_not_strong() -> None:
    """A foreign key that does not equal the anchor's device proves nothing."""
    relationship = classify_connection(
        anchor=anchor_facts(),
        connection_id="41",
        source_ip=OTHER_IP_A,
        destination_ip=OTHER_IP_B,
        source_is_anchor_device=False,
        destination_is_anchor_device=False,
    )

    assert relationship.strength == RELATIONSHIP_UNKNOWN


def test_a_verified_device_flag_without_an_anchor_key_proves_nothing() -> None:
    """The flag means "matches the recovered device"; with none there is none."""
    relationship = classify_connection(
        anchor=anchor_facts(device_key=None),
        connection_id="41",
        source_ip=OTHER_IP_A,
        destination_ip=OTHER_IP_B,
        source_is_anchor_device=True,
    )

    assert relationship.strength == RELATIONSHIP_UNKNOWN


@pytest.mark.parametrize("event_type", [EVENT_ANOMALY, EVENT_BASELINE])
def test_an_exact_device_key_match_is_strong(event_type: str) -> None:
    """The only join these two sources can support, and it is exact."""
    relationship = classify_device_record(
        anchor=anchor_facts(), event_type=event_type, device_key=SOURCE_DEVICE_KEY
    )

    assert relationship.strength == RELATIONSHIP_STRONG
    assert relationship.basis == BASIS_EXACT_DEVICE_KEY


@pytest.mark.parametrize("event_type", [EVENT_ANOMALY, EVENT_BASELINE])
def test_a_different_device_key_is_unknown_not_contextual(event_type: str) -> None:
    """A different device's anomaly is evidence of no relationship, not weak evidence."""
    relationship = classify_device_record(
        anchor=anchor_facts(),
        event_type=event_type,
        device_key="mac:99:88:77:66:55:44",
    )

    assert relationship.strength == RELATIONSHIP_UNKNOWN
    assert relationship.strength != RELATIONSHIP_CONTEXTUAL
    assert event_type in relationship.basis


@pytest.mark.parametrize("event_type", [EVENT_ANOMALY, EVENT_BASELINE])
def test_a_device_record_with_no_anchor_key_is_unknown(event_type: str) -> None:
    """No recovered identity means no match, however the record is spelled."""
    relationship = classify_device_record(
        anchor=anchor_facts(device_key=None),
        event_type=event_type,
        device_key=SOURCE_DEVICE_KEY,
    )

    assert relationship.strength == RELATIONSHIP_UNKNOWN


def test_the_device_key_comparison_is_exact_rather_than_normalised() -> None:
    """The keys were normalised by M8 when written, so nothing is re-derived here."""
    relationship = classify_device_record(
        anchor=anchor_facts(),
        event_type=EVENT_ANOMALY,
        device_key=SOURCE_DEVICE_KEY.upper(),
    )

    assert relationship.strength == RELATIONSHIP_UNKNOWN


@pytest.mark.parametrize(
    ("strength", "verified"),
    [
        (RELATIONSHIP_DIRECT, True),
        (RELATIONSHIP_STRONG, True),
        (RELATIONSHIP_CONTEXTUAL, False),
        (RELATIONSHIP_UNKNOWN, False),
    ],
)
def test_only_direct_and_strong_are_verified(strength: str, verified: bool) -> None:
    """Truncation keeps verified events; this predicate is what it consults."""
    assert (
        EventRelationship(type="x", basis="y", strength=strength).is_verified is verified
    )


def test_temporal_proximity_alone_never_yields_a_verified_strength() -> None:
    """The M12 engine reached the same conclusion; the sequence is not more credulous."""
    alert_relationship = classify_alert(
        anchor=anchor_facts(correlation_key=None, device_key=None),
        alert_id=2,
        correlation_key=None,
        source_ip=OTHER_IP_A,
        destination_ip=OTHER_IP_B,
        device_key=None,
    )
    connection_relationship = classify_connection(
        anchor=anchor_facts(device_key=None),
        connection_id="41",
        source_ip=OTHER_IP_A,
        destination_ip=OTHER_IP_B,
    )

    assert alert_relationship.is_verified is False
    assert connection_relationship.is_verified is False
