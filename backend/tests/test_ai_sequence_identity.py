"""Device identity recovery from persisted alert evidence (M25 §4, §19.2).

The property under test is narrow and load-bearing: an alert's device identity
lives in ``alert_evidence``, not in ``alerts.source_device_id`` (which
``Alert.from_record`` never populates). Every anomaly and baseline join depends on
recovering it correctly, and the worst possible outcome is not "no identity" but
a *wrong* identity — which would describe a different device's history with full
confidence.

So these tests spend most of their assertions on the three failure modes:
missing evidence, unreadable evidence, and evidence naming two different devices.
"""

from __future__ import annotations

import json

import pytest

from app.ai.analyst.sequence.device_identity import (
    BASIS_AMBIGUOUS_IDENTITY,
    BASIS_IP_IDENTITY,
    BASIS_MAC_IDENTITY,
    BASIS_NO_DEVICE_EVIDENCE,
    BASIS_NO_IDENTITY_IN_EVIDENCE,
    DEVICE_EVIDENCE_TYPE,
    resolve_identity,
)


class EvidenceRow:
    """A minimal ``alert_evidence`` row the resolver reads defensively."""

    def __init__(self, document: object, *, evidence_type: str = DEVICE_EVIDENCE_TYPE):
        self.evidence_type = evidence_type
        self.evidence_data = (
            document
            if isinstance(document, (str, dict))
            else json.dumps(document)
        )


def test_a_mac_identity_is_recovered_from_device_evidence() -> None:
    """A ``mac:`` key is recovered verbatim and reported as hardware."""
    resolution = resolve_identity(
        [
            EvidenceRow(
                {
                    "device_id": "mac:AA:BB:CC:DD:EE:FF",
                    "role": "source",
                    "ip_address": "192.168.1.10",
                }
            )
        ]
    )

    assert resolution.is_available
    assert resolution.basis == BASIS_MAC_IDENTITY
    assert resolution.device_key == "mac:AA:BB:CC:DD:EE:FF"
    assert resolution.identity is not None
    assert resolution.identity.is_mac is True
    assert resolution.identity.ip_address == "192.168.1.10"
    assert resolution.identity.roles == ("source",)


def test_an_ip_identity_is_recovered_and_marked_weaker() -> None:
    """An ``ip:`` key is recovered but named as an address, not hardware."""
    resolution = resolve_identity(
        [EvidenceRow({"device_id": "ip:10.0.0.7", "role": "destination"})]
    )

    assert resolution.is_available
    assert resolution.basis == BASIS_IP_IDENTITY
    assert resolution.device_key == "ip:10.0.0.7"
    assert resolution.identity is not None
    assert resolution.identity.is_mac is False
    # The note says the identity is weaker, so neither the page nor the prompt can
    # present an address as a hardware identity.
    assert "weaker" in resolution.note


def test_an_alert_with_no_device_evidence_is_unavailable() -> None:
    """No device row at all is a fact about the alert, not a lookup failure."""
    resolution = resolve_identity([])

    assert not resolution.is_available
    assert resolution.basis == BASIS_NO_DEVICE_EVIDENCE
    # The note must say the absence of behaviour records is unknown, not that the
    # device had none — the distinction the whole milestone rests on.
    assert "not evidence that none exist" in resolution.note


def test_non_device_evidence_rows_are_ignored() -> None:
    """Only ``evidence_type == 'device'`` participates."""
    resolution = resolve_identity(
        [
            EvidenceRow({"device_id": "mac:AA:BB:CC:DD:EE:FF"}, evidence_type="packet"),
            EvidenceRow({"device_id": "mac:11:22:33:44:55:66"}, evidence_type="rule"),
        ]
    )

    assert not resolution.is_available
    assert resolution.basis == BASIS_NO_DEVICE_EVIDENCE


def test_unparseable_evidence_json_is_not_a_device() -> None:
    """A corrupt document degrades the answer rather than raising."""
    resolution = resolve_identity([EvidenceRow("{not json at all")])

    assert not resolution.is_available
    # A row that exists but holds nothing joinable is distinct from no row.
    assert resolution.basis == BASIS_NO_IDENTITY_IN_EVIDENCE


def test_a_device_row_without_an_identity_is_unavailable() -> None:
    """A parsed row carrying no ``device_id`` is not a device."""
    resolution = resolve_identity([EvidenceRow({"role": "source"})])

    assert not resolution.is_available
    assert resolution.basis == BASIS_NO_IDENTITY_IN_EVIDENCE


def test_a_non_m8_value_is_never_promoted_into_a_key() -> None:
    """A bare address is not silently turned into an M8 identity."""
    resolution = resolve_identity([EvidenceRow({"device_id": "192.168.1.10"})])

    assert not resolution.is_available
    assert resolution.basis == BASIS_NO_IDENTITY_IN_EVIDENCE


def test_two_different_identities_are_ambiguous_rather_than_ranked() -> None:
    """An alert naming both ends is refused, not guessed at.

    Retrieving the wrong device's anomalies is worse than retrieving none, so the
    resolver reports ambiguity and lets the analysis say so.
    """
    resolution = resolve_identity(
        [
            EvidenceRow({"device_id": "mac:AA:BB:CC:DD:EE:FF", "role": "source"}),
            EvidenceRow({"device_id": "mac:22:33:44:55:66:77", "role": "destination"}),
        ]
    )

    assert not resolution.is_available
    assert resolution.basis == BASIS_AMBIGUOUS_IDENTITY
    assert "more than one device identity" in resolution.note
    assert "worse than retrieving none" in resolution.note


def test_the_same_identity_from_two_rows_is_not_ambiguous() -> None:
    """Two rows describing one device resolve to that device."""
    resolution = resolve_identity(
        [
            EvidenceRow({"device_id": "mac:AA:BB:CC:DD:EE:FF", "role": "source"}),
            EvidenceRow({"device_id": "mac:AA:BB:CC:DD:EE:FF", "role": "source"}),
        ]
    )

    assert resolution.is_available
    assert resolution.device_key == "mac:AA:BB:CC:DD:EE:FF"
    assert resolution.identity is not None
    assert resolution.identity.roles == ("source", "source")


def test_an_empty_mac_prefix_is_not_an_identity() -> None:
    """``mac:`` with nothing after it is not a usable key."""
    resolution = resolve_identity([EvidenceRow({"device_id": "mac:"})])

    assert not resolution.is_available
    assert resolution.basis == BASIS_NO_IDENTITY_IN_EVIDENCE


@pytest.mark.parametrize(
    "value",
    ["mac:", "ip:", "   ", "", "MAC:", "ip"],
)
def test_prefix_variants_that_carry_no_value_are_refused(value: str) -> None:
    """A prefix alone never becomes an identity, whatever its case."""
    resolution = resolve_identity([EvidenceRow({"device_id": value})])
    assert not resolution.is_available


def test_an_ip_identity_keeps_its_prefix_case_insensitively() -> None:
    """The marker is matched case-insensitively but the key is preserved."""
    resolution = resolve_identity([EvidenceRow({"device_id": "IP:10.0.0.7"})])

    assert resolution.is_available
    # The persisted key is returned exactly as stored; only the classification
    # consults the prefix case-insensitively.
    assert resolution.device_key == "IP:10.0.0.7"
    assert resolution.identity is not None
    assert resolution.identity.identity_kind == "ip"
