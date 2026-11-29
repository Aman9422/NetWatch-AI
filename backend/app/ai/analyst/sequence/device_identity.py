"""Recover one alert's device identity from persisted evidence (M25 section 4).

**Why this module exists at all.** It would be natural to read
``alerts.source_device_id`` and be done. That column exists on the runtime
``Alert`` model and is always ``None``, because
:meth:`app.alerts.alert.Alert.from_record` never populates it. A sequence built
on those fields would find no device for any alert and silently produce an
anchor-only timeline, which looks like "there was nothing else" rather than "this
code looked in the wrong place".

The identity this system *does* persist is in ``alert_evidence``: M11.15 writes
one ``device`` row per resolved device, and its JSON carries ``device_id`` (the
M8 identity — ``mac:aa:bb:…`` or ``ip:1.2.3.4``), ``role`` and ``ip_address``.

**Why the answer can be "unavailable".** Three of the outcomes here are not
"no device":

* the alert carries no device evidence row at all;
* the row exists but its JSON will not parse, or carries no usable ``device_id``;
* the alert names *two different* device identities and nothing says which is the
  subject.

Only the first is a fact about the alert. The second is a data fault. The third
is genuine ambiguity, and picking the source-role row would be inventing a
decision the record does not support. All three return ``None`` with a basis
string saying which — because a wrong device key does not fail loudly, it
describes a *different* device's anomalies and baseline with full confidence,
which is the worst error this milestone could make.

**What is never done.** An IP address is never promoted to a MAC address, and an
``ip:`` key is never presented as though it were a hardware identity. The M8
identity rules are used exactly as M21 and M22 use them, and the ``identity_kind``
travels with the answer so the prompt and the page can say how strong it is.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from dataclasses import dataclass

logger = logging.getLogger(__name__)

#: The evidence type M11.15 writes for a resolved device.
DEVICE_EVIDENCE_TYPE = "device"

#: Markers for the M8 string identity format. A recovered key always starts with
#: one of these, because that is what M8 writes; anything else is not a key.
MAC_PREFIX = "mac:"
IP_PREFIX = "ip:"

#: Basis strings, so the caller can say *why* identity was or was not recovered.
BASIS_MAC_IDENTITY = "mac_identity_from_alert_evidence"
BASIS_IP_IDENTITY = "ip_identity_from_alert_evidence"
BASIS_NO_DEVICE_EVIDENCE = "no_device_evidence"
BASIS_NO_IDENTITY_IN_EVIDENCE = "no_device_identity_in_evidence"
BASIS_AMBIGUOUS_IDENTITY = "ambiguous_device_identity"


@dataclass(frozen=True)
class DeviceIdentity:
    """One recovered device identity and how strong it is.

    Attributes:
        device_key: The M8 string identity, e.g. ``mac:aa:bb:cc:dd:ee:ff`` or
            ``ip:10.0.0.7``. Exactly as persisted — never rebuilt.
        identity_kind: ``mac`` or ``ip``, derived from the key's own prefix so it
            cannot disagree with the key.
        basis: Which rule recovered it, for the page and the prompt.
        ip_address: The address the evidence row recorded, when it recorded one.
            Kept as a separate fact rather than folded into the key: it is what
            the evidence said, not what the key means.
        roles: The roles the evidence rows described — ``source``,
            ``destination``, or something M11 wrote.
    """

    device_key: str
    identity_kind: str
    basis: str
    ip_address: str | None = None
    roles: tuple[str, ...] = ()

    @property
    def is_mac(self) -> bool:
        """Return True when this is a hardware identity rather than an address."""
        return self.identity_kind == "mac"


@dataclass(frozen=True)
class IdentityResolution:
    """The outcome of looking for a device identity, including failure.

    A resolution always exists; what varies is whether it holds an identity. That
    shape is deliberate: an "unavailable" answer needs a reason, and a tuple of
    ``(None, reason)`` invites a caller to drop the reason and record a bare
    absence — which reads as "this alert had no device" when the truth may be that
    the evidence was unreadable.

    Attributes:
        identity: The recovered identity, or ``None``.
        basis: Why identity was or was not recovered.
        note: One sentence explaining it, safe to show an operator.
    """

    identity: DeviceIdentity | None
    basis: str
    note: str = ""

    @property
    def is_available(self) -> bool:
        """Return True when a usable device key was recovered."""
        return self.identity is not None

    @property
    def device_key(self) -> str | None:
        """Return the recovered key, or ``None``."""
        return None if self.identity is None else self.identity.device_key


def resolve_identity(evidence_rows: Iterable[object]) -> IdentityResolution:
    """Recover one device identity from an alert's evidence rows.

    Args:
        evidence_rows: The alert's ``alert_evidence`` rows. Rows are read
            defensively — this is enrichment, and a malformed row must degrade the
            answer rather than raise into the sequence collector.

    Returns:
        The resolution. ``is_available`` is False for an alert with no device
        evidence, evidence carrying no identity, and evidence naming more than one
        identity.

    **Why more than one identity is refused rather than ranked.** An alert can
    legitimately resolve both ends of a conversation, and M11.15 records both. But
    "which device is the subject" is not a question the evidence answers: a
    port-scan alert's subject is the source, an inbound-flood alert's subject is
    the destination, and guessing from the role name would be inventing the
    detector's intent in the analyst layer. Retrieving the *wrong* device's
    anomalies is worse than retrieving none, so this returns ambiguous and lets
    the analysis say so.
    """
    identities: dict[str, DeviceIdentity] = {}
    roles: list[str] = []
    saw_device_row = False

    for row in evidence_rows:
        if str(getattr(row, "evidence_type", "")) != DEVICE_EVIDENCE_TYPE:
            continue
        saw_device_row = True

        document = _parse_document(getattr(row, "evidence_data", None))
        if document is None:
            continue

        raw_key = document.get("device_id")
        if not isinstance(raw_key, str) or not raw_key.strip():
            continue

        key = raw_key.strip()
        kind = _identity_kind(key)
        if kind is None:
            # A value that is not an M8 key is not promoted into one. Skipping it
            # is the honest answer: the row exists but holds nothing joinable.
            continue

        role = document.get("role")
        if isinstance(role, str) and role.strip():
            roles.append(role.strip())

        address = document.get("ip_address")
        address_text = (
            address.strip()
            if isinstance(address, str) and address.strip()
            else None
        )

        if key not in identities:
            identities[key] = DeviceIdentity(
                device_key=key,
                identity_kind=kind,
                basis=(BASIS_MAC_IDENTITY if kind == "mac" else BASIS_IP_IDENTITY),
                ip_address=address_text,
            )

    if not saw_device_row:
        return IdentityResolution(
            identity=None,
            basis=BASIS_NO_DEVICE_EVIDENCE,
            note=(
                "This alert carries no device evidence row, so no device identity "
                "could be recovered. Anomalies and baseline windows cannot be "
                "associated, and their absence is not evidence that none exist."
            ),
        )

    if not identities:
        return IdentityResolution(
            identity=None,
            basis=BASIS_NO_IDENTITY_IN_EVIDENCE,
            note=(
                "This alert's device evidence carries no usable device identity, "
                "so anomalies and baseline windows cannot be associated by device."
            ),
        )

    if len(identities) > 1:
        return IdentityResolution(
            identity=None,
            basis=BASIS_AMBIGUOUS_IDENTITY,
            note=(
                "This alert's evidence names more than one device identity and "
                "does not establish which is the subject, so behaviour records "
                "were not associated with either. Retrieving the wrong device's "
                "history is worse than retrieving none."
            ),
        )

    only = next(iter(identities.values()))
    return IdentityResolution(
        identity=DeviceIdentity(
            device_key=only.device_key,
            identity_kind=only.identity_kind,
            basis=only.basis,
            ip_address=only.ip_address,
            roles=tuple(roles),
        ),
        basis=only.basis,
        note=(
            "Device identity recovered from this alert's stored device evidence. "
            + (
                "It is a hardware (MAC) identity."
                if only.is_mac
                else "It is an address-derived identity, which is weaker than a "
                "hardware one: the same address may have belonged to another "
                "device earlier."
            )
        ),
    )


def _parse_document(raw: object) -> dict[str, object] | None:
    """Return a stored evidence document, or ``None`` when it will not parse.

    ``None`` is distinct from ``{}`` on purpose: an empty document is a row that
    parsed and carried nothing, while ``None`` is a row that is corrupt. Both end
    in no identity, but only the second is a data fault worth naming.
    """
    if isinstance(raw, dict):
        return dict(raw)
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        logger.debug("A device evidence document could not be parsed", exc_info=True)
        return None
    if isinstance(parsed, dict):
        return parsed
    return None


def _identity_kind(key: str) -> str | None:
    """Return ``mac``, ``ip`` or ``None`` for an M8 identity key.

    The prefix is the only thing consulted. A key is not re-derived from a stored
    address, because doing so would be the exact IP-to-MAC inference M25 section
    4.1 forbids.
    """
    lowered = key.lower()
    if lowered.startswith(MAC_PREFIX):
        return "mac" if len(key) > len(MAC_PREFIX) else None
    if lowered.startswith(IP_PREFIX):
        return "ip" if len(key) > len(IP_PREFIX) else None
    return None


__all__ = [
    "BASIS_AMBIGUOUS_IDENTITY",
    "BASIS_IP_IDENTITY",
    "BASIS_MAC_IDENTITY",
    "BASIS_NO_DEVICE_EVIDENCE",
    "BASIS_NO_IDENTITY_IN_EVIDENCE",
    "DEVICE_EVIDENCE_TYPE",
    "DeviceIdentity",
    "IP_PREFIX",
    "IdentityResolution",
    "MAC_PREFIX",
    "resolve_identity",
]
