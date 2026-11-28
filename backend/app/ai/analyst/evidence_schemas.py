"""The evidence shape and its availability vocabulary (M24).

Everything here describes what NetWatch AI actually holds, not what would be
convenient for a prompt to contain. Three ideas shape the module.

A section per source, each carrying its own state. The alert, its stored records,
the device, the detection rule, correlation, risk, the ML verdict and the
behavioural baseline are each one EvidenceSection. That is what lets the analyst
say "correlation state is unavailable" instead of silently omitting a key, and it
is the whole reason the milestone's evidence contract exists: several of those
sources are not reliably retrievable, and a design that represented them as
optional fields would make "absent" and "could not be looked up" the same value.

States are a closed vocabulary. AVAILABILITY_STATES names every answer a lookup may
give. The distinction that matters most is between empty (we looked, and there was
nothing) and unavailable (we could not look). Collapsing those is how an analyst
ends up writing "no related activity was found" about a source it never read.

Bounded, with the bound disclosed. EvidenceSet carries record_total,
record_included and truncated so the prompt and the page can both state that the
analysis used a subset. A truncated set that reports itself complete is worse than
no analysis at all.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

#: The source was read and returned records.
AVAILABILITY_AVAILABLE = "available"
#: The source was read and genuinely held nothing. A fact about this system.
AVAILABILITY_EMPTY = "empty"
#: The source could not be read in a way that would support a conclusion.
#: Never to be rendered as "nothing was found".
AVAILABILITY_UNAVAILABLE = "unavailable"
#: The source was read and the specific record does not exist.
AVAILABILITY_NOT_FOUND = "not_found"
#: The record may exist, but this alert does not carry enough identity to look it
#: up. Distinct from not_found because only one of them is a statement about the
#: record itself.
AVAILABILITY_IDENTITY_UNAVAILABLE = "identity_unavailable"
#: The lookup raised. A fault, not an answer.
AVAILABILITY_FAILED = "failed"

#: The closed vocabulary, for validation and for the page's rendering switch.
AVAILABILITY_STATES: tuple[str, ...] = (
    AVAILABILITY_AVAILABLE,
    AVAILABILITY_EMPTY,
    AVAILABILITY_UNAVAILABLE,
    AVAILABILITY_NOT_FOUND,
    AVAILABILITY_IDENTITY_UNAVAILABLE,
    AVAILABILITY_FAILED,
)

#: The states that describe a fault rather than a finding about the network. A page
#: renders these separately, because they are not evidence about traffic.
FAULT_STATES: frozenset[str] = frozenset(
    {AVAILABILITY_UNAVAILABLE, AVAILABILITY_FAILED}
)

#: Section names, in the order they are offered to the model. The order doubles as
#: the truncation order: when the payload will not fit its character budget,
#: sections are dropped from the end of this tuple first, so the alert's own facts
#: survive and the least certain context goes first.
SECTION_PRIORITY: tuple[str, ...] = (
    "alert",
    "evidence_records",
    "rule",
    "device",
    "anomaly",
    "correlation",
    "risk",
    "baseline",
)

#: Sections whose loss would leave nothing to analyse. Truncation stops before
#: these and the generation is refused instead, because an analyst asked to explain
#: an alert it was not shown the alert for can only invent one.
REQUIRED_SECTIONS: tuple[str, ...] = ("alert", "evidence_records")


class EvidenceItem(BaseModel):
    """One traceable fact offered to the model.

    Attributes:
        reference: A stable identifier the model must cite, e.g. alert:42,
            evidence:17, rule:port_scan, anomaly:88. These are the only
            identifiers a verified observation may reference. The validator checks
            every citation against the set actually supplied, so a model cannot
            invent one and have it accepted.
        source: Which section this came from, so a citation can be read without
            searching for it.
        label: Short human description, e.g. "Port scan, 43 ports".
        details: The values themselves. Scalars and small nested documents only -
            no packet payload, no credential, no arbitrary record dump.
        observed_at: ISO-8601 UTC observation time, when the source carries one.
            Kept beside details rather than inside it so a citation's time is never
            simply missing because the model omitted it.
    """

    reference: str
    source: str
    label: str = ""
    details: dict[str, object] = Field(default_factory=dict)
    observed_at: str | None = None


class EvidenceSection(BaseModel):
    """One source of evidence and what the lookup found.

    Attributes:
        name: The section name, one of SECTION_PRIORITY.
        state: One of AVAILABILITY_STATES.
        note: One sentence explaining the state in words the model can use. For an
            unavailable source this says why, so the analyst can report the gap
            rather than reason around it.
        records: The items retrieved. Empty for every non-available state.
    """

    name: str
    state: str
    note: str = ""
    records: list[EvidenceItem] = Field(default_factory=list)

    @property
    def is_fault(self) -> bool:
        """Return True when this section records a lookup failure, not a fact."""
        return self.state in FAULT_STATES


class EvidenceSet(BaseModel):
    """Everything retrieved for one alert, bounded and with its bound disclosed.

    This is the object the prompt is built from and the object the reply is
    validated against - one value, so "what the model was told" and "what the model
    may cite" cannot drift apart.

    Attributes:
        alert_id: The alert the analysis concerns.
        sections: The sources, keyed by name. A missing key means the section was
            dropped to fit the character budget, which truncated reports.
        record_total: How many evidence records the alert actually holds, counted
            before any truncation.
        record_included: How many of them reached the model.
        truncated: True when any record or section was withheld. A prompt built
            from a truncated set must say so, because "the evidence does not show
            X" and "the evidence I was shown does not show X" are different claims.
        dropped_sections: Names removed to fit the budget, in drop order.
    """

    alert_id: int
    sections: dict[str, EvidenceSection] = Field(default_factory=dict)
    record_total: int = 0
    record_included: int = 0
    truncated: bool = False
    dropped_sections: list[str] = Field(default_factory=list)

    def references(self) -> frozenset[str]:
        """Return every citation the model is allowed to make.

        The single source of truth for reference validation. Derived from the
        sections that actually reached the model, so a reference to a section that
        truncation removed is rejected rather than accepted.
        """
        return frozenset(
            item.reference
            for section in self.sections.values()
            for item in section.records
        )

    def section(self, name: str) -> EvidenceSection | None:
        """Return one section by name, or None when it was dropped."""
        return self.sections.get(name)

    def state_of(self, name: str) -> str:
        """Return a section's state, or unavailable when it was dropped.

        A dropped section is reported as unavailable rather than as absent, because
        to the model that is exactly what it is: it could not be read.
        """
        section = self.sections.get(name)
        return section.state if section is not None else AVAILABILITY_UNAVAILABLE


__all__ = [
    "AVAILABILITY_AVAILABLE",
    "AVAILABILITY_EMPTY",
    "AVAILABILITY_FAILED",
    "AVAILABILITY_IDENTITY_UNAVAILABLE",
    "AVAILABILITY_NOT_FOUND",
    "AVAILABILITY_STATES",
    "AVAILABILITY_UNAVAILABLE",
    "FAULT_STATES",
    "REQUIRED_SECTIONS",
    "SECTION_PRIORITY",
    "EvidenceItem",
    "EvidenceSection",
    "EvidenceSet",
]
