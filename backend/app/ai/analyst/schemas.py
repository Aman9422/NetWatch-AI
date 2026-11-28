"""The analyst reply schema and its citation validation (M24)."""

from __future__ import annotations

from pydantic import BaseModel, Field

STATUS_OK = "ok"
STATUS_INVALID_REFERENCE = "invalid_reference"
MAX_SECTION_CHARS = 2000

MAX_VERIFIED_OBSERVATIONS = 20
MAX_EXPLANATIONS = 8
MAX_UNKNOWNS = 12
MAX_RECOMMENDATIONS = 10

#: Delimiter pairs a model may wrap a copied reference in, each mapped to the
#: character it closes with. Observed live: a supplied ``alert:1`` came back as
#: ``[alert:1]`` because the model copied the punctuation the prompt had rendered
#: around it. Stripping one pair recognises that as presentation.
#:
#: This is deliberately not fuzzy matching. It cannot make ``alert:2`` match
#: ``alert:1``, cannot accept a reference with words around it, and cannot accept
#: a record that was never supplied - which is what the check exists to catch.
_WRAPPERS: tuple[tuple[str, str], ...] = (
    ("<<", ">>"),
    ("[", "]"),
    ("(", ")"),
    ("{", "}"),
    ('"', '"'),
    ("'", "'"),
    ("`", "`"),
    ("<", ">"),
)

#: Trailing punctuation a model may append to a reference ending a sentence.
_TRAILING = ".,;:"


class VerifiedObservation(BaseModel):
    """One factual claim, tied to a record that was actually supplied.

    evidence_reference must appear in the evidence set the model was given. The
    validator checks this; nothing repairs an invented citation.
    """

    description: str = Field(min_length=1, max_length=MAX_SECTION_CHARS)
    evidence_reference: str = Field(min_length=1, max_length=200)
    source: str = Field(default="", max_length=100)
    observed_at: str | None = None


class EvidenceCompletenessView(BaseModel):
    """What the analysis was and was not shown (M24 section 7I).

    Every field is copied from the server's own evidence set rather than taken
    from the model, so the model cannot overstate its own coverage.
    """

    record_total: int = 0
    record_included: int = 0
    truncated: bool = False
    correlation_state: str = "unavailable"
    baseline_state: str = "unavailable"
    device_state: str = "unavailable"
    anomaly_state: str = "unavailable"
    risk_state: str = "unavailable"
    unavailable_sources: list[str] = Field(default_factory=list)


class AlertAnalysis(BaseModel):
    """One validated analyst reply, in the milestone's section order.

    There is deliberately no numeric confidence field: a model's own certainty is
    not a measurement, and printing a percentage would present it as one.
    confidence_basis is qualitative and must be argued from evidence completeness.
    """

    executive_summary: str = Field(min_length=1, max_length=MAX_SECTION_CHARS)
    observed_activity: str = Field(min_length=1, max_length=MAX_SECTION_CHARS)
    why_it_was_flagged: str = Field(min_length=1, max_length=MAX_SECTION_CHARS)
    verified_evidence: list[VerifiedObservation] = Field(
        default_factory=list, max_length=MAX_VERIFIED_OBSERVATIONS
    )
    possible_explanations: list[str] = Field(
        default_factory=list, max_length=MAX_EXPLANATIONS
    )
    unknowns: list[str] = Field(default_factory=list, max_length=MAX_UNKNOWNS)
    recommended_investigation: list[str] = Field(
        default_factory=list, max_length=MAX_RECOMMENDATIONS
    )
    assessment_limitations: str = Field(min_length=1, max_length=MAX_SECTION_CHARS)
    confidence_basis: str = Field(default="", max_length=MAX_SECTION_CHARS)

    def validate_against(self, allowed_references: frozenset[str]) -> list[str]:
        """Return the citations that do not refer to a supplied record.

        An empty list means every citation names a reference the model was
        actually given. A non-empty list is not a warning to log and continue
        past: the caller refuses the whole reply, because a verified observation
        resting on an identifier nobody supplied is exactly the unsupported claim
        this design exists to reject.

        **A wrapping delimiter pair is tolerated, nothing else is.** A live
        ``llama3.2:3b`` run cited ``"[alert:1]"`` for a record actually supplied as
        ``alert:1``: the model had copied the punctuation the prompt rendered
        around it, and the underlying record was real. Rejecting that was
        rejecting presentation, not a fabricated claim, so one enclosing pair is
        stripped before the comparison.

        The tolerance is deliberately narrow, because the check is the milestone's
        whole protection. It cannot turn ``alert:2`` into ``alert:1``; it cannot
        accept a reference embedded in a sentence; it cannot accept a reference
        with anything appended after the closing delimiter; and a record that was
        never supplied stays rejected however it is decorated.

        This checks structure, not truth - it proves the citation names a supplied
        record, not that the sentence beside it is supported by that record.
        """
        return [
            observation.evidence_reference
            for observation in self.verified_evidence
            if _canonical_reference(observation.evidence_reference, allowed_references)
            is None
        ]


def _canonical_reference(
    citation: str, allowed_references: frozenset[str]
) -> str | None:
    """Return the supplied reference ``citation`` names, or ``None``.

    Args:
        citation: The string the model wrote.
        allowed_references: Every reference the model was given.

    Returns:
        The matching supplied reference, or ``None`` when the citation does not
        name one. Only one enclosing delimiter pair (optionally followed by
        sentence punctuation) is stripped, so this recognises presentation
        without loosening what counts as the same record.
    """
    candidate = citation.strip()
    if candidate in allowed_references:
        return candidate

    # `alert:1.` - a reference ending a sentence. Trailing punctuation only.
    trimmed = candidate.rstrip(_TRAILING)
    if trimmed in allowed_references:
        return trimmed

    # `"[alert:1]".` - a wrapping pair *and* sentence punctuation. The punctuation
    # is removed first, so the pair is then the outermost thing and can be seen.
    for form in (candidate, trimmed):
        for opening, closing in _WRAPPERS:
            if not (form.startswith(opening) and form.endswith(closing)):
                continue
            if len(form) <= len(opening) + len(closing):
                continue
            inner = form[len(opening) : len(form) - len(closing)].strip()
            if inner in allowed_references:
                return inner
            inner_trimmed = inner.rstrip(_TRAILING)
            if inner_trimmed in allowed_references:
                return inner_trimmed
    return None


__all__ = [
    "MAX_EXPLANATIONS",
    "MAX_RECOMMENDATIONS",
    "MAX_SECTION_CHARS",
    "MAX_UNKNOWNS",
    "MAX_VERIFIED_OBSERVATIONS",
    "STATUS_INVALID_REFERENCE",
    "STATUS_OK",
    "AlertAnalysis",
    "EvidenceCompletenessView",
    "VerifiedObservation",
]
