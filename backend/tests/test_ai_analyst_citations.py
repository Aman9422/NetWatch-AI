"""Citation validation for the analyst reply (M24).

This is the milestone's central protection, so it gets its own file: the check
that a verified observation cites a record the model was actually given.

**Why the tolerance exists.** A live ``llama3.2:3b`` run returned a complete,
schema-valid analysis whose five citations were ``[alert:1]``, ``[evidence:1]``,
``[evidence:2]`` and two device records. Every one named a record that had been
supplied; the model had copied the square brackets the prompt rendered around
each reference, because the system prompt says to copy a reference exactly. The
prompt now renders references without decoration, and validation strips **one**
enclosing delimiter pair so that presentation alone cannot reject a real
citation.

**What must still fail.** The tolerance is narrow by design, and half of this
file asserts that it stayed narrow. A different record, a reference embedded in
prose, a suffix, an unsupplied id - all still refused. A check that accepted
those would no longer be a check.
"""

from __future__ import annotations

import pytest

from app.ai.analyst.schemas import AlertAnalysis, VerifiedObservation

#: The references a model is treated as having been given.
ALLOWED: frozenset[str] = frozenset(
    {"alert:1", "evidence:1", "evidence:2", "device:mac:AA:BB:CC:DD:EE:FF", "risk:1"}
)


def analysis_citing(*references: str) -> AlertAnalysis:
    """Return a valid analysis whose observations cite ``references``."""
    return AlertAnalysis(
        executive_summary="A port scan was detected from one internal host.",
        observed_activity="37 distinct destination ports were contacted.",
        why_it_was_flagged="The port-scan rule counts distinct ports per source.",
        verified_evidence=[
            VerifiedObservation(
                description=f"A record supports this ({index}).",
                evidence_reference=reference,
                source="alert",
            )
            for index, reference in enumerate(references, start=1)
        ],
        possible_explanations=["A legitimate inventory sweep."],
        unknowns=["Device identity could not be recovered."],
        recommended_investigation=["Review other alerts from this address."],
        assessment_limitations="Advisory assistance, not a verdict.",
        confidence_basis="The alert record is present; correlation is not.",
    )


def test_an_exact_reference_passes() -> None:
    """The ordinary case: the model copied the reference as given."""
    assert analysis_citing("alert:1", "evidence:2").validate_against(ALLOWED) == []


def test_an_analysis_with_no_citations_passes() -> None:
    """Declining to make a claim is valid and cites nothing."""
    assert analysis_citing().validate_against(ALLOWED) == []


@pytest.mark.parametrize("opening,closing", [("[", "]"), ("(", ")"), ('"', '"'), ("`", "`")])
def test_one_wrapping_pair_is_tolerated(opening: str, closing: str) -> None:
    """A reference wrapped by the model is still the same record.

    This is the live defect: the prompt rendered ``[alert:1]`` and the model
    echoed the brackets. The record was real, so only presentation differed.
    """
    citation = f"{opening}alert:1{closing}"

    assert analysis_citing(citation).validate_against(ALLOWED) == []


@pytest.mark.parametrize("citation", [" alert:1", "alert:1 ", "\talert:1\n"])
def test_surrounding_whitespace_is_tolerated(citation: str) -> None:
    """Whitespace is not part of the identifier."""
    assert analysis_citing(citation).validate_against(ALLOWED) == []


@pytest.mark.parametrize("citation", ["alert:1.", "alert:1,", "alert:1;"])
def test_trailing_sentence_punctuation_is_tolerated(citation: str) -> None:
    """A reference ending a sentence picks up its punctuation."""
    assert analysis_citing(citation).validate_against(ALLOWED) == []


def test_a_wrapping_pair_plus_punctuation_is_tolerated() -> None:
    """`[alert:1].` is one pair and a full stop around a real record."""
    assert analysis_citing("[alert:1].").validate_against(ALLOWED) == []


def test_two_levels_of_decoration_are_not_tolerated() -> None:
    """One pair is presentation; two is not.

    ``"[alert:1]".`` is a quoted, bracketed reference. Accepting it would mean
    stripping repeatedly until something matched, which is how a rule that
    recognises presentation turns into one that hunts for a substring - and a
    substring hunt is what a fabricated citation would exploit.
    """
    assert analysis_citing('"[alert:1]".').validate_against(ALLOWED) == [
        '"[alert:1]".'
    ]


# -- and everything the tolerance must still refuse -------------------------


@pytest.mark.parametrize(
    "citation",
    [
        "alert:2",  # A different record.
        "alert:",
        "alert:1:extra",
        "alert:1 extra",  # A suffix with a space.
        "alert:1x",
        "the alert:1",  # Words before it.
        "see alert:1",  # A reference embedded in prose.
        "alert:1 and risk:1",  # Two references in one field.
        "[[alert:1]]",  # Two levels of decoration is not one wrapper.
        "alert:1)",  # Mismatched delimiters.
        "[alert:1",  # Half a pair.
        "ALERT:1",  # Case is significant.
    ],
)
def test_anything_else_is_refused(citation: str) -> None:
    """The tolerance recognises presentation only, never a different claim."""
    assert analysis_citing(citation).validate_against(ALLOWED) == [citation]


def test_a_never_supplied_reference_is_refused_however_decorated() -> None:
    """Decorating a record nobody supplied does not make it supplied."""
    for citation in ("alert:99", "[alert:99]", '"alert:99"', "`alert:99`", "alert:99."):
        assert analysis_citing(citation).validate_against(ALLOWED) == [citation]


def test_the_offenders_are_reported_verbatim() -> None:
    """The caller logs and refuses; it needs the string the model actually wrote."""
    offenders = analysis_citing("alert:1", "alert:99", "[risk:1]").validate_against(
        ALLOWED
    )

    assert offenders == ["alert:99"]


def test_one_bad_citation_rejects_a_reply_with_good_ones() -> None:
    """A reply is accepted or refused whole; there is no partial credit."""
    assert analysis_citing("alert:1", "evidence:1", "alert:404").validate_against(
        ALLOWED
    ) == ["alert:404"]


def test_a_rendered_prompt_reference_can_be_cited_as_is() -> None:
    """The renderer and the validator agree on the citable string.

    A regression test with a reason: the prompt used to render ``- [alert:1]``
    while the validator compared against ``alert:1``, so a model that followed
    the instruction to copy a reference exactly produced a citation the validator
    rejected. This asserts the two sides share one spelling.
    """
    from app.ai.analyst.evidence_schemas import EvidenceItem, EvidenceSection
    from app.ai.analyst.prompts import _render_item

    item = EvidenceItem(
        reference="alert:1",
        source="alert",
        label="Port Scan",
        observed_at="2026-01-01T12:00:00+00:00",
        details={"source_ip": "192.168.1.10"},
    )

    rendered = _render_item(item)

    assert "reference=alert:1" in rendered
    # No decorative brackets around the citable value.
    assert "[alert:1]" not in rendered
    # And the reference it names is what the validator accepts.
    assert "alert:1" in ALLOWED
    assert isinstance(EvidenceSection, type)
