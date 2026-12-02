"""Deterministic comparison tests (M26 section 8).

The comparison is the one part of M26 that claims to measure rather than
explain, so these tests are about the *claims* it makes. Every case below is a
way the diff could be misread if the module were careless:

* a record present earlier and absent now is not proof the activity stopped;
* an unreadable source is not an empty one;
* a truncated evidence set explains its own gaps;
* an incompatible pair is refused rather than diffed into nonsense;
* no numeric confidence is compared, because neither side has a measurement.

The helpers build stored snapshots by hand so each test states only the fact it
is about, and the payloads mirror what the M24 and M25 response builders write.
"""

from __future__ import annotations

import pytest

from app.investigations.analyses import SavedAnalysis
from app.investigations.comparison import (
    IncompatibleComparisonError,
    compare_analyses,
    summarise,
)

EARLIER = "2026-11-30T09:00:00+00:00"
LATER = "2026-12-01T09:00:00+00:00"


def make_sequence(
    *,
    analysis_id: int = 1,
    generated_at: str = EARLIER,
    events: list[tuple[str, str]] | None = None,
    sources: dict[str, str] | None = None,
    truncated: bool = False,
    dropped: list[str] | None = None,
    patterns: list[str] | None = None,
    recommendations: list[str] | None = None,
) -> SavedAnalysis:
    """Build one stored sequence analysis.

    ``events`` is ``(event_id, strength)`` pairs, which is the only part of an
    event the comparison reads.
    """
    event_pairs = events if events is not None else [("alert:7", "direct")]
    source_states = (
        sources if sources is not None else {"connections": "available"}
    )
    return SavedAnalysis(
        investigation_id=1,
        analysis_id=analysis_id,
        analysis_type="sequence",
        alert_id=7,
        model="llama3.2:3b",
        generated_at=generated_at,
        snapshot_version=1,
        created_at=generated_at,
        snapshot_chars=100,
        payload={
            "events": [
                {"event_id": event_id, "relationship": {"strength": strength}}
                for event_id, strength in event_pairs
            ],
            "undated_events": [],
            "sources": [
                {"name": name, "state": state}
                for name, state in source_states.items()
            ],
            "completeness": {
                "events_total": len(event_pairs),
                "events_included": len(event_pairs),
                "events_truncated": truncated,
                "undated_events": 0,
            },
            "dropped_events": dropped or [],
            "analysis": {
                "possible_patterns": patterns or [],
                "recommended_investigation": recommendations or [],
            },
        },
    )


def make_alert(
    *,
    analysis_id: int = 2,
    generated_at: str = EARLIER,
    supplied: list[str] | None = None,
    cited: list[str] | None = None,
    sources: dict[str, str] | None = None,
    truncated: bool = False,
    dropped_sections: list[str] | None = None,
    explanations: list[str] | None = None,
    recommendations: list[str] | None = None,
) -> SavedAnalysis:
    """Build one stored M24 alert analysis.

    ``supplied`` is what the model was *given* and ``cited`` what it *chose to
    mention*; the comparison unions both so neither is mistaken for the other.
    """
    supplied_references = supplied if supplied is not None else ["alert:7"]
    cited_references = cited if cited is not None else []
    states = sources if sources is not None else {"correlation": "available"}
    completeness: dict[str, object] = {
        "record_total": 10,
        "record_included": 10,
        "truncated": truncated,
    }
    for name, state in states.items():
        completeness[f"{name}_state"] = state
    return SavedAnalysis(
        investigation_id=1,
        analysis_id=analysis_id,
        analysis_type="alert",
        alert_id=7,
        model="llama3.2:3b",
        generated_at=generated_at,
        snapshot_version=1,
        created_at=generated_at,
        snapshot_chars=100,
        payload={
            "evidence_supplied": {"references": supplied_references},
            "completeness": completeness,
            "dropped_sections": dropped_sections or [],
            "analysis": {
                "verified_evidence": [
                    {"evidence_reference": reference}
                    for reference in cited_references
                ],
                "possible_explanations": explanations or [],
                "recommended_investigation": recommendations or [],
            },
        },
    )


# ---------------------------------------------------------------------------
# Reference sets
# ---------------------------------------------------------------------------


def test_new_and_missing_references_are_reported_separately() -> None:
    """A reference on one side only is named for the side, not for the world."""
    comparison = compare_analyses(
        1,
        make_sequence(events=[("alert:7", "direct"), ("connection:3", "strong")]),
        make_sequence(
            analysis_id=2,
            generated_at=LATER,
            events=[("alert:7", "direct"), ("anomaly:44", "contextual")],
        ),
    )
    assert comparison.new_references == ("anomaly:44",)
    assert comparison.missing_references == ("connection:3",)


def test_identical_snapshots_report_no_differences() -> None:
    """Two readings of the same evidence produce an empty diff."""
    events = [("alert:7", "direct"), ("connection:3", "strong")]
    comparison = compare_analyses(
        1,
        make_sequence(events=events),
        make_sequence(analysis_id=2, generated_at=LATER, events=events),
    )
    assert comparison.new_references == ()
    assert comparison.missing_references == ()
    assert comparison.changed_relationships == ()
    assert comparison.changed_sources == ()


def test_alert_references_union_supplied_and_cited() -> None:
    """A citation counts even when the supplied list did not name it.

    Both are facts about the analysis - what it was shown and what it said - and
    a comparison that dropped either would under-report the evidence involved.
    """
    snapshot = summarise(make_alert(supplied=["alert:7"], cited=["evidence:9"]))
    assert snapshot.references == frozenset({"alert:7", "evidence:9"})


# ---------------------------------------------------------------------------
# Relationships and sources
# ---------------------------------------------------------------------------


def test_a_changed_relationship_is_reported_with_both_strengths() -> None:
    """A downgraded link is shown as a change, not as a disappearance."""
    comparison = compare_analyses(
        1,
        make_sequence(events=[("connection:3", "strong")]),
        make_sequence(
            analysis_id=2,
            generated_at=LATER,
            events=[("connection:3", "contextual")],
        ),
    )
    assert comparison.changed_relationships == (
        {
            "reference": "connection:3",
            "left_strength": "strong",
            "right_strength": "contextual",
        },
    )


def test_a_source_becoming_unreadable_is_a_limitation_not_a_finding() -> None:
    """A source that could not be read is called out as unreadable."""
    comparison = compare_analyses(
        1,
        make_sequence(sources={"anomalies": "available"}),
        make_sequence(
            analysis_id=2,
            generated_at=LATER,
            sources={"anomalies": "unavailable"},
        ),
    )
    assert comparison.changed_sources == (
        {
            "name": "anomalies",
            "left_state": "available",
            "right_state": "unavailable",
        },
    )
    assert any("could not be read" in note for note in comparison.limitations)


def test_an_empty_source_is_distinguished_from_an_unreadable_one() -> None:
    """``empty`` means read and held nothing, which is a different sentence."""
    comparison = compare_analyses(
        1,
        make_sequence(sources={"baselines": "available"}),
        make_sequence(
            analysis_id=2,
            generated_at=LATER,
            sources={"baselines": "empty"},
        ),
    )
    notes = " ".join(comparison.limitations)
    assert "was read and held nothing" in notes
    assert "could not be read" not in notes


# ---------------------------------------------------------------------------
# Truncation: absence is not inactivity
# ---------------------------------------------------------------------------


def test_a_truncated_later_snapshot_explains_its_own_gaps() -> None:
    """A missing record under truncation is not read as the activity stopping."""
    comparison = compare_analyses(
        1,
        make_sequence(events=[("alert:7", "direct"), ("connection:3", "strong")]),
        make_sequence(
            analysis_id=2,
            generated_at=LATER,
            events=[("alert:7", "direct")],
            truncated=True,
        ),
    )
    assert comparison.missing_references == ("connection:3",)
    notes = " ".join(comparison.limitations)
    assert "truncated evidence set" in notes
    assert "not evidence that the activity stopped" in notes


def test_dropped_events_mark_a_snapshot_as_truncated() -> None:
    """A withheld-event list is itself a truncation marker."""
    snapshot = summarise(
        make_sequence(events=[("alert:7", "direct")], dropped=["connection:3"])
    )
    assert snapshot.truncated is True


def test_dropped_sections_mark_an_alert_snapshot_as_truncated() -> None:
    """An M24 analysis that dropped a section was working from a subset."""
    snapshot = summarise(make_alert(dropped_sections=["packets"]))
    assert snapshot.truncated is True


# ---------------------------------------------------------------------------
# Prose differences
# ---------------------------------------------------------------------------


def test_observations_added_and_removed_are_kept_apart() -> None:
    """The model's prose is diffed as text, in both directions."""
    comparison = compare_analyses(
        1,
        make_sequence(patterns=["Repeated outbound attempts"]),
        make_sequence(
            analysis_id=2,
            generated_at=LATER,
            patterns=["Repeated outbound attempts", "New destination host"],
        ),
    )
    assert comparison.observations_added == ("New destination host",)
    assert comparison.observations_removed == ()


def test_recommendations_are_compared_without_being_endorsed() -> None:
    """A dropped recommendation is reported as text, never as resolved."""
    comparison = compare_analyses(
        1,
        make_sequence(recommendations=["Review the destination host"]),
        make_sequence(analysis_id=2, generated_at=LATER, recommendations=[]),
    )
    assert comparison.recommendations_removed == ("Review the destination host",)


# ---------------------------------------------------------------------------
# Compatibility and honesty
# ---------------------------------------------------------------------------


def test_different_analysis_types_are_refused() -> None:
    """An alert analysis and a sequence analysis cannot be compared."""
    with pytest.raises(IncompatibleComparisonError):
        compare_analyses(1, make_alert(), make_sequence(analysis_id=3))


def test_the_refusal_names_both_types() -> None:
    """The message says what was attempted, so an operator can correct it."""
    with pytest.raises(IncompatibleComparisonError) as raised:
        compare_analyses(1, make_alert(), make_sequence(analysis_id=3))
    message = str(raised.value)
    assert "alert" in message
    assert "sequence" in message


def test_a_comparison_always_states_its_limitations() -> None:
    """Every comparison carries at least the advisory-output caveat."""
    comparison = compare_analyses(
        1, make_sequence(), make_sequence(analysis_id=2, generated_at=LATER)
    )
    assert comparison.limitations
    assert any(
        "does not measure the network" in note for note in comparison.limitations
    )


def test_no_numeric_confidence_is_read_from_either_side() -> None:
    """Confidence is qualitative in both milestones, so nothing is compared."""
    earlier = make_alert(analysis_id=4)
    later = make_alert(analysis_id=5, generated_at=LATER, supplied=["alert:7"])
    # A numeric confidence that neither schema produces. If the comparison ever
    # started reading one, this field would surface as a difference.
    later.payload["analysis"]["confidence"] = 0.91  # type: ignore[index]
    comparison = compare_analyses(1, earlier, later)
    fields = " ".join(str(change.get("field")) for change in comparison.completeness_changes)
    assert "confidence" not in fields


def test_a_snapshot_without_a_known_shape_summarises_empty() -> None:
    """An unreadable or future payload yields an empty snapshot, not a crash."""
    unknown = SavedAnalysis(
        investigation_id=1,
        analysis_id=9,
        analysis_type="something_new",
        alert_id=None,
        model="",
        generated_at=EARLIER,
        snapshot_version=1,
        payload={"value": "unexpected"},
        created_at=EARLIER,
        snapshot_chars=20,
    )
    snapshot = summarise(unknown)
    assert snapshot.references == frozenset()
    assert snapshot.relationships == {}
    assert snapshot.sources == {}
