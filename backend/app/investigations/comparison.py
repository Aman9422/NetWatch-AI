"""Deterministic comparison of two saved analyses (M26 §8).

Two saved analyses of one investigation can disagree for reasons that have
nothing to do with the network: an evidence source expired between them, a
budget truncated the later one, or a relationship was reclassified. This module
separates those causes from a genuine change in the records, and it does so
**deterministically** — by comparing the two stored snapshots, with no model
call anywhere in the path.

**Why the comparison is not an AI feature.** M26 §8 permits an AI interpretation
of the differences, but the differences themselves must be facts. A model asked
"what changed?" can invent a change, and a comparison view whose entire purpose
is trustworthiness cannot rest on an invented diff. So record-level differences
are computed here, and the model is not consulted at all.

**The three rules that make it honest.**

1. *Absence is not inactivity.* A reference in the earlier snapshot and not in
   the later one is reported as *not present in the later snapshot*, never as
   "stopped". The two cases are distinguished by the truncation flags, which are
   copied from the snapshots rather than inferred.
2. *An unreadable source is not a negative result.* A source whose state moved
   from ``available`` to ``unavailable`` is reported as unreadable, and that
   transition is called out as a limitation rather than read as "no activity".
3. *Nothing is compared that is not a measurement.* No numeric confidence is
   read from either side. M24 and M25 use qualitative confidence precisely
   because a model's certainty is not a measurement (M26 §8, rule 6).

**What "compatible" means.** Two analyses are comparable when they are the same
analysis type. Two alert analyses, or two sequence analyses. A sequence and an
alert analysis are refused rather than compared field-by-field, because their
payloads do not describe the same thing and a diff between them would be a
fiction dressed as a table.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.investigations.analyses import SavedAnalysis
from app.models.investigation import ANALYSIS_TYPE_ALERT, ANALYSIS_TYPE_SEQUENCE

#: Source states that mean "this source could not be read", as opposed to "this
#: source was read and held nothing". M25 §8 keeps these apart and so does this
#: module: a source moving into one of these states is a limitation, never a
#: finding of inactivity.
UNREADABLE_SOURCE_STATES: frozenset[str] = frozenset(
    {"unavailable", "failed", "not_found", "identity_unavailable"}
)

#: How many strings of any one prose section a comparison will report. The
#: schemas already cap these at eight to ten; the bound here is belt and braces
#: against a hand-written or future-widened snapshot.
MAX_REPORTED_STRINGS = 24


class IncompatibleComparisonError(ValueError):
    """The two analyses cannot be compared honestly (M26 §8).

    Raised for a pair of different analysis types. Refusing is the only correct
    answer: the payloads describe different things, and any field-by-field diff
    between them would be invented rather than measured.
    """


@dataclass(frozen=True)
class AnalysisSnapshot:
    """One stored analysis, reduced to the facts a comparison measures.

    Attributes:
        analysis_id: The row's primary key, so the view can link to both sides.
        analysis_type: ``alert`` or ``sequence``.
        model: The model that produced it.
        generated_at: ISO-8601 UTC when it was produced.
        references: Every record reference the snapshot names — the events it was
            given and, for an alert analysis, the evidence it was supplied.
        relationships: Reference to relationship strength, as the backend
            classified it. Empty for an alert analysis, which classifies none.
        sources: Source name to availability state.
        completeness: The measured coverage block, flattened to comparable
            scalars.
        observations: The model's own observations, as short strings.
        recommendations: The model's recommended investigation steps.
        truncated: True when the snapshot itself records that evidence was
            withheld. This is the flag that stops an absent reference from being
            reported as a change in the world.
    """

    analysis_id: int
    analysis_type: str
    model: str
    generated_at: str
    references: frozenset[str]
    relationships: dict[str, str] = field(default_factory=dict)
    sources: dict[str, str] = field(default_factory=dict)
    completeness: dict[str, object] = field(default_factory=dict)
    observations: tuple[str, ...] = ()
    recommendations: tuple[str, ...] = ()
    truncated: bool = False


@dataclass(frozen=True)
class AnalysisComparison:
    """The measured differences between two saved analyses (M26 §8).

    Attributes:
        investigation_id: Which investigation holds both.
        analysis_type: The shared analysis type.
        left / right: The two sides, earlier first as the caller ordered them.
        new_references: In the later snapshot, not in the earlier one.
        missing_references: In the earlier snapshot, not in the later one. Named
            for what was observed, not for what is claimed to have happened.
        changed_relationships: References whose classification differs.
        changed_sources: Sources whose availability state differs.
        completeness_changes: Coverage fields whose measured value differs.
        observations_added / observations_removed: Prose the model wrote in one
            snapshot and not the other. Text differences only, never a verdict.
        recommendations_added / recommendations_removed: The same for the
            recommended investigation steps.
        limitations: Sentences stating what this comparison cannot conclude.
            Always non-empty: a comparison with no stated limits invites being
            read as a measurement of the network.
    """

    investigation_id: int
    analysis_type: str
    left: AnalysisSnapshot
    right: AnalysisSnapshot
    new_references: tuple[str, ...] = ()
    missing_references: tuple[str, ...] = ()
    changed_relationships: tuple[dict[str, str], ...] = ()
    changed_sources: tuple[dict[str, str], ...] = ()
    completeness_changes: tuple[dict[str, object], ...] = ()
    observations_added: tuple[str, ...] = ()
    observations_removed: tuple[str, ...] = ()
    recommendations_added: tuple[str, ...] = ()
    recommendations_removed: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()


def summarise(saved: SavedAnalysis) -> AnalysisSnapshot:
    """Reduce one stored analysis to the facts a comparison measures.

    Dispatches on the stored analysis type. An unknown type yields an empty
    snapshot rather than raising: a row written by a future milestone should make
    a comparison thinner, not make the investigation unreadable.
    """
    payload = saved.payload if isinstance(saved.payload, dict) else {}
    if saved.analysis_type == ANALYSIS_TYPE_SEQUENCE:
        return _summarise_sequence(saved, payload)
    if saved.analysis_type == ANALYSIS_TYPE_ALERT:
        return _summarise_alert(saved, payload)
    return AnalysisSnapshot(
        analysis_id=saved.analysis_id,
        analysis_type=saved.analysis_type,
        model=saved.model,
        generated_at=saved.generated_at,
        references=frozenset(),
    )


def compare_analyses(
    investigation_id: int, left: SavedAnalysis, right: SavedAnalysis
) -> AnalysisComparison:
    """Return the measured differences between two saved analyses (M26 §8).

    Args:
        investigation_id: The investigation both analyses belong to. Checked by
            the caller, which owns the ownership rule; this function compares and
            does not enforce.
        left: The earlier snapshot, as the caller chose to order them.
        right: The later snapshot.

    Returns:
        The differences, plus the limitations that govern how they may be read.

    Raises:
        IncompatibleComparisonError: If the two analyses are of different types.
    """
    if left.analysis_type != right.analysis_type:
        raise IncompatibleComparisonError(
            f"A {left.analysis_type} analysis and a {right.analysis_type} "
            "analysis describe different things, so they cannot be compared "
            "field by field. Compare two analyses of the same type."
        )

    left_side = summarise(left)
    right_side = summarise(right)

    new_references = tuple(
        sorted(right_side.references - left_side.references)
    )
    missing_references = tuple(
        sorted(left_side.references - right_side.references)
    )

    changed_relationships = tuple(
        {
            "reference": reference,
            "left_strength": left_side.relationships[reference],
            "right_strength": right_side.relationships[reference],
        }
        for reference in sorted(
            set(left_side.relationships) & set(right_side.relationships)
        )
        if left_side.relationships[reference] != right_side.relationships[reference]
    )

    changed_sources = tuple(
        {
            "name": name,
            "left_state": left_side.sources[name],
            "right_state": right_side.sources[name],
        }
        for name in sorted(set(left_side.sources) & set(right_side.sources))
        if left_side.sources[name] != right_side.sources[name]
    )

    completeness_changes = tuple(
        {
            "field": name,
            "left": left_side.completeness[name],
            "right": right_side.completeness[name],
        }
        for name in sorted(
            set(left_side.completeness) & set(right_side.completeness)
        )
        if left_side.completeness[name] != right_side.completeness[name]
    )

    left_observations = set(left_side.observations)
    right_observations = set(right_side.observations)
    left_recommendations = set(left_side.recommendations)
    right_recommendations = set(right_side.recommendations)

    return AnalysisComparison(
        investigation_id=int(investigation_id),
        analysis_type=left.analysis_type,
        left=left_side,
        right=right_side,
        new_references=new_references,
        missing_references=missing_references,
        changed_relationships=changed_relationships,
        changed_sources=changed_sources,
        completeness_changes=completeness_changes,
        observations_added=_bounded(right_observations - left_observations),
        observations_removed=_bounded(left_observations - right_observations),
        recommendations_added=_bounded(
            right_recommendations - left_recommendations
        ),
        recommendations_removed=_bounded(
            left_recommendations - right_recommendations
        ),
        limitations=_limitations(
            left=left_side,
            right=right_side,
            missing_references=missing_references,
            changed_sources=changed_sources,
        ),
    )


# -- per-type reduction ----------------------------------------------------


def _summarise_sequence(
    saved: SavedAnalysis, payload: dict[str, object]
) -> AnalysisSnapshot:
    """Reduce one M25 sequence snapshot.

    ``events`` in the stored payload is the backend's own ordered sequence — the
    exact list the model was given — so its references are the evidence supplied,
    not merely the evidence cited. That is what makes a new reference meaningful.
    """
    events = _dicts(payload.get("events")) + _dicts(payload.get("undated_events"))
    references: set[str] = set()
    relationships: dict[str, str] = {}
    for event in events:
        event_id = _text(event.get("event_id"))
        if not event_id:
            continue
        references.add(event_id)
        strength = _text(_as_dict(event.get("relationship")).get("strength"))
        if strength:
            relationships[event_id] = strength

    sources = {
        _text(source.get("name")): _text(source.get("state"))
        for source in _dicts(payload.get("sources"))
        if _text(source.get("name"))
    }
    completeness = _as_dict(payload.get("completeness"))
    analysis = _as_dict(payload.get("analysis"))
    dropped = _strings(payload.get("dropped_events"))

    return AnalysisSnapshot(
        analysis_id=saved.analysis_id,
        analysis_type=saved.analysis_type,
        model=saved.model,
        generated_at=saved.generated_at,
        references=frozenset(references),
        relationships=relationships,
        sources=sources,
        completeness={
            "events_total": _int(completeness.get("events_total")),
            "events_included": _int(completeness.get("events_included")),
            "events_truncated": bool(completeness.get("events_truncated")),
            "undated_events": _int(completeness.get("undated_events")),
        },
        observations=_bounded(
            set(_strings(analysis.get("possible_patterns")))
            | {
                _text(observation.get("statement"))
                for observation in _dicts(analysis.get("key_observations"))
                if _text(observation.get("statement"))
            }
        ),
        recommendations=_bounded(
            set(_strings(analysis.get("recommended_investigation")))
        ),
        truncated=bool(completeness.get("events_truncated")) or bool(dropped),
    )


def _summarise_alert(
    saved: SavedAnalysis, payload: dict[str, object]
) -> AnalysisSnapshot:
    """Reduce one M24 alert snapshot.

    Two reference sources are unioned deliberately. ``evidence_supplied`` is what
    the model was *given*; ``verified_evidence`` is what it chose to *cite*. A
    comparison about coverage needs the first, and a comparison about claims needs
    the second, so both are measured and neither pretends to be the other.
    """
    supplied = _as_dict(payload.get("evidence_supplied"))
    supplied_references = set(_strings(supplied.get("references")))
    analysis = _as_dict(payload.get("analysis"))
    cited_references = {
        _text(observation.get("evidence_reference"))
        for observation in _dicts(analysis.get("verified_evidence"))
        if _text(observation.get("evidence_reference"))
    }
    completeness = _as_dict(payload.get("completeness"))

    sources = {
        name: _text(completeness.get(f"{name}_state"))
        for name in ("correlation", "baseline", "device", "anomaly", "risk")
        if _text(completeness.get(f"{name}_state"))
    }

    return AnalysisSnapshot(
        analysis_id=saved.analysis_id,
        analysis_type=saved.analysis_type,
        model=saved.model,
        generated_at=saved.generated_at,
        references=frozenset(supplied_references | cited_references),
        relationships={},
        sources=sources,
        completeness={
            "record_total": _int(completeness.get("record_total")),
            "record_included": _int(completeness.get("record_included")),
            "truncated": bool(completeness.get("truncated")),
            "dropped_sections": tuple(_strings(payload.get("dropped_sections"))),
        },
        observations=_bounded(
            set(_strings(analysis.get("possible_explanations")))
        ),
        recommendations=_bounded(
            set(_strings(analysis.get("recommended_investigation")))
        ),
        truncated=bool(completeness.get("truncated"))
        or bool(_strings(payload.get("dropped_sections"))),
    )


# -- limitations -----------------------------------------------------------


def _limitations(
    *,
    left: AnalysisSnapshot,
    right: AnalysisSnapshot,
    missing_references: tuple[str, ...],
    changed_sources: tuple[dict[str, str], ...],
) -> tuple[str, ...]:
    """Return the sentences that govern how this comparison may be read (M26 §8).

    Always non-empty. Each sentence names one specific way the diff could be
    misread, so an operator does not have to already know the retention rules to
    read the table correctly.
    """
    notes: list[str] = []

    if left.truncated:
        notes.append(
            "The earlier analysis was based on a truncated evidence set, so a "
            "record missing from it is not evidence that the record did not "
            "exist at the time."
        )
    if right.truncated:
        notes.append(
            "The later analysis was based on a truncated evidence set, so a "
            "record missing from it is not evidence that the activity stopped."
        )
    if missing_references and right.truncated:
        notes.append(
            "Records present earlier and absent now may simply have been "
            "withheld from the later evidence budget, not removed from the "
            "network."
        )

    unreadable = [
        change
        for change in changed_sources
        if change["right_state"] in UNREADABLE_SOURCE_STATES
        and change["left_state"] not in UNREADABLE_SOURCE_STATES
    ]
    if unreadable:
        names = ", ".join(sorted(change["name"] for change in unreadable))
        notes.append(
            f"These sources could not be read for the later analysis: {names}. "
            "An unreadable source is not a negative result, and nothing about "
            "those records follows from this comparison."
        )

    if any(change["right_state"] == "empty" for change in changed_sources):
        notes.append(
            "A source that now reports 'empty' was read and held nothing. That "
            "is different from an unreadable source, and it may reflect the "
            "source's retention period rather than a change on the network."
        )

    notes.append(
        "Both analyses are advisory model output over bounded evidence. This "
        "comparison measures what they were given and what they said; it does "
        "not measure the network."
    )
    return tuple(notes)


# -- coercion helpers ------------------------------------------------------


def _as_dict(value: object) -> dict[str, object]:
    """Return ``value`` as a mapping, or an empty one when it is not."""
    return value if isinstance(value, dict) else {}


def _dicts(value: object) -> list[dict[str, object]]:
    """Return ``value`` as a list of mappings, skipping anything that is not one."""
    if not isinstance(value, list):
        return []
    return [entry for entry in value if isinstance(entry, dict)]


def _text(value: object) -> str:
    """Return ``value`` as trimmed text, or an empty string."""
    return "" if value is None else str(value).strip()


def _strings(value: object) -> list[str]:
    """Return ``value`` as a list of non-empty trimmed strings."""
    if not isinstance(value, list):
        return []
    return [text for text in (_text(entry) for entry in value) if text]


def _int(value: object) -> int:
    """Return ``value`` as an integer, defaulting to zero."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0


def _bounded(values: set[str]) -> tuple[str, ...]:
    """Return a sorted, size-bounded tuple of distinct strings."""
    return tuple(sorted(values)[:MAX_REPORTED_STRINGS])


__all__ = [
    "AnalysisComparison",
    "AnalysisSnapshot",
    "IncompatibleComparisonError",
    "MAX_REPORTED_STRINGS",
    "UNREADABLE_SOURCE_STATES",
    "compare_analyses",
    "summarise",
]
