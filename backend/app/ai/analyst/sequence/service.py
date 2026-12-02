"""Orchestrate one sequence analysis: records in, validated analysis out (M25 §13).

This is the only place M25's parts meet. It owns no retrieval and no classification
of its own — the collector gathers, the relationship rules classify, the ordering
service sorts, the prompt module renders — and it speaks to the model only through
the M23 :class:`~app.ai.service.AiService`. That indirection is what makes a
sequence analysis inherit the disabled check, the prompt bound, the single
generation slot and the generation budget *structurally*, exactly as M24's analyst
does, rather than by being written carefully a second time.

**The order of operations is the design.** Records are collected and ordered.
Truncation is planned before the completeness block is built, so the counts the
model sees describe the sequence it was actually given rather than the one the
database held. The prompt is size-checked before the model is called. The reply is
parsed, schema-validated and then *citation-validated*: every event id in the
timeline, every reference in an observation and every reference in a relationship
claim is checked against the events actually supplied. A reply citing a withheld
or invented event is refused outright rather than repaired.

**A sequence of one is refused.** If only the anchor survived, there is no
sequence, and asking a model to explain a "sequence" it cannot see would produce a
pattern from nothing. That is an insufficient-evidence condition, not a generation
failure.

**What the model never supplies.** The window, the ordering, the coverage counts,
every source's availability and every event's relationship strength are copied
from the server's own values.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

from pydantic import ValidationError

from app.ai.analyst.sequence.collector import (
    CollectedSequence,
    SequenceCollector,
    SequenceWindowError,
)
from app.ai.analyst.sequence.ordering import partition, to_iso
from app.ai.analyst.sequence.prompts import (
    SEQUENCE_EVIDENCE_MAX_CHARS,
    SEQUENCE_SYSTEM_PROMPT,
    SEQUENCE_SYSTEM_PROMPT_MAX_CHARS,
    SequenceAnalysis,
    build_prompt,
    prompt_fits,
)
from app.ai.analyst.sequence.schemas import (
    EVENT_ALERT,
    EVENT_ANOMALY,
    EVENT_BASELINE,
    EVENT_CONNECTION,
    SequenceCompleteness,
    SequenceEvidence,
    SequenceEvent,
    SequenceWindow,
)
from app.ai.exceptions import (
    REASON_INVALID_PROMPT,
    REASON_INVALID_RESPONSE,
    LlmGenerationError,
)
from app.ai.service import AiService

logger = logging.getLogger(__name__)

#: The four collected categories, so a truncated-category list can only name a
#: source that could have contributed.
_CATEGORIES: tuple[str, ...] = (
    EVENT_ALERT,
    EVENT_CONNECTION,
    EVENT_ANOMALY,
    EVENT_BASELINE,
)


class InsufficientSequenceError(ValueError):
    """The sequence holds no neighbour to analyse — not an LLM failure.

    Distinct from :class:`~app.ai.exceptions.LlmGenerationError` because nothing was
    generated and nothing was mistyped: the store genuinely holds one record for
    this window. The route maps it to a controlled ``422`` naming the sources it
    consulted, so the operator learns *which* sources were read rather than being
    told the model failed.
    """


@dataclass(frozen=True)
class SequenceAnalysisResult:
    """One completed, validated sequence analysis.

    Attributes:
        alert_id: The anchor alert.
        evidence: The sequence as it was supplied — this is what the page renders
            its timeline from, so the order on screen is the backend's order and
            not the model's.
        analysis: The validated reply. Its citations have already been checked
            against ``evidence.references()``.
        completeness: What the analysis was and was not shown, measured on the
            server.
        dropped_events: Event ids withheld to fit the evidence budget.
        prompt_chars: Length of the prompt that was sent.
        output_tokens: Tokens the runtime reported emitting.
        duration_ms: Wall time the runtime spent generating.
        done_reason: ``stop`` for a finished reply, ``length`` when the output
            budget cut it off.
        model: The model that produced the reply.
    """

    alert_id: int
    evidence: SequenceEvidence
    analysis: SequenceAnalysis
    completeness: SequenceCompleteness
    dropped_events: list[str] = field(default_factory=list)
    prompt_chars: int = 0
    output_tokens: int = 0
    duration_ms: float = 0.0
    done_reason: str = ""
    model: str = ""
    generated_at: str = ""


class SequenceAnalyst:
    """Turn one alert's surrounding records into a validated analysis (M25).

    Args:
        collector: The sequence collector. Required: an analyst with no sequence
            has nothing to analyse and must not generate.
        service: The M23 AI service, used as the single generation path.
        evidence_max_chars: Ceiling on the rendered evidence block. Defaults to the
            documented sequence budget, which is deliberately not M24's.
    """

    def __init__(
        self,
        *,
        collector: SequenceCollector,
        service: AiService,
        evidence_max_chars: int = SEQUENCE_EVIDENCE_MAX_CHARS,
    ) -> None:
        self._collector = collector
        self._service = service
        self._evidence_max_chars = int(evidence_max_chars)

    def analyze(self, alert_id: int) -> SequenceAnalysisResult | None:
        """Analyse the sequence around ``alert_id``, or ``None`` when it is absent.

        ``None`` is the ``404`` answer and is deliberately distinct from a failed
        analysis: an alert that does not exist is a different fact from one whose
        sequence could not be built.

        Raises:
            SequenceWindowError: If the anchor has no usable timestamp.
            InsufficientSequenceError: If nothing but the anchor was retrieved.
            LlmDisabledError: If local AI is switched off.
            LlmBusyError: If another generation holds the only slot.
            LlmUnavailableError: If the runtime or model is unavailable.
            LlmGenerationError: On a timeout, an oversized prompt, unparseable
                output, a schema violation, or an invalid event reference.
        """
        collected = self._collector.collect(alert_id)
        if collected is None:
            return None

        _check_instruction_budget(self._service)

        # First pass: the untruncated sequence, used to measure what the budget
        # will actually let through.
        provisional = self._build_evidence(collected, alert_id)
        if len(provisional.events) + 1 < 2:
            raise InsufficientSequenceError(_insufficient_message(collected))

        _, planned_drops = build_prompt(
            provisional, max_chars=self._evidence_max_chars
        )

        # Second pass: the same sequence with the drops applied and the coverage
        # block measured against what really remains. Without this the prompt
        # would tell the model "included: 12" while rendering 8.
        evidence = self._apply_drops(provisional, planned_drops, collected)
        prompt, prompt_drops = build_prompt(
            evidence, max_chars=self._evidence_max_chars
        )
        dropped = sorted(set(evidence.dropped_events) | set(prompt_drops))

        generation = self._service.generate(prompt, json_mode=True)
        analysis = _parse_analysis(generation.text)
        _check_citations(analysis, evidence)

        return SequenceAnalysisResult(
            alert_id=alert_id,
            evidence=evidence,
            analysis=analysis,
            completeness=evidence.completeness,
            dropped_events=dropped,
            prompt_chars=len(prompt),
            output_tokens=int(generation.output_tokens),
            duration_ms=float(generation.total_ms),
            done_reason=str(generation.done_reason),
            model=str(generation.model or self._service.model),
            generated_at=_utc_now_iso(),
        )

    # -- evidence assembly -------------------------------------------------

    def _build_evidence(
        self, collected: CollectedSequence, alert_id: int
    ) -> SequenceEvidence:
        """Order the collected events and measure the sequence's coverage."""
        dated, undated = partition(list(collected.events))
        total = len(dated) + len(undated) + 1  # every event plus the anchor

        completeness = SequenceCompleteness(
            window_start=to_iso(collected.window_start) or "",
            window_end=to_iso(collected.window_end) or "",
            events_total=total,
            events_included=total,
            events_truncated=False,
            undated_events=len(undated),
            truncated_categories=[],
            sources={source.name: source.state for source in collected.sources},
        )

        return SequenceEvidence(
            alert_id=alert_id,
            anchor=collected.anchor_event,
            window=self._window_of(collected),
            events=dated,
            undated_events=undated,
            sources=list(collected.sources),
            completeness=completeness,
            dropped_events=[],
            device_key=collected.identity.device_key,
            device_basis=collected.identity.note,
        )

    def _apply_drops(
        self,
        evidence: SequenceEvidence,
        planned: list[str],
        collected: CollectedSequence,
    ) -> SequenceEvidence:
        """Return ``evidence`` with ``planned`` withheld and coverage corrected.

        The categories that lost events are named individually rather than summed
        into one flag, because "we withheld 3 connections" and "we withheld 3
        anomaly evaluations" are different facts about what the analysis did not see.
        """
        drops = set(planned)
        kept_events = [event for event in evidence.events if event.event_id not in drops]
        kept_undated = [
            event for event in evidence.undated_events if event.event_id not in drops
        ]

        lost_by_category: dict[str, int] = {}
        for event in (*evidence.events, *evidence.undated_events):
            if event.event_id in drops:
                lost_by_category[event.event_type] = (
                    lost_by_category.get(event.event_type, 0) + 1
                )
        truncated_categories = [
            category for category in _CATEGORIES if lost_by_category.get(category)
        ]

        included = len(kept_events) + len(kept_undated) + 1
        completeness = evidence.completeness.model_copy(
            update={
                "events_included": included,
                "events_truncated": bool(drops),
                "truncated_categories": truncated_categories,
            }
        )

        return evidence.model_copy(
            update={
                "events": kept_events,
                "undated_events": kept_undated,
                "completeness": completeness,
                "dropped_events": sorted(drops),
            }
        )

    @staticmethod
    def _window_of(collected: CollectedSequence) -> SequenceWindow:
        """Return the bounded window as a value object with both halves measured."""
        anchor_at = collected.anchor_event.occurred_at
        return SequenceWindow(
            start=collected.window_start,
            end=collected.window_end,
            lookback_seconds=(
                (anchor_at - collected.window_start).total_seconds()
                if anchor_at is not None
                else 0.0
            ),
            lookforward_seconds=(
                (collected.window_end - anchor_at).total_seconds()
                if anchor_at is not None
                else 0.0
            ),
        )


def _utc_now_iso() -> str:
    """Return the current UTC instant as ISO-8601 (M26).

    The one place this value is produced for a sequence analysis, so the live
    route and an investigation that saves the result read the same instant —
    and a saved analysis records when it was *generated* rather than when it was
    persisted.
    """
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def _check_instruction_budget(service: AiService) -> None:
    """Refuse to send when the two documented budgets cannot both fit.

    Checked here as well as in the service because the two bounds mean different
    things: the service enforces *its* configured ceiling on whatever it is handed,
    while this confirms the split budget the milestone documents — instructions
    plus evidence — adds up under that ceiling. A configuration where it does not
    is a misconfiguration worth naming rather than a prompt worth truncating
    further.
    """
    if len(SEQUENCE_SYSTEM_PROMPT) > SEQUENCE_SYSTEM_PROMPT_MAX_CHARS:
        raise LlmGenerationError(
            "The sequence analyst instructions exceed their own budget. This is a "
            "configuration error in the application, not a problem with the request.",
            reason=REASON_INVALID_PROMPT,
        )
    if not prompt_fits(service.max_prompt_chars):
        raise LlmGenerationError(
            "The sequence instruction and evidence budgets do not fit the "
            "configured prompt limit. Raise LLM_MAX_PROMPT_CHARS and try again.",
            reason=REASON_INVALID_PROMPT,
        )


def _parse_analysis(text: str) -> SequenceAnalysis:
    """Parse and validate the model's reply.

    A fenced code block is tolerated because models emit one routinely and removing
    the fence changes no claim — it is transport formatting. Nothing else is
    repaired: a missing field, a wrong type or an empty string is a schema
    violation and the reply is refused.

    Raises:
        LlmGenerationError: If the reply is empty, unparseable JSON, not an object,
            or does not satisfy :class:`SequenceAnalysis`.
    """
    raw = (text or "").strip()
    if not raw:
        raise LlmGenerationError(
            "The local model returned an empty response.",
            reason=REASON_INVALID_RESPONSE,
        )

    if raw.startswith("```"):
        raw = _strip_fence(raw)

    try:
        document = json.loads(raw)
    except (TypeError, ValueError) as exc:
        logger.info("Sequence reply was not valid JSON (%d chars)", len(raw))
        raise LlmGenerationError(
            "The local model did not return valid JSON, so the sequence analysis "
            "could not be read. Try again.",
            reason=REASON_INVALID_RESPONSE,
            detail=str(exc),
        ) from exc

    if not isinstance(document, dict):
        raise LlmGenerationError(
            "The local model returned JSON that is not an object, so the sequence "
            "analysis could not be read.",
            reason=REASON_INVALID_RESPONSE,
        )

    try:
        return SequenceAnalysis.model_validate(document)
    except ValidationError as exc:
        logger.info(
            "Sequence reply failed schema validation: %d error(s)",
            exc.error_count(),
        )
        raise LlmGenerationError(
            "The local model's reply did not match the sequence analysis schema. "
            "Try again.",
            reason=REASON_INVALID_RESPONSE,
            detail=str(exc),
        ) from exc


def _strip_fence(raw: str) -> str:
    """Return the body of a fenced code block, without its fence lines."""
    body = raw.split("\n", 1)[1] if "\n" in raw else ""
    if body.rstrip().endswith("```"):
        body = body.rstrip()[: -len("```")]
    return body.strip()


def _check_citations(analysis: SequenceAnalysis, evidence: SequenceEvidence) -> None:
    """Refuse a reply that cites an event the model was not given.

    Every reference is checked — the timeline's event ids, the observations'
    evidence lists and the relationship claims' evidence lists — against
    :meth:`SequenceEvidence.references`, which is derived from the events that
    actually reached the prompt. A reference to a withheld event is rejected just
    as an invented one is, because the model was not shown it either way.

    A timeline entry with no identifier cannot reach this point: the schema
    requires ``event_id`` with a minimum length of one, so it fails validation
    first — which is what stops a free-text timeline from bypassing this check.

    Raises:
        LlmGenerationError: If any citation names an unsupplied event. The
            offending references are logged, never returned: a caller has no use
            for a fabricated identifier, and repeating one invites a client to
            display it as though it were real.
    """
    allowed = evidence.references()
    offenders = [
        reference
        for reference in analysis.cited_references()
        if _canonical(reference, allowed) is None
    ]
    if not offenders:
        return
    logger.info(
        "Rejected sequence reply: %d citation(s) not in the supplied sequence",
        len(offenders),
    )
    raise LlmGenerationError(
        "The local model cited events that were not provided, so the sequence "
        "analysis was rejected rather than shown.",
        reason=REASON_INVALID_RESPONSE,
    )


#: Delimiter pairs a model may wrap a copied reference in, each mapped to the
#: character it closes with. The same narrow tolerance M24 established: a supplied
#: ``alert:1`` coming back as ``[alert:1]`` is presentation, not fabrication.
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

#: The label the evidence block writes in front of a citable identifier. A live
#: run returned ``reference=alert:1`` because the model copied the whole
#: ``key=value`` pair it was shown, so the label is stripped exactly as a wrapper
#: is. It is matched only as this literal prefix — ``the alert:1`` and
#: ``alert:1 extra`` remain refusals, because neither is a label this prompt ever
#: wrote.
_REFERENCE_LABEL = "reference="


def _canonical(citation: str, allowed: frozenset[str]) -> str | None:
    """Return the supplied reference ``citation`` names, or ``None``.

    Deliberately narrow. One enclosing delimiter pair and trailing sentence
    punctuation are stripped; nothing else is. It cannot turn ``alert:2`` into
    ``alert:1``, cannot accept a reference embedded in a sentence, and cannot
    accept a record that was never supplied however it is decorated.
    """
    candidate = citation.strip()
    if candidate in allowed:
        return candidate

    trimmed = candidate.rstrip(_TRAILING)
    if trimmed in allowed:
        return trimmed

    # The evidence block writes ``reference=<id>``; a live model copied the whole
    # pair. Checked directly here as well as inside the wrapper loop below,
    # because the label is not a wrapper: there is no closing delimiter to match.
    for labelled in (_strip_label(candidate), _strip_label(trimmed)):
        if labelled in allowed:
            return labelled
        stripped = labelled.rstrip(_TRAILING)
        if stripped in allowed:
            return stripped

    for form in (candidate, trimmed, _strip_label(candidate), _strip_label(trimmed)):
        for opening, closing in _WRAPPERS:
            if not (form.startswith(opening) and form.endswith(closing)):
                continue
            if len(form) <= len(opening) + len(closing):
                continue
            inner = form[len(opening) : len(form) - len(closing)].strip()
            if inner in allowed:
                return inner
            inner_trimmed = inner.rstrip(_TRAILING)
            if inner_trimmed in allowed:
                return inner_trimmed
            labelled = _strip_label(inner_trimmed)
            if labelled in allowed:
                return labelled
    return None


def _strip_label(citation: str) -> str:
    """Return ``citation`` without its ``reference=`` label, or unchanged.

    One literal prefix and nothing else. A model that returns ``reference=alert:1``
    has identified the right record and prefixed the field name it was shown; that
    is presentation, exactly like the brackets this function already tolerates.
    It is not a search: ``the alert:1`` still yields nothing, so a sentence that
    mentions an identifier is never mistaken for one.
    """
    if citation.startswith(_REFERENCE_LABEL):
        return citation[len(_REFERENCE_LABEL) :].strip()
    return citation


def _insufficient_message(collected: CollectedSequence) -> str:
    """Return a sentence naming which sources were consulted and what they held."""
    states = ", ".join(
        f"{source.name}: {source.state}" for source in collected.sources
    )
    return (
        "This alert has no other record in the investigation window, so there is "
        "no sequence to analyse. Sources consulted — "
        f"{states}. A source reported as 'identity_unavailable' could not be "
        "associated with a device; that is not the same as holding no activity."
    )


__all__ = [
    "InsufficientSequenceError",
    "SequenceAnalyst",
    "SequenceAnalysisResult",
]
