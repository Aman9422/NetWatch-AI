"""Orchestrate one alert analysis: evidence in, validated analysis out (M24).

This module is the only place the three collaborators meet. It owns no retrieval
of its own and speaks to the model only through the M23
:class:`~app.ai.service.AiService`, which is what makes an analysis inherit the
disabled check, the prompt bound, the single generation slot and the generation
budget *structurally* rather than by being written carefully.

**The order of operations is the design.** Evidence is collected and bounded
before anything is sent; the prompt is built and size-checked before the model is
called; and the reply is parsed, schema-validated and *citation-validated* before
it is returned. A reply that cites a record nobody supplied is refused outright
rather than repaired, because a verified observation resting on an invented
identifier is precisely the unsupported claim this milestone exists to prevent.

**What the model never supplies.** The completeness view - record counts,
truncation, and every section's availability state - is copied from the server's
own evidence set. The model is asked about the alert, not about its own coverage,
so it cannot overstate what it was shown.

**What this never does.** It does not write to a detection, alert, incident, risk
or baseline record, does not execute model output, and does not retry. Every
failure is a controlled :class:`~app.ai.exceptions.LlmError` with a reason code
the API layer maps to a status, and no raw prompt, response or provider text is
included in one.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field

from pydantic import ValidationError

from app.ai.analyst.evidence import AlertEvidenceCollector
from app.ai.analyst.evidence_schemas import SECTION_PRIORITY, EvidenceSet
from app.ai.analyst.prompts import (
    ANALYST_EVIDENCE_MAX_CHARS,
    ANALYST_SYSTEM_PROMPT,
    build_prompt,
)
from app.ai.analyst.schemas import AlertAnalysis, EvidenceCompletenessView
from app.ai.exceptions import (
    REASON_INVALID_PROMPT,
    REASON_INVALID_RESPONSE,
    LlmGenerationError,
)
from app.ai.service import AiService

logger = logging.getLogger(__name__)

#: States that mean a source could not be read, as opposed to holding nothing.
_UNREADABLE_STATES: frozenset[str] = frozenset(
    {"unavailable", "failed", "identity_unavailable"}
)


@dataclass(frozen=True)
class AnalysisResult:
    """One completed, validated analysis (M24 section 12).

    Attributes:
        alert_id: The alert this analysis concerns.
        analysis: The validated reply. Its ``verified_evidence`` entries have
            already been checked against the references actually supplied.
        completeness: What the analysis was and was not shown, copied from the
            server's evidence set rather than from the model.
        evidence: The evidence set the model was actually given, after
            truncation (M26). **Not the same thing as
            ``analysis.verified_evidence``**: that is what the model *chose to
            cite*, while this is everything it *was shown*. An investigation
            that stored only the citations could not say what the model looked
            at and declined to mention, which is exactly the distinction M26
            requires it to preserve.
        dropped_sections: Sections removed to fit the prompt budget, in drop
            order. Empty when the whole evidence set fitted.
        prompt_chars: Length of the prompt that was sent, for the report.
        output_tokens: Tokens the runtime reported emitting.
        duration_ms: Wall time the runtime spent generating.
        done_reason: ``stop`` for a finished reply, ``length`` when the output
            budget cut it off.
        model: The model that produced the reply.
    """

    alert_id: int
    analysis: AlertAnalysis
    completeness: EvidenceCompletenessView
    evidence: EvidenceSet | None = None
    dropped_sections: list[str] = field(default_factory=list)
    prompt_chars: int = 0
    output_tokens: int = 0
    duration_ms: float = 0.0
    done_reason: str = ""
    model: str = ""
    generated_at: str = ""


class AlertAnalyst:
    """Turn one stored alert into a validated, evidence-cited analysis (M24).

    Args:
        collector: The evidence collector. Required: an analyst with no evidence
            has nothing to analyse and must not generate.
        service: The M23 AI service, used as the single generation path.
        evidence_max_chars: Ceiling on the rendered evidence block. Defaults to
            the documented M24 budget.
    """

    def __init__(
        self,
        *,
        collector: AlertEvidenceCollector,
        service: AiService,
        evidence_max_chars: int = ANALYST_EVIDENCE_MAX_CHARS,
    ) -> None:
        self._collector = collector
        self._service = service
        self._evidence_max_chars = int(evidence_max_chars)

    def analyze(self, alert_id: int) -> AnalysisResult | None:
        """Analyse one alert, or return ``None`` when it does not exist.

        ``None`` is the ``404`` answer and is deliberately distinct from a failed
        analysis: an alert that is absent is a different fact from an alert whose
        analysis could not be produced.

        Raises:
            LlmDisabledError: If local AI is switched off.
            LlmBusyError: If another generation holds the only slot.
            LlmUnavailableError: If the runtime or model is unavailable.
            LlmGenerationError: On a timeout, an oversized prompt, unparseable
                output, a schema violation, or an invalid evidence reference.
        """
        evidence = self._collector.collect(alert_id)
        if evidence is None:
            return None

        _check_instruction_budget(self._service)
        prompt, dropped = build_prompt(
            evidence, max_chars=self._evidence_max_chars
        )

        generation = self._service.generate(prompt, json_mode=True)
        analysis = _parse_analysis(generation.text)
        _check_citations(analysis, evidence)

        return AnalysisResult(
            alert_id=alert_id,
            analysis=analysis,
            completeness=_completeness_of(evidence, dropped),
            evidence=evidence,
            dropped_sections=list(dropped),
            prompt_chars=len(prompt),
            output_tokens=int(generation.output_tokens),
            duration_ms=float(generation.total_ms),
            done_reason=str(generation.done_reason),
            model=str(generation.model or self._service.model),
            generated_at=_utc_now_iso(),
        )


def _utc_now_iso() -> str:
    """Return the current UTC instant as ISO-8601 (M26).

    The one place this value is produced for an analysis. The API route and an
    investigation that saves the result both read it from the result, so neither
    can stamp a different time for the same generation — and a saved analysis
    records when it was *generated* rather than when it happened to be persisted.
    """
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def _check_instruction_budget(service: AiService) -> None:
    """Refuse to send when the instruction block alone cannot fit (M24 section 5).

    Checked here as well as in the service because the two bounds mean different
    things: the service enforces *its* configured ceiling on whatever it is
    handed, while this one confirms the split budget this milestone documents -
    instructions plus evidence - actually adds up under that ceiling. A
    configuration where it does not is a misconfiguration worth naming rather
    than a prompt worth truncating further.
    """
    if len(ANALYST_SYSTEM_PROMPT) > service.max_prompt_chars:
        raise LlmGenerationError(
            "The analyst instructions do not fit the configured prompt limit. "
            "Raise the prompt limit or lower the instruction budget.",
            reason=REASON_INVALID_PROMPT,
        )


def _parse_analysis(text: str) -> AlertAnalysis:
    """Parse and validate the model's reply.

    A fenced code block is tolerated because models emit one routinely and
    removing the fence changes no claim - it is transport formatting. Nothing else
    is repaired: a missing field, a wrong type or an empty string is a schema
    violation and the reply is refused. Filling in a field the model omitted would
    put words in its mouth, and those words would then be shown to an operator as
    an analysis.

    Raises:
        LlmGenerationError: If the reply is empty, unparseable JSON, not an
            object, or does not satisfy :class:`AlertAnalysis`.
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
        logger.info("Analyst reply was not valid JSON (%d chars)", len(raw))
        raise LlmGenerationError(
            "The local model did not return valid JSON, so the analysis could "
            "not be read. Try again.",
            reason=REASON_INVALID_RESPONSE,
            detail=str(exc),
        ) from exc

    if not isinstance(document, dict):
        raise LlmGenerationError(
            "The local model returned JSON that is not an object, so the "
            "analysis could not be read.",
            reason=REASON_INVALID_RESPONSE,
        )

    try:
        return AlertAnalysis.model_validate(document)
    except ValidationError as exc:
        logger.info(
            "Analyst reply failed schema validation: %d error(s)",
            exc.error_count(),
        )
        raise LlmGenerationError(
            "The local model's reply did not match the analyst response schema. "
            "Try again.",
            reason=REASON_INVALID_RESPONSE,
            detail=str(exc),
        ) from exc


def _strip_fence(raw: str) -> str:
    """Return the body of a fenced code block, without its fence lines.

    Only the delimiters are removed, plus a leading language tag. The remaining
    text is still parsed and validated exactly as an unfenced reply would be, so
    this cannot turn an invalid reply into a valid one.
    """
    body = raw.split("\n", 1)[1] if "\n" in raw else ""
    if body.rstrip().endswith("```"):
        body = body.rstrip()[: -len("```")]
    return body.strip()


def _check_citations(analysis: AlertAnalysis, evidence: EvidenceSet) -> None:
    """Refuse a reply that cites a reference the model was not given.

    Raises:
        LlmGenerationError: If any ``verified_evidence`` entry cites a reference
            outside :meth:`EvidenceSet.references`. The offending references are
            logged, never returned: a caller has no use for a fabricated
            identifier, and repeating one in an error invites a client to display
            it as though it were real.
    """
    offenders = analysis.validate_against(evidence.references())
    if not offenders:
        return
    logger.info(
        "Rejected analyst reply: %d citation(s) not in the supplied evidence",
        len(offenders),
    )
    raise LlmGenerationError(
        "The local model cited evidence that was not provided, so the analysis "
        "was rejected rather than shown.",
        reason=REASON_INVALID_RESPONSE,
    )


def _completeness_of(
    evidence: EvidenceSet, dropped: list[str]
) -> EvidenceCompletenessView:
    """Build the coverage view from the server's own evidence set.

    Every value here is measured, not asked for. ``unavailable_sources`` names
    only the sections that could not be *read*, so it never claims a source was
    missing when the truth is that it held nothing - the distinction the whole
    evidence contract exists to preserve.
    """
    unavailable = [
        name
        for name in SECTION_PRIORITY
        if evidence.state_of(name) in _UNREADABLE_STATES
    ]
    return EvidenceCompletenessView(
        record_total=evidence.record_total,
        record_included=evidence.record_included,
        truncated=evidence.truncated or bool(dropped),
        correlation_state=evidence.state_of("correlation"),
        baseline_state=evidence.state_of("baseline"),
        device_state=evidence.state_of("device"),
        anomaly_state=evidence.state_of("anomaly"),
        risk_state=evidence.state_of("risk"),
        unavailable_sources=unavailable,
    )


__all__ = ["AlertAnalyst", "AnalysisResult"]
