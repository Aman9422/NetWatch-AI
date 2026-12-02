"""Local LLM API (M23.9).

Three surfaces over the M23 service, and each exists for a distinct question:

* ``GET /ai/status`` — is the feature on, is the runtime up, is the model
  installed? Answered as a **state**, always ``200``.
* ``GET /ai/models`` — which models does the runtime actually have? A passthrough
  of its own inventory.
* ``POST /ai/test`` — send a bounded prompt and return what the model said.

**Why status answers ``200`` even when nothing works.** A disabled feature and a
stopped service are both normal conditions of a development machine. Reporting
either as a ``503`` would make the page render an error banner for a situation that
needs a sentence and a switch, and would make "disabled" indistinguishable from
"broken" — the one distinction an operator most needs. The ``state`` field carries
the answer; the status code carries whether the *request* was understood, and it
was (M23.9).

**What these routes cannot do.** There is no field for a model, a host, a timeout,
a context size or a temperature. The request body is a prompt and nothing else, so
"a client cannot choose which model runs or where it is reached" is a property of
the schema rather than a rule someone has to enforce twice (M23.10). Nothing here
reads packets, touches the database, executes model output or writes to a
detection, alert, incident or risk record.

**Every error is sanitised.** :func:`_to_api_error` maps a controlled
:class:`app.ai.exceptions.LlmError` onto the project envelope, and the provider's
own text stays in ``detail`` where only the log can see it — no URL, path, stack
trace or raw provider message reaches a client (M23.10/M13.30).
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends

from app.ai import (
    LLM_DISCLAIMER,
    REASON_BUSY,
    REASON_DISABLED,
    REASON_INVALID_PROMPT,
    REASON_MODEL_MISSING,
    REASON_TIMEOUT,
    STATE_LABELS,
    AiModelListData,
    AiModelView,
    AiService,
    AiStatusData,
    AiTestData,
    AiTestRequest,
    LlmError,
    get_ai_service,
)
from app.ai.analyst.evidence import AlertEvidenceCollector
from app.ai.analyst.sequence.collector import (
    CollectorConfig,
    SequenceCollector,
    SequenceWindowError,
)
from app.ai.analyst.sequence.service import (
    InsufficientSequenceError,
    SequenceAnalyst,
)
from app.ai.analyst.service import AlertAnalyst
from app.api.common import (
    ApiError,
    BadRequestError,
    ConflictError,
    ErrorCode,
    NotFoundError,
    ServiceUnavailableError,
    success_payload,
)
from app.schemas.ai_analyst import AiAnalysisData
from app.schemas.ai_sequence import (
    AiSequenceData,
    SequenceEventView,
    SequenceRelationshipView,
    SequenceSourceView,
    SequenceWindowView,
)

logger = logging.getLogger(__name__)

router = APIRouter()


class SequenceValidationError(ApiError):
    """The sequence could not be built from what the store holds (422).

    ``422`` rather than ``400``: the request was well formed and named a real
    alert, but the *records* cannot support the analysis that was asked for. That
    is the documented status M13.6 assigns to a validation failure, and it keeps
    this distinct from the LLM failures, which are ``503``/``409`` because they
    are about the runtime rather than about the evidence.

    Deliberately *not* routed through :func:`_to_api_error`: adding a
    sequence-construction reason to the LLM reason vocabulary would say the model
    was involved in a decision reached before it was called.
    """

    status_code = 422
    default_code = ErrorCode.INVALID_REQUEST
    default_field = "alert_id"


def get_service() -> AiService:
    """Return the process-wide AI service as a FastAPI dependency (M23.9).

    A thin wrapper rather than passing ``get_ai_service`` itself, so a test can
    override this one dependency and hand a route a known service without patching
    a module global — the pattern M22's ``get_engine`` established.
    """
    return get_ai_service()


def get_analyst(service: AiService = Depends(get_service)) -> AlertAnalyst:
    """Build the M24 analyst over the shared service (M24 section 12).

    Wired here rather than in the analyst package so the analyst never reads
    configuration or constructs a provider itself: it receives a service, which is
    what makes an analysis share the M23 instance's enabled switch, prompt bound,
    single generation slot and timeout. A test overrides this one dependency to
    hand the route a collector pointed at an isolated database.
    """
    from app.alerts.queries import AlertQueries
    from app.correlation import get_correlation_engine
    from app.persistence.session_factory import app_session_factory

    # The *registry* rather than the engine: the registry is the bounded store
    # that answers the per-source and per-conversation incident queries, and
    # ``CorrelationEngine.registry`` is exposed for exactly this reason (M12.26).
    # It is also read-only here - no lookup in this path can open, join or close
    # an incident.
    collector = AlertEvidenceCollector(
        queries=AlertQueries(session_factory=app_session_factory),
        session_factory=app_session_factory,
        correlation=get_correlation_engine().registry,
    )
    return AlertAnalyst(collector=collector, service=service)


def get_sequence_analyst(
    service: AiService = Depends(get_service),
) -> SequenceAnalyst:
    """Build the M25 sequence analyst over the shared service.

    The same construction shape as :func:`get_analyst`, and for the same reason:
    the analyst receives the M23 service rather than building one, so a sequence
    analysis shares the instance's enabled switch, prompt bound, single generation
    slot and timeout by construction instead of by being written carefully.

    The collector's window and retention values come from settings, so an operator
    tunes a sequence's reach with configuration rather than with a query
    parameter — a client cannot widen the window it is analysed over.
    """
    from app.alerts.queries import AlertQueries
    from app.config.settings import settings
    from app.persistence.session_factory import app_session_factory

    collector = SequenceCollector(
        queries=AlertQueries(session_factory=app_session_factory),
        session_factory=app_session_factory,
        config=CollectorConfig(
            anomaly_retention_days=settings.anomaly_retention_days,
            baseline_retention_days=settings.baseline_retention_days,
        ),
    )
    return SequenceAnalyst(collector=collector, service=service)


def _to_api_error(exc: LlmError) -> Exception:
    """Translate a controlled LLM failure into the project's error envelope.

    The status code is chosen from the *reason*, not from the exception class,
    because two failures of one class mean different things to an operator: a
    missing model is a misconfiguration they fix, and an unreachable runtime is a
    service they start. Both are ``503`` — the request cannot be served either way
    — but the code and message differ.

    Args:
        exc: The controlled failure. Its ``detail`` is logged and never returned.

    Returns:
        An :class:`app.api.common.ApiError` subclass instance, ready to raise.
    """
    logger.info("Local LLM request failed: %r — %s", exc, exc.detail or "no detail")

    if exc.reason == REASON_DISABLED:
        return ServiceUnavailableError(
            "Local AI is disabled. Set LLM_ENABLED=true and name an installed "
            "model in LLM_MODEL to use it.",
            code=ErrorCode.SERVICE_UNAVAILABLE,
            field="llm_enabled",
        )
    if exc.reason == REASON_BUSY:
        # 409, matching M22's "a training pass is already running": the request was
        # understood, the resource is occupied, and retrying later is the answer.
        return ConflictError(exc.message, code=ErrorCode.CONFLICT, field="llm")
    if exc.reason == REASON_INVALID_PROMPT:
        # A blank or oversized prompt is the client's mistake: 400 naming the field.
        return BadRequestError(
            exc.message, code=ErrorCode.INVALID_REQUEST, field="prompt"
        )
    if exc.reason == REASON_MODEL_MISSING:
        return ServiceUnavailableError(
            exc.message, code=ErrorCode.SERVICE_UNAVAILABLE, field="llm_model"
        )
    if exc.reason == REASON_TIMEOUT:
        return ServiceUnavailableError(
            exc.message, code=ErrorCode.SERVICE_UNAVAILABLE, field="llm"
        )
    # Any other controlled failure is still the LLM's rather than the API's, so a
    # 503 stays more honest than a 500 that would suggest the request was malformed.
    return ServiceUnavailableError(
        "The local model could not complete this request. Check the runtime and "
        "try again.",
        code=ErrorCode.SERVICE_UNAVAILABLE,
        field="llm",
    )


@router.get("/status", response_model=None)
def get_status(service: AiService = Depends(get_service)) -> dict:
    """Report whether local AI is usable, as one of four states (M23.9).

    Always ``200``. The payload states whether the feature is enabled, which
    provider and model are configured, whether the runtime answered, whether the
    model is installed, and one sentence explaining what to do about it.

    **The probe is short.** The runtime is checked with the configured *health*
    budget — three seconds by default — not the generation budget, because an
    unreachable host hangs rather than refusing and a status check that blocked for
    a minute would be indistinguishable from a broken page.

    **The probe is skipped entirely when disabled.** A feature that is off has not
    asked whether its runtime is up, and the answer would not be shown.
    """
    status = service.status()
    payload = AiStatusData(
        enabled=status.enabled,
        provider=status.provider,
        model=status.model,
        state=status.state,
        state_label=STATE_LABELS.get(status.state, status.state),
        state_description=status.state_description,
        runtime_reachable=status.runtime_reachable,
        model_available=status.model_available,
        runtime_version=status.runtime_version,
        installed_model_count=status.installed_model_count,
        message=status.message,
        health_timeout_seconds=status.health_timeout_seconds,
    )
    logger.info("Local AI status requested: state=%s", status.state)
    return success_payload(
        "Local AI status retrieved", payload.model_dump(mode="json")
    )


@router.get("/models", response_model=None)
def list_models(service: AiService = Depends(get_service)) -> dict:
    """Return the models the runtime actually has installed (M23.8).

    A passthrough of the runtime's inventory: nothing cached, nothing curated,
    nothing invented. If the runtime lists four models, four are returned, and the
    payload marks which of them is the configured one so a page need not compare
    strings itself.

    Raises:
        ServiceUnavailableError: If the feature is disabled, the runtime is
            unreachable, or it answers with something unusable.
    """
    try:
        installed = service.list_models()
    except LlmError as exc:
        raise _to_api_error(exc) from exc

    configured = service.model
    views = [
        AiModelView(
            name=entry.name,
            parameter_size=entry.parameter_size,
            quantization=entry.quantization,
            size_bytes=entry.size_bytes,
            family=entry.family,
        )
        for entry in installed
    ]
    payload = AiModelListData(
        count=len(views),
        configured_model=configured,
        configured_model_installed=any(
            entry.name == configured for entry in installed
        ),
        models=views,
    )
    logger.info("Returning %d installed local model(s) via API", payload.count)
    return success_payload(
        "Installed local models retrieved", payload.model_dump(mode="json")
    )


@router.post("/test", response_model=None)
def test_generation(
    body: AiTestRequest,
    service: AiService = Depends(get_service),
) -> dict:
    """Send a bounded prompt to the configured model (M23.9).

    The body carries a prompt and nothing else: no model, no host, no timeout, no
    options. Those are configuration, which is what stops a caller choosing which
    model runs or where it is reached.

    The reply is **untrusted text**: returned as a string, never executed, never
    parsed as a directive and never written to a detection, alert, incident or risk
    record. The payload says so in its ``disclaimer``.

    Raises:
        ServiceUnavailableError: If the feature is disabled, the runtime or model
            is unavailable, or the generation timed out.
        BadRequestError: If the prompt is blank or longer than the configured
            limit, naming ``prompt``.
        ConflictError: If another generation is already running — refused rather
            than queued, because on this hardware only one runs at a time.
    """
    try:
        generation = service.generate(body.prompt)
    except LlmError as exc:
        raise _to_api_error(exc) from exc

    payload = AiTestData(
        requested_prompt_chars=len(body.prompt),
        response=generation.text,
        model=generation.model or service.model,
        provider=service.provider_name,
        prompt_tokens=generation.prompt_tokens,
        output_tokens=generation.output_tokens,
        duration_ms=generation.total_ms,
        done_reason=generation.done_reason,
    )
    logger.info(
        "Local test generation completed via API: %d output token(s)",
        payload.output_tokens,
    )
    return success_payload(
        "Local model test generation completed", payload.model_dump(mode="json")
    )


@router.post("/alerts/{alert_id}/analyze", response_model=None)
def analyze_alert(
    alert_id: int,
    analyst: AlertAnalyst = Depends(get_analyst),
) -> dict:
    """Explain one stored alert from the evidence this system actually holds (M24).

    The request carries **only** the alert id. There is no field for evidence, a
    model, a host, a prompt or a query, so a client cannot supply its own evidence
    or override what the collector retrieved - the analysis is always grounded in
    the server's own records or it is refused.

    **Evidence is collected before generation and validated after it.** The reply
    is parsed, checked against the response schema and then checked against the
    references actually supplied; a citation to a record nobody provided rejects
    the whole analysis rather than being repaired or shown with a caveat.

    **The completeness block is measured, not asked for.** Record counts,
    truncation and every source's availability state are copied from the
    collector's own set, so the analysis cannot overstate its coverage.

    Raises:
        NotFoundError: If no alert has this id.
        ConflictError: If another generation already holds the only slot.
        ServiceUnavailableError: If local AI is disabled, the runtime or model is
            unavailable, or the generation timed out.
        BadRequestError: If the evidence cannot fit the configured prompt budget.
    """
    try:
        result = analyst.analyze(alert_id)
    except LlmError as exc:
        raise _to_api_error(exc) from exc
    except ValueError as exc:
        # The only ValueError this path raises deliberately is an evidence set
        # that cannot fit the prompt budget. It is a configuration problem, and a
        # 400 naming that budget is more useful than an opaque 500.
        logger.info("Alert analysis refused for alert %s: %s", alert_id, exc)
        raise BadRequestError(
            "The evidence for this alert does not fit the configured prompt "
            "budget. Raise LLM_MAX_PROMPT_CHARS and try again.",
            code=ErrorCode.INVALID_REQUEST,
            field="llm_max_prompt_chars",
        ) from exc

    if result is None:
        raise NotFoundError(
            f"Alert {alert_id} not found",
            code=ErrorCode.NOT_FOUND,
            field="alert_id",
        )

    payload = AiAnalysisData(
        alert_id=result.alert_id,
        # Read from the analysis result rather than stamped here (M26): the exact
        # same instant is what an investigation persists, so the live response and
        # a saved record cannot disagree about when the analysis was produced.
        generated_at=result.generated_at or _utc_now_iso(),
        model=result.model,
        analysis=result.analysis,
        completeness=result.completeness,
        dropped_sections=result.dropped_sections,
        prompt_chars=result.prompt_chars,
        output_tokens=result.output_tokens,
        duration_ms=result.duration_ms,
        done_reason=result.done_reason,
    )
    logger.info(
        "Alert analysis completed for alert %s: %d observation(s), %d output token(s)",
        alert_id,
        len(result.analysis.verified_evidence),
        result.output_tokens,
    )
    return success_payload(
        "Alert analysis completed", payload.model_dump(mode="json")
    )


@router.post("/alerts/{alert_id}/analyze-sequence", response_model=None)
def analyze_sequence(
    alert_id: int,
    analyst: SequenceAnalyst = Depends(get_sequence_analyst),
) -> dict:
    """Explain the bounded sequence of records around one alert (M25).

    The request carries **only** the alert id. There is no field for an event
    list, an evidence payload, a query, a device key, a model or a host, so a
    client cannot supply its own sequence or widen the window it is analysed
    over — the analysis is grounded in the server's own records or refused.

    **The backend owns the timeline.** The events are retrieved, related, ordered
    and bounded before the model is called, and the ``events`` list in this
    payload is that ordered sequence rather than the model's rendering of it. The
    model's own timeline entries are statements *about* those events and every one
    is citation-checked against the set actually supplied.

    **Sequence construction failures are not LLM failures.** A missing anchor
    timestamp or a sequence with no neighbours is a ``422`` naming what was wrong,
    because nothing was generated and the runtime is not implicated. Only a
    generation failure reaches :func:`_to_api_error`.

    Raises:
        NotFoundError: If no alert has this id.
        SequenceValidationError: If the anchor has no usable timestamp, or the
            window holds no record other than the anchor.
        ConflictError: If another generation already holds the only slot.
        ServiceUnavailableError: If local AI is disabled, the runtime or model is
            unavailable, or the generation timed out.
        BadRequestError: If the evidence cannot fit the configured prompt budget.
    """
    try:
        result = analyst.analyze(alert_id)
    except SequenceWindowError as exc:
        logger.info("Sequence refused for alert %s: no usable timestamp", alert_id)
        raise SequenceValidationError(
            str(exc),
            code=ErrorCode.INVALID_REQUEST,
            field="alert_timestamp",
        ) from exc
    except InsufficientSequenceError as exc:
        logger.info("Sequence refused for alert %s: no neighbours", alert_id)
        raise SequenceValidationError(
            str(exc),
            code=ErrorCode.INVALID_REQUEST,
            field="sequence",
        ) from exc
    except LlmError as exc:
        raise _to_api_error(exc) from exc
    except ValueError as exc:
        # The evidence set cannot fit the prompt budget. A configuration problem,
        # so a 400 naming the budget is more useful than an opaque 500.
        logger.info("Sequence evidence refused for alert %s: %s", alert_id, exc)
        raise BadRequestError(
            "The evidence for this sequence does not fit the configured prompt "
            "budget. Raise LLM_MAX_PROMPT_CHARS and try again.",
            code=ErrorCode.INVALID_REQUEST,
            field="llm_max_prompt_chars",
        ) from exc

    if result is None:
        raise NotFoundError(
            f"Alert {alert_id} not found",
            code=ErrorCode.NOT_FOUND,
            field="alert_id",
        )

    evidence = result.evidence
    payload = AiSequenceData(
        alert_id=result.alert_id,
        generated_at=result.generated_at or _utc_now_iso(),
        model=result.model,
        window=SequenceWindowView(
            start=evidence.completeness.window_start,
            end=evidence.completeness.window_end,
            lookback_seconds=evidence.window.lookback_seconds,
            lookforward_seconds=evidence.window.lookforward_seconds,
        ),
        events=[_event_view(event) for event in evidence.ordered_events()],
        undated_events=[_event_view(event) for event in evidence.undated_events],
        sources=[
            SequenceSourceView(
                name=source.name,
                state=source.state,
                note=source.note,
                retention_note=source.retention_note,
            )
            for source in evidence.sources
        ],
        completeness=result.completeness,
        dropped_events=result.dropped_events,
        device_key=evidence.device_key,
        device_basis=evidence.device_basis,
        analysis=result.analysis,
        prompt_chars=result.prompt_chars,
        output_tokens=result.output_tokens,
        duration_ms=result.duration_ms,
        done_reason=result.done_reason,
    )
    logger.info(
        "Sequence analysis completed for alert %s: %d event(s), %d timeline "
        "entr(ies), %d output token(s)",
        alert_id,
        len(payload.events),
        len(result.analysis.timeline),
        result.output_tokens,
    )
    return success_payload(
        "Sequence analysis completed", payload.model_dump(mode="json")
    )


def _event_view(event) -> SequenceEventView:
    """Project one sequence event onto its wire shape.

    The relationship is copied rather than derived, so the strength the page shows
    is the one the backend classified and the one the prompt carried — three
    renderings of a single decision rather than three chances to disagree.
    """
    return SequenceEventView(
        event_id=event.event_id,
        event_type=event.event_type,
        observed_at=event.observed_at,
        end_at=event.end_at,
        relationship=SequenceRelationshipView(
            type=event.relationship.type,
            basis=event.relationship.basis,
            strength=event.relationship.strength,
        ),
        details=dict(event.details),
        undated=event.undated,
    )


def _utc_now_iso() -> str:
    """Return the current UTC instant as ISO-8601, matching the API's convention."""
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


__all__ = ["LLM_DISCLAIMER", "get_analyst", "get_service", "router"]
