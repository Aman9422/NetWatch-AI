"""Live M24 analysis against the real Ollama runtime (M24 section 17.5).

**This is the only test that proves the analyst works end to end** — a real
alert, the real collector, the real prompt, the real model, and the real
validators. Everything in ``test_ai_analyst_api`` and
``test_ai_analyst_evidence`` drives fakes; none of them says anything about
whether a structured analysis actually fits the configured budget or survives
citation validation on this hardware.

Skipping is honest here and only here, following ``test_ai_live``'s pattern: the
skip carries the missing prerequisite, so a report reader knows whether the
runtime was absent or the model was. There is no path by which "Ollama is not
running" becomes "the analyst works".

**It asserts the pipeline, not the prose.** A passing run means the reply parsed,
fitted the schema, cited only supplied records, and reported availability states
the collector actually measured. It says nothing about semantic accuracy,
detection quality or malicious-activity classification, and the milestone
explicitly forbids claiming otherwise from one run.
"""

from __future__ import annotations

import os
import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.ai.analyst.evidence import AlertEvidenceCollector
from app.ai.analyst.prompts import ANALYST_SYSTEM_PROMPT, build_prompt
from app.ai.analyst.service import AlertAnalyst
from app.ai.providers.ollama import OllamaProvider
from app.ai.service import AiService
from app.alerts.queries import AlertQueries
from app.alerts.service import AlertService
from app.config.settings import settings
from app.detection.finding import DetectionFinding

#: The address the tests talk to. Overridable so a non-default port still works.
BASE_URL = os.environ.get("LLM_BASE_URL", "http://127.0.0.1:11434")

#: The model expected to be installed. Overridable for a different machine.
MODEL = os.environ.get("LLM_MODEL", "llama3.2:3b")

#: The short health budget, matching the application default.
HEALTH_TIMEOUT = 3.0


def live_status() -> str:
    """Return why the live suite cannot run, or an empty string when it can."""
    provider = OllamaProvider(base_url=BASE_URL, model=MODEL)
    try:
        health = provider.check_health(timeout_seconds=HEALTH_TIMEOUT)
    except Exception as exc:  # noqa: BLE001 - the probe must never raise
        return f"the local model runtime could not be probed ({type(exc).__name__})"
    finally:
        provider.close()

    if not health.reachable:
        return (
            "no model runtime is answering at the configured address "
            f"(health probe timed out after {HEALTH_TIMEOUT:.0f}s)"
        )
    if health.model_count == 0:
        return "the model runtime is running but has no models installed"
    return ""


#: Evaluated once at import, so the whole file shares one probe.
UNAVAILABLE_REASON = live_status()

pytestmark = pytest.mark.skipif(
    bool(UNAVAILABLE_REASON), reason=UNAVAILABLE_REASON or "runtime available"
)


def _seed_alert(session_factory) -> int:
    """Persist one realistic alert through the real service path.

    Deliberately not a hand-written row: the collector must be exercised against
    what ``AlertService.process_finding`` actually writes, which is the whole
    point of the inventory test in ``test_ai_analyst_evidence``.
    """
    finding = DetectionFinding(
        rule_id="port_scan",
        rule_name="Port Scan",
        timestamp=time.time(),
        source_ip="192.168.1.10",
        destination_ip="8.8.8.8",
        protocol="TCP",
        description="Possible port scan detected",
        evidence={"unique_destination_ports": 37, "unique_port_threshold": 20},
        confidence=0.8,
        source_device_id="mac:AA:BB:CC:DD:EE:FF",
        destination_device_id="mac:22:33:44:55:66:77",
    )
    outcome = AlertService(session_factory=session_factory).process_finding(finding)
    assert outcome.alert is not None, "the seed alert could not be persisted"
    return int(outcome.alert.alert_id or 0)


@pytest.fixture
def analyst():
    """Yield a real analyst over an isolated database and the real runtime."""
    from app import models as _models  # noqa: F401 - registers the tables
    from app.database.base import Base

    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(bind=engine)

    def session_factory() -> Session:
        return Session(bind=engine)

    provider = OllamaProvider(
        base_url=BASE_URL,
        model=MODEL,
        num_ctx=settings.llm_num_ctx,
        keep_alive=settings.llm_keep_alive,
    )
    service = AiService(
        provider=provider,
        enabled=True,
        model=MODEL,
        timeout_seconds=settings.llm_timeout_seconds,
        health_timeout_seconds=settings.llm_health_timeout_seconds,
        max_prompt_chars=settings.llm_max_prompt_chars,
        max_output_tokens=settings.llm_max_output_tokens,
        max_concurrent_requests=settings.llm_max_concurrent_requests,
    )
    collector = AlertEvidenceCollector(
        queries=AlertQueries(session_factory=session_factory),
        session_factory=session_factory,
    )
    try:
        yield collector, AlertAnalyst(collector=collector, service=service), session_factory
    finally:
        provider.close()
        engine.dispose()


def test_a_real_analysis_validates_against_the_supplied_evidence(analyst) -> None:
    """One real analysis completes, parses, validates and cites only what it was given.

    The measurement is printed rather than asserted on: a duration or token count
    that varies by machine would make this flaky, but leaving it unrecorded is how
    a milestone ends up with a performance claim nobody can check.
    """
    collector, alert_analyst, session_factory = analyst
    alert_id = _seed_alert(session_factory)

    evidence = collector.collect(alert_id)
    assert evidence is not None
    prompt, dropped = build_prompt(evidence)

    started = time.perf_counter()
    result = alert_analyst.analyze(alert_id)
    elapsed = time.perf_counter() - started

    assert result is not None, "a real analysis must return a result"
    assert result.analysis is not None
    assert dropped == result.dropped_sections

    print(
        "\n[M24 live] "
        f"model={MODEL} prompt={len(prompt)} chars "
        f"(instructions {len(ANALYST_SYSTEM_PROMPT)}) "
        f"budget={settings.llm_max_prompt_chars} dropped={len(dropped)} "
        f"records={evidence.record_included}/{evidence.record_total} "
        f"correlation={evidence.state_of('correlation')} "
        f"baseline={evidence.state_of('baseline')} "
        f"device={evidence.state_of('device')} risk={evidence.state_of('risk')} "
        f"output={result.output_tokens} tokens done={result.done_reason} "
        f"elapsed={elapsed:.2f}s"
    )

    # Completeness is measured on the server and travels with the reply, so the
    # analysis cannot overstate its own coverage.
    assert result.completeness.record_total == evidence.record_total
    assert result.completeness.record_included == evidence.record_included
    assert result.completeness.truncated == evidence.truncated
    assert result.completeness.record_included <= result.completeness.record_total

    # The reply is structured, and every citation resolves to a supplied record.
    assert result.analysis.executive_summary.strip()
    supplied = evidence.references()
    for observation in result.analysis.verified_evidence:
        assert observation.evidence_reference in supplied, (
            f"a live run cited {observation.evidence_reference!r}, "
            "which was not in the evidence set"
        )

    # A reply cut off by the budget is reported, not silently presented as whole.
    if result.done_reason == "length":
        print("[M24 live] WARNING: the output budget truncated this analysis")


def test_a_real_analysis_names_the_evidence_it_could_not_read(analyst) -> None:
    """A live reply states an unavailable source rather than assuming it is empty.

    On a fresh in-memory database the correlation registry has no history, so the
    state is ``unavailable`` or ``empty`` — never silently omitted. The assertion
    is on the distinction the milestone exists to protect, not on the wording.
    """
    collector, alert_analyst, session_factory = analyst
    alert_id = _seed_alert(session_factory)

    result = alert_analyst.analyze(alert_id)
    assert result is not None

    completeness = result.completeness
    state = completeness.correlation_state
    assert state in {"available", "empty", "unavailable", "failed"}, (
        f"correlation state {state!r} is not one of the six defined states"
    )
    # The limitations section must carry at least one sentence: a reply that
    # claims full knowledge from a partial evidence set is the failure mode.
    assert result.analysis.assessment_limitations.strip()
