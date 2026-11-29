"""Live M25 sequence analysis against the real Ollama runtime (M25 §19.10).

**This is the only test that proves the sequence analyst works end to end** — a
real anchor alert, a real neighbour, a real connection, a real anomaly evaluation,
a real behavioural window, the real collector, the real relationship classifier,
the real ordering service, the real prompt builder, the real model, and the real
citation validator. Everything in ``test_ai_sequence_api``,
``test_ai_sequence_collector`` and ``test_ai_sequence_prompts`` drives fakes or an
isolated provider; none of them says whether a structured sequence reply actually
fits the configured budget or survives citation validation on this hardware.

Skipping is honest here and only here, following ``test_ai_live`` and
``test_ai_analyst_live``: the skip carries the missing prerequisite, so a report
reader knows whether the runtime was absent or the model was. There is no path by
which "Ollama is not running" becomes "the analyst works".

**It asserts the pipeline, not the prose.** A passing run means the reply parsed,
satisfied the schema, cited only supplied records, and reported the availability
states and retention caveats the collector actually measured. It says nothing
about semantic accuracy, attack-detection quality or malicious-activity
classification, and the milestone explicitly forbids claiming otherwise from one
run.
"""

from __future__ import annotations

import os
import time
from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from app.ai.analyst.sequence.collector import CollectorConfig, SequenceCollector
from app.ai.analyst.sequence.prompts import (
    SEQUENCE_EVIDENCE_MAX_CHARS,
    SEQUENCE_SYSTEM_PROMPT,
)
from app.ai.analyst.sequence.service import SequenceAnalyst, _canonical
from app.ai.providers.ollama import OllamaProvider
from app.ai.service import AiService
from app.alerts.queries import AlertQueries
from app.config.settings import settings
from tests.alert_fakes import SOURCE_DEVICE_ID
from tests.sequence_fakes import ANCHOR_AT, seed_alert, seed_alert_at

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


# -- seeding ---------------------------------------------------------------
#
# Every row below is written through the real persistence path or the real model
# table, never through a hand-built shape the collector might not recognise. The
# anchor and its neighbour go through ``AlertService.process_finding``, so the
# ``alert_evidence`` rows device-identity recovery reads are the ones M11.15
# actually writes.


def add_connection(
    session_factory, *, start: datetime, end: datetime | None
) -> int:
    """Insert a real ``connections`` row overlapping the window and return its id."""
    from app.models.connection import NetworkConnection

    session = session_factory()
    try:
        row = NetworkConnection(
            protocol="TCP",
            source_ip="192.168.1.10",
            destination_ip="8.8.8.8",
            source_port=52100,
            destination_port=443,
            start_time=start,
            end_time=end,
            status="active" if end is None else "closed",
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return int(row.id)
    finally:
        session.close()


def add_anomaly(session_factory, *, device_key: str, at: datetime) -> int:
    """Insert a real ``anomaly_evaluations`` row for the recovered device."""
    from app.models.anomaly import AnomalyEvaluation

    session = session_factory()
    try:
        row = AnomalyEvaluation(
            device_key=device_key,
            window_start=at,
            window_seconds=60.0,
            algorithm="isolation_forest",
            model_version=2,
            feature_schema_version=1,
            training_sample_count=140,
            decision_score=-0.37,
            is_anomaly=True,
            status="scored",
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return int(row.id)
    finally:
        session.close()


def add_baseline_window(session_factory, *, device_key: str, at: datetime) -> int:
    """Insert a real ``baseline_windows`` row for the recovered device."""
    from app.models.baseline_observation import BaselineWindow

    session = session_factory()
    try:
        row = BaselineWindow(
            device_key=device_key,
            window_start=at,
            window_seconds=60.0,
            packet_count=940,
            byte_count=118_000,
            tcp_packets=812,
            udp_packets=128,
            icmp_packets=0,
            dns_packets=41,
            unique_peers=37,
            unique_destination_ports=64,
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return int(row.id)
    finally:
        session.close()


def seed_sequence(session_factory) -> int:
    """Persist one anchor with a record in every supported timeline category.

    The neighbour varies its source address, so M11 deduplication does not fold it
    into the anchor — without that the "sequence" would be one alert and the
    analysis would be refused as insufficient evidence. The anomaly and the
    behavioural window are keyed on the *exact* M8 identity recovered from the
    anchor's stored device evidence, which is the only join either table supports.
    """
    anchor = seed_alert(session_factory)
    seed_alert_at(session_factory, offset_seconds=-600)
    add_connection(
        session_factory,
        start=ANCHOR_AT - timedelta(minutes=9),
        end=ANCHOR_AT - timedelta(minutes=4),
    )
    add_anomaly(
        session_factory, device_key=SOURCE_DEVICE_ID, at=ANCHOR_AT - timedelta(minutes=30)
    )
    add_baseline_window(
        session_factory, device_key=SOURCE_DEVICE_ID, at=ANCHOR_AT - timedelta(minutes=45)
    )
    return anchor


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
    collector = SequenceCollector(
        queries=AlertQueries(session_factory=session_factory),
        session_factory=session_factory,
        config=CollectorConfig(
            anomaly_retention_days=settings.anomaly_retention_days,
            baseline_retention_days=settings.baseline_retention_days,
        ),
    )
    try:
        yield collector, SequenceAnalyst(collector=collector, service=service), session_factory
    finally:
        provider.close()
        engine.dispose()


# -- the live run ----------------------------------------------------------


def test_a_real_sequence_is_collected_ordered_and_analysed(analyst) -> None:
    """One real sequence analysis completes, parses, validates and cites only supplied events.

    The measurement is printed rather than asserted on: a duration or token count
    that varies by machine would make this flaky, but leaving it unrecorded is how
    a milestone ends up with a performance claim nobody can check.
    """
    collector, sequence_analyst, session_factory = analyst
    alert_id = seed_sequence(session_factory)

    collected = collector.collect(alert_id)
    assert collected is not None, "the seeded anchor must be retrievable"

    started = time.perf_counter()
    result = sequence_analyst.analyze(alert_id)
    elapsed = time.perf_counter() - started

    assert result is not None, "a real analysis must return a result"
    evidence = result.evidence
    events = evidence.ordered_events()

    print(
        "\n[M25 live] "
        f"model={MODEL} prompt={result.prompt_chars} chars "
        f"(instructions {len(SEQUENCE_SYSTEM_PROMPT)}, "
        f"evidence budget {SEQUENCE_EVIDENCE_MAX_CHARS}) "
        f"ceiling={settings.llm_max_prompt_chars} "
        f"events={len(events)} dropped={len(result.dropped_events)} "
        f"undated={len(evidence.undated_events)} "
        f"sources={ {s.name: s.state for s in evidence.sources} } "
        f"device={evidence.device_key or 'unavailable'} "
        f"output={result.output_tokens} tokens done={result.done_reason} "
        f"elapsed={elapsed:.2f}s"
    )

    # -- retrieval: all four supported categories reached the prompt ---------
    types = {event.event_type for event in events}
    assert "alert" in types, "the anchor and its neighbour must both be present"
    assert "connection" in types, "the overlapping conversation must be retrieved"
    assert "anomaly" in types, "the exact device_key join must retrieve the evaluation"
    assert "baseline" in types, "the exact device_key join must retrieve the window"

    # -- identity: recovered from stored evidence, never invented -----------
    assert evidence.device_key == SOURCE_DEVICE_ID

    # -- ordering: total, deterministic and anchor-inclusive ----------------
    reference_order = [event.event_id for event in events]
    assert reference_order == [event.event_id for event in evidence.ordered_events()]
    stamps = [event.occurred_at for event in events]
    assert all(stamp is not None for stamp in stamps), "every seeded record is dated"
    assert stamps == sorted(stamps), "the backend order is chronological"
    assert evidence.anchor.event_id in reference_order

    # -- relationship provenance travels with every event -------------------
    for event in events:
        assert event.relationship.basis, f"{event.event_id} carries no relationship basis"
        assert event.relationship.strength in {
            "direct",
            "strong",
            "contextual",
            "unknown",
        }
    assert evidence.anchor.relationship.strength == "direct"
    # Anomaly and behavioural records are joined on the device key, so they are
    # strong — never contextual, and never carrying an address they do not store.
    for event in events:
        if event.event_type in {"anomaly", "baseline"}:
            assert event.relationship.strength == "strong"
            assert event.relationship.basis == "exact_device_key_match"
            assert not (
                set(event.details)
                & {"source_ip", "destination_ip", "source_port", "destination_port"}
            )

    # -- completeness: measured on the server, not asked for ----------------
    completeness = result.completeness
    assert completeness.events_total >= len(events)
    assert completeness.events_included <= completeness.events_total
    assert completeness.events_truncated is bool(result.dropped_events)
    assert completeness.sources["anomalies"] == "available"
    assert completeness.sources["baselines"] == "available"

    # -- the reply is structured and every citation resolves ---------------
    assert result.analysis.executive_summary.strip()
    assert result.analysis.assessment_limitations.strip()
    #
    # Checked through the production normalizer rather than by string equality: a
    # live model returns ``reference=alert:1``, copying the whole ``key=value``
    # pair the evidence block prints, and ``_canonical`` is what decides whether
    # that names a supplied record. Asserting equality here would test the
    # prompt's formatting rather than the property the milestone wants — that
    # every citation *resolves* to a record the backend supplied.
    supplied = evidence.references()
    for reference in result.analysis.cited_references():
        assert _canonical(reference, supplied) is not None, (
            f"a live run cited {reference!r}, which resolved to no supplied record"
        )

    # A reply cut off by the budget is reported, not silently presented as whole.
    if result.done_reason == "length":
        print("[M25 live] WARNING: the output budget truncated this analysis")


def test_a_real_analysis_discloses_the_retention_gap_it_cannot_see_past(analyst) -> None:
    """Older-than-retention windows are attributed to retention, not to inactivity.

    The seeded observation instant is fixed in January while retention is measured
    against the wall clock, so the window legitimately reaches past both the 7-day
    behavioural and 30-day anomaly retention periods. The analysis must say so: a
    missing baseline record after its retention period is missing history, and the
    prompt is required to carry that distinction rather than report "nothing was
    found".
    """
    collector, sequence_analyst, session_factory = analyst
    alert_id = seed_sequence(session_factory)

    collected = collector.collect(alert_id)
    assert collected is not None

    notes = {source.name: source.retention_note for source in collected.sources}
    assert notes["baselines"], "a window older than 7 days must carry a retention note"
    assert notes["anomalies"], "a window older than 30 days must carry a retention note"
    assert "not inactivity" in notes["baselines"]

    result = sequence_analyst.analyze(alert_id)
    assert result is not None

    # The caveat reaches the model: the prompt carries it, and the reply is
    # required to explain what it does and does not establish.
    from app.ai.analyst.sequence.prompts import build_evidence_payload

    payload, _ = build_evidence_payload(result.evidence)
    assert "retained for" in payload
    assert result.analysis.assessment_limitations.strip()

    # And every source still reports a state from the closed vocabulary.
    for source in result.evidence.sources:
        assert source.state in {
            "available",
            "empty",
            "not_found",
            "unavailable",
            "identity_unavailable",
            "failed",
        }
