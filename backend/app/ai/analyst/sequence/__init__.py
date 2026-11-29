"""Intelligent log and sequence analysis (M25).

M24 explains one alert. This package explains the bounded sequence of persisted
records around it, and it exists as a package rather than as more code in
``analyst/`` because the parts have genuinely different jobs:

* :mod:`~app.ai.analyst.sequence.schemas` — the event and evidence shapes, one
  per source type, with the availability vocabulary M24 established.
* :mod:`~app.ai.analyst.sequence.device_identity` — recovering an M8 device key
  from persisted alert evidence, including the three ways it can fail.
* :mod:`~app.ai.analyst.sequence.relationships` — per-source relationship rules.
  Never one IP-matching function for everything.
* :mod:`~app.ai.analyst.sequence.ordering` — naive-UTC normalisation and a total,
  reproducible order.
* :mod:`~app.ai.analyst.sequence.collector` — bounded retrieval from four sources,
  with interval-overlap reads for connections and ``device_key`` joins for the two
  behaviour tables.
* :mod:`~app.ai.analyst.sequence.prompts` — the trusted instruction block, the
  untrusted evidence block, and the structured reply schema.
* :mod:`~app.ai.analyst.sequence.service` — the orchestration, and the citation
  validation that makes a validated reply an *evidence-grounded* one.

**What this package deliberately does not do.** It does not open a second path to
Ollama, does not add a semaphore, and does not change detection, alerting,
correlation or risk. Generation goes through M23's
:class:`~app.ai.service.AiService` and nowhere else, which is what makes the
disabled check, the prompt bound, the single slot and the timeout apply here for
the same structural reason they apply to M23's own test endpoint.
"""

from __future__ import annotations

from app.ai.analyst.sequence.collector import (
    CollectedSequence,
    CollectorConfig,
    SequenceCollector,
    SequenceWindowError,
)
from app.ai.analyst.sequence.device_identity import (
    DeviceIdentity,
    IdentityResolution,
    resolve_identity,
)
from app.ai.analyst.sequence.prompts import (
    SEQUENCE_EVIDENCE_MAX_CHARS,
    SEQUENCE_SYSTEM_PROMPT,
    SEQUENCE_SYSTEM_PROMPT_MAX_CHARS,
    SequenceAnalysis,
)
from app.ai.analyst.sequence.schemas import (
    EVENT_ALERT,
    EVENT_ANOMALY,
    EVENT_BASELINE,
    EVENT_CONNECTION,
    EVENT_TYPES,
    RELATIONSHIP_CONTEXTUAL,
    RELATIONSHIP_DIRECT,
    RELATIONSHIP_STRENGTHS,
    RELATIONSHIP_STRONG,
    RELATIONSHIP_UNKNOWN,
    EventRelationship,
    SequenceCompleteness,
    SequenceEvent,
    SequenceEvidence,
    SequenceWindow,
    SourceAvailability,
)
from app.ai.analyst.sequence.service import (
    InsufficientSequenceError,
    SequenceAnalysisResult,
    SequenceAnalyst,
)

__all__ = [
    "CollectedSequence",
    "CollectorConfig",
    "DeviceIdentity",
    "EVENT_ALERT",
    "EVENT_ANOMALY",
    "EVENT_BASELINE",
    "EVENT_CONNECTION",
    "EVENT_TYPES",
    "EventRelationship",
    "IdentityResolution",
    "InsufficientSequenceError",
    "RELATIONSHIP_CONTEXTUAL",
    "RELATIONSHIP_DIRECT",
    "RELATIONSHIP_STRENGTHS",
    "RELATIONSHIP_STRONG",
    "RELATIONSHIP_UNKNOWN",
    "SEQUENCE_EVIDENCE_MAX_CHARS",
    "SEQUENCE_SYSTEM_PROMPT",
    "SEQUENCE_SYSTEM_PROMPT_MAX_CHARS",
    "SequenceAnalysis",
    "SequenceAnalysisResult",
    "SequenceAnalyst",
    "SequenceCollector",
    "SequenceCompleteness",
    "SequenceEvent",
    "SequenceEvidence",
    "SequenceWindow",
    "SequenceWindowError",
    "SourceAvailability",
    "resolve_identity",
]
