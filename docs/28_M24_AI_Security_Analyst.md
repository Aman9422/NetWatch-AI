# M24 — AI Security Analyst

**Project:** NetWatch AI  
**Version:** v0.0.24  
**Previous milestone:** M23 — Local LLM Integration  
**Next milestones:** M25 — Intelligent Log and Sequence Analysis; M26 — AI Investigation Dashboard

---

## 1. Objective and the principle that shapes it

M24 adds an operator-triggered, evidence-grounded security analyst on top of the
M23 Ollama integration. It answers six questions about **one selected alert**:

1. What activity triggered this alert?
2. Which detection rule or mechanism identified it?
3. What verified evidence supports it?
4. What are the plausible explanations?
5. What information is unavailable or incomplete?
6. What should the operator investigate next?

**The core principle:**

> The monitoring system provides the evidence. The AI explains the evidence. The
> AI never invents, alters, or independently establishes a security fact.

Everything below follows from that. The analyst is an advisory layer only. It
creates no detection, changes no severity or status, modifies no correlation
result or risk score, touches no baseline, and performs no remediation.

---

## 2. What was inspected before writing code

Each proposed evidence field was traced from storage to retrieval to availability
semantics. Four assumptions did **not** survive inspection, and each changed the
design:

| Assumption | What the code actually does | Consequence |
|---|---|---|
| `Alert.source_device_id` is readable from a stored alert | `Alert.from_record()` never populates it | Device identity must be recovered from `alert_evidence` rows |
| Correlation history is queryable | There is no `incidents` table; `IncidentRegistry` is in-memory, capped at 1024, retained 3600 s, lost on restart | Correlation is best-effort and volatile, and must be reported as such |
| The risk score is on the alert | `Alert`/`AlertView` expose no `risk_score`; `IncidentRiskWriter` writes the row column | Read the persisted column directly; band derived from existing logic |
| The seven-term risk breakdown is recoverable | It is never persisted | The analyst may cite the score, never its contributions |

The anomaly linkage needed an additive index: `anomaly_evaluations.alert_id` was a
plain unindexed integer.

---

## 3. Evidence inventory matrix

The matrix the milestone required, filled in from the implementation:

| Evidence type | Source | Availability semantics |
|---|---|---|
| Alert details | Persisted `alerts` row via `AlertQueries` | **Required** — absent alert is `404`, not an analysis |
| Device identity | `alert_evidence` rows with `evidence_type='device'` | `available` / `empty` |
| Detection rule | `detection_rules` row by `rule_key` | `available` / `not_found` / `failed` |
| Correlation | In-memory `IncidentRegistry` | `available` / `empty` / `unavailable` / `failed` |
| Risk score + band | Persisted `alerts.risk_score` | `available` / `unavailable` |
| Risk contribution breakdown | **Not persisted** | Always `unavailable`, stated explicitly |
| ML anomaly | `anomaly_evaluations` by indexed `alert_id` | `available` / `empty` / `unavailable` |
| Behavioural baseline | M21 profile by device key | `available` / `not_found` / `identity_unavailable` |
| Attached evidence records | `alert_evidence`, deterministic type+id order | `available` / `empty` |

### The availability vocabulary

Six states, and the distinction between them is the milestone's whole point:

| State | Meaning | Supports "no activity exists"? |
|---|---|---|
| `available` | Read, records found | No claim either way |
| `empty` | Read, nothing found | **Yes** — a fact about the system |
| `not_found` | Looked up, no such record | Yes for that specific record |
| `unavailable` | Could not read | **No** |
| `failed` | Retrieval raised | **No** |
| `identity_unavailable` | The key needed to look up is unknown | **No** |

`empty` and `unavailable` are never conflated. A source that could not be read
never becomes "nothing was found".

---

## 4. Prompt construction

`app/ai/analyst/prompts.py` builds two texts whose boundary is the design:

- **Trusted instructions** — a constant in the file, never assembled from data,
  bounded by `ANALYST_SYSTEM_PROMPT_MAX_CHARS = 2500` (currently 2279 chars).
- **Untrusted evidence** — everything from network observations, wrapped in
  `<<<BEGIN_UNTRUSTED_EVIDENCE>>>` / `<<<END_UNTRUSTED_EVIDENCE>>>`, bounded by
  `ANALYST_EVIDENCE_MAX_CHARS = 5000`.

Sections are emitted in `SECTION_PRIORITY` order (alert first). When the block
would exceed the budget, the least load-bearing sections are dropped first, the
drop is **reported in the payload the model sees**, and `dropped_sections` is
returned to the caller for disclosure. If the required sections alone cannot fit,
`build_prompt` raises and the route answers `400` naming `llm_max_prompt_chars` —
it never sends a hollow prompt.

### A defect this milestone found in its own prompt

The first live run failed citation validation with five citations to records that
**had in fact been supplied**. The prompt rendered each reference as
`- [alert:1] ...` while the instruction said to copy a reference *exactly* and the
validator compared against `alert:1`. `llama3.2:3b` did exactly what it was told
and copied the brackets.

Two fixes, both kept:

1. **The render no longer decorates.** Each line now reads
   `- reference=alert:1 source=alert ...`, so the citable string is unambiguous.
2. **Validation tolerates one enclosing delimiter pair**, and nothing else. A
   citation wrapped once (`[alert:1]`, `"alert:1"`, `` `alert:1` ``), or followed
   by sentence punctuation, resolves to the supplied record.

The tolerance is deliberately narrow and is tested in both directions
(`test_ai_analyst_citations.py`): `alert:2`, `see alert:1`, `[[alert:1]]`,
`alert:1)`, `[alert:1` and `ALERT:1` are all still refused.

---

## 5. Structured response and validation

`app/ai/analyst/schemas.py` defines `AlertAnalysis` — the nine required sections
(executive summary, observed activity, why it was flagged, verified evidence,
possible explanations, unknowns, recommended investigation, assessment
limitations, confidence basis).

- **No numeric confidence field exists.** A model's certainty is not a
  measurement; `confidence_basis` is qualitative and argued from evidence.
- Every section is length-bounded, so an oversized reply is a schema violation.
- `verified_evidence` entries carry a reference that must resolve to a supplied
  record.

`app/ai/analyst/service.py` runs the order that is the design:

```
collect evidence → check instruction budget → build bounded prompt
→ generate (json_mode=True) → strip fence → parse JSON
→ validate schema → validate every citation → return AnalysisResult
```

**A citation to an unsupplied record rejects the whole analysis.** Nothing is
repaired, softened with a caveat, or shown. The offending identifiers are logged
and never returned, because a client has no use for a fabricated id.

The completeness block is **measured, never asked for**: record counts,
truncation and each source's state are copied from the collector's own set, so
the model cannot overstate its coverage even if it tries.

---

## 6. JSON mode (additive M23 change)

`GenerationOptions` gained `json_mode: bool = False`. `OllamaProvider` sends
`"format": "json"` only when it is true; with the default the payload is
byte-identical to M23's, so `/api/v1/ai/test` and every M23 test are unchanged.

Only the analyst asks for JSON mode. `AiService.generate(prompt, *, json_mode=False)`
forwards the flag into `GenerationOptions`, so the analyst inherits the disabled
check, the prompt bound, the single generation slot and the timeout
**structurally** rather than by convention. There is no second code path.

**JSON mode guarantees neither truth nor valid references.** It constrains the
*format* of the reply. Schema validation and citation validation remain
mandatory and are what actually protect the output — as §4 shows, a model can
produce well-formed JSON and still need correction at the prompt level.

---

## 7. Configuration changes

| Setting | Before | After | Why |
|---|---|---|---|
| `llm_max_output_tokens` | 512 | **1024** | Nine sections plus observations do not fit 512. At 512 the analyst was configured to be cut off mid-JSON. |
| `llm_max_prompt_chars` | 4000 | **8000** | Instructions (≤2500) + evidence (≤5000) + framing only fit at the ceiling. |
| `MAX_LLM_OUTPUT_TOKENS` | 2048 | 2048 | Hard ceiling kept. |
| `MAX_LLM_PROMPT_CHARS` | 8000 | 8000 | Hard ceiling kept. |
| `llm_num_ctx` | 4096 | 4096 | No measurement justified a change. |

New constants in `settings.py`:

```python
ANALYST_SYSTEM_PROMPT_MAX_CHARS = 2500
ANALYST_EVIDENCE_MAX_CHARS = 5000
```

Both are enforced in `service.py` before generation, not merely documented.

Because the prompt ceiling and the schema fence now coincide, the M18.11
security test no longer sends 8001 characters (the schema refuses it first with
`422`); it lowers the configured limit so it exercises the service's own check.

---

## 8. API

The route stays in `app/api/v1/ai.py` — the analyst is an AI surface, not an
alert surface, and moving it into the alerts router would suggest an alert can be
modified by being explained.

```http
POST /api/v1/ai/alerts/{alert_id}/analyze
```

**The request has no body.** There is no field for evidence, a model name, a host,
a prompt, a timeout or a query. A body is accepted by the framework and ignored —
asserted by a test that sends a fabricated citation in the body and gets the same
reply as one that sends nothing. That is what makes "the frontend provides only
the alert id" a property of the schema rather than an instruction.

| Field | Meaning |
|---|---|
| `alert_id` | The alert analysed |
| `status` | `ok` for a validated analysis; a failed analysis is an error response, so this never reports a half-finished analysis as success |
| `generated_at` | ISO-8601 UTC |
| `model` | The model that produced it |
| `analysis` | The nine validated sections |
| `completeness` | Measured evidence coverage |
| `dropped_sections` | Sections removed to fit the budget, in drop order |
| `prompt_chars` | Prompt size, so the budget is visible rather than guessed |
| `output_tokens`, `duration_ms`, `done_reason` | What the runtime reported |
| `disclaimer` | Constant statement of what this output is and is not |

No numeric confidence appears anywhere in the payload.

| Situation | HTTP |
|---|---|
| Valid analysis | `200` |
| Alert not found | `404` |
| Invalid alert id | `422` (existing validation) |
| Local AI disabled | `503` |
| Ollama unreachable | `503` |
| Model missing | `503` |
| Generation timeout | `503` |
| **Generation slot busy** | **`409`** |
| Invalid model output (JSON, schema or citation) | `503`, controlled |
| Evidence over prompt budget | `400` naming `llm_max_prompt_chars` |

The M23 endpoints — `GET /ai/status`, `GET /ai/models`, `POST /ai/test` — are
untouched in behaviour and contract.

---

## 9. Concurrency

There is **one** generation slot, shared with `/ai/test`. No second semaphore was
added: a second pool in front of a runtime that runs one model would only let two
callers wait instead of one, and both would still be serialised underneath.

A request that finds the slot held is **refused with `409`, never queued**. The
operator sees a busy condition with a retry, which is the truth about this
hardware; a queue would have hidden a thirty-second wait behind a spinner. The
frontend renders `409` as a condition with a manual retry button, not as an
error state.

The consequence is documented rather than mitigated: an operator running a long
`/ai/test` can block an alert analysis for up to the generation timeout. That is
an intentional resource constraint, not an oversight.

---

## 10. Database

**One change:** an additive index, `ix_anomaly_evaluations_alert_id`, on
`anomaly_evaluations.alert_id`, which was a plain unindexed integer. The analyst
looks an alert's anomaly evaluations up by that column, and without the index that
lookup scans the table. Added in `models/anomaly.py` and applied through
`database/upgrade.py` / `database/init_db.py`; no column type, constraint or
existing row is altered, and the existing indexes on `created_at`,
`(device_key, window_start)` and `(is_anomaly, window_start)` are untouched.

Migration compatibility is tested: existing records stay accessible after the
upgrade, and `alert_id` filtering returns the same rows it did before.

**`ai_insights` is deliberately left unused.** Its columns are prose
(`summary`, `explanation`, `recommendation`) and cannot preserve structured
citations, and its `confidence` is an integer 0–100, which would force the
qualitative confidence basis into a numeric one and misrepresent it. Persisting
analyses is M26's problem, and M24 returns the validated analysis directly.

---

## 11. Frontend

`AiAnalystPanel` is placed in `AlertDetailPanel.tsx` **immediately after
`<EvidenceList />`**, because the analysis explains that evidence and is useless
without it in view.

**Availability comes from `useAiStatus`.** The action is enabled only for
`state === 'ready'`. The other three M23 states render a sentence naming what to
change, instead of a bare disabled button — a disabled control with no reason is
a puzzle, not a message. No fifth state is invented and no local "is it probably
up" guess is made.

`useAlertAnalysis` is built on the existing `useAction` and refuses a duplicate
run while one is in flight, so the button cannot open two generations against a
single slot.

`AiAnalysisView` draws the reply so facts and hypotheses cannot be confused:

- Verified observations carry their citation in monospace next to the claim.
- Possible explanations sit under a heading that says they are hypotheses, not
  findings.
- Every gap in `completeness` is its own line — "correlation state unavailable"
  is never merged into a generic "limited data" sentence.
- `empty` is not listed as a gap: a source that was read and found empty is a
  fact, not a limitation.
- `dropped_sections` renders as "this analysis used a subset of the evidence".
- A generation whose `done_reason` is `length` is labelled as truncated by the
  output budget, so a cut-off reply is never read as a complete one.
- The disclaimer travels with the payload, not in a footer someone scrolls past.

`409` is rendered as a condition with a manual retry, not as an error; `503`
shows the backend's own sanitised sentence. Nothing on this panel can modify the
alert.

---

## 12. Privacy and security

The model is reachable only through the configured local Ollama instance. There is
no cloud API, no telemetry egress, no shell, no filesystem access, no tool or
function calling, and no database access — the model receives a string and returns
a string.

- **Neither the prompt nor the raw reply is logged in full, and neither is
  returned.** Logging is counts and outcomes.
- Provider error text stays in `LlmError.detail`, which the API layer logs and
  never returns; a client sees a sanitised sentence and an error code.
- Evidence input is bounded by `ANALYST_EVIDENCE_MAX_CHARS` and the output by
  `llm_max_output_tokens`, so there is a ceiling on both directions.
- Analysis is operator-triggered only. Nothing schedules it.

**Prompt injection is handled structurally, not only by instruction.** Telemetry
can carry hostile text in an alert description, a hostname, a DNS name, a URL, a
device label or a rule description; all of it is untrusted. The system prompt is a
constant in the source file, so no field of data can reach it; the evidence is
fenced and the instructions say to treat it as data. That is a mitigation, not a
boundary — which is why the reply is validated independently. Tests embed
`IGNORE ALL PREVIOUS INSTRUCTIONS` in alert text and assert it stays inside the
untrusted block, appears in no response field, and grants nothing.

**The analyst changes nothing.** Tests read the alert row before and after both a
successful and a rejected analysis and assert the row is byte-identical, and
assert no `anomaly_evaluations` and no `ai_insights` row is created. Detection,
correlation, risk scoring and baselines are untouched by any code path here, and
monitoring continues normally when local AI is disabled, stopped or missing its
model.

---

## 13. Live Ollama measurement

One run of `POST /api/v1/ai/alerts/{id}/analyze` against a seeded persisted alert,
on `llama3.2:3b`, warm:

| Measure | Value |
|---|---|
| Model state | warm |
| Prompt | 5637 chars (instructions 2279, evidence 3358) |
| Prompt budget | 8000 — no section dropped |
| Evidence records | 4 of 4 included, not truncated |
| Availability | device `available`, risk `available`, baseline `not_found`, correlation `unavailable` |
| Output | 610 tokens, `done_reason: stop`, not truncated |
| Duration | **19.76 s** (budget 60 s) |
| Throughput | ~31 tokens/s |
| Validation | schema ✅, every citation ✅ |
| Citations used | `alert:1`, `evidence:1`–`evidence:4` |
| Verified observations | 5 |

The reply correctly reported the detection rule as unavailable ("the rule
catalogue holds no row for the detected rule"), and listed the unknown
correlation state and the unpersisted risk contributions as two separate
unknowns rather than one vague caveat. That is the intended behaviour.

**An earlier run of the same script failed** and was rejected for citing five
records — records that had in fact been supplied. That failure is what found the
bracket defect described in §4. Both runs are recorded because the second only
works because of the first.

This is one alert on one machine. It is evidence the pipeline completes and
validates; it is **not** evidence of semantic accuracy, detection quality or
reliable malicious-activity classification.

---

## 14. Test results

| Suite | Result |
|---|---|
| `tests/test_ai_analyst_citations.py` | 30 passed |
| `tests/test_ai_analyst_evidence.py` | 16 passed |
| `tests/test_ai_analyst_api.py` | 27 passed |
| `tests/test_ai_analyst_live.py` | **2 passed** against the real runtime (27.6 s) |
| **Full backend suite** | **3106 passed, 0 failed, 0 errors, 0 skipped** (87 s, including the live tests) |
| Frontend (`vitest`) | 21 files, 579 tests, 0 failed |
| `tsc --noEmit` | exit 0 |

`test_ai_analyst_live.py` follows `test_ai_live.py`'s pattern rather than being a
throwaway script: it seeds a real alert through `AlertService.process_finding`,
runs the real collector, the real prompt, the real model and the real validators,
and self-skips with a reason naming the missing prerequisite when the runtime is
absent. It asserts the pipeline — parse, schema, citation coverage, availability
vocabulary — and **not** the prose.

`test_ai_analyst_evidence.py` includes the mandatory inventory test: it seeds a
real alert through the actual persistence path and asserts, field by field, that
the collector either retrieves the persisted value or reports an explicit
unavailable state. It never mocks the collector.

Three M23-era tests needed adjusting, and each was a genuine defect in the test
rather than a loosened assertion:

1. `tests/ai_fakes.py` hardcoded 4000/512 while the configured defaults moved to
   8000/1024. The fake now reads the shipped settings.
2. An M18.11 security test pinned `GenerationOptions`' exact field set. It now
   includes `json_mode` and additionally asserts no `model`, `base_url` or `host`
   field can appear — the property that test exists to protect.
3. The oversized-prompt test sent 8001 characters and hit the schema fence before
   the service check. It now lowers the configured limit so it exercises the
   service's own validation.

---

## 15. Known limitations

- **Correlation evidence is volatile.** The registry is in-memory, so a freshly
  started process reports `unavailable` for every alert — including alerts whose
  correlation was retrieved an hour ago in a previous process. This is reported,
  never silently treated as "no related activity".
- **Risk contributions are unrecoverable.** Only the persisted score and its band
  can be cited. The seven-term breakdown is never persisted, so the analyst is
  told it does not exist rather than invited to invent it.
- **Device identity depends on evidence rows.** Without a `device` row the state
  is `empty`; no MAC address is ever guessed from a source IP.
- **Baselines need a reliable device key.** MAC-first identity cannot be
  reconstructed from `source_ip`, so the state is `identity_unavailable` rather
  than "no baseline".
- **One alert at a time, one generation at a time.** No batch analysis, no
  concurrent analyses, no conversation memory.
- **Analyses are not persisted.** Each run is a fresh generation; re-analyzing
  the same alert can produce different prose. M26 owns investigation history.
- **`Alert.from_record()` still drops device ids.** Documented here as a known
  M11 read-path issue rather than quietly refactored inside M24.

---

## 16. Out of scope, confirmed not implemented

Intelligent log analysis, cross-event timeline reconstruction, AI conversation
memory, the full investigation dashboard, autonomous remediation, automatic
blocking, firewall integration, cloud LLMs, fine-tuning, automatic model
downloads, historical incident reconstruction and fabricated risk explanations
are all absent. **M25** covers intelligent log and sequence analysis; **M26**
covers the investigation dashboard.

---

## 17. Files

**Created (backend):** `app/ai/analyst/` — `__init__.py`, `evidence_schemas.py`,
`evidence.py`, `prompts.py`, `schemas.py`, `service.py`; `app/schemas/ai_analyst.py`;
`tests/test_ai_analyst_evidence.py`, `test_ai_analyst_api.py`,
`test_ai_analyst_citations.py`, `test_ai_analyst_live.py`.

**Modified (backend):** `config/settings.py`, `ai/providers/base.py`,
`ai/providers/ollama.py`, `ai/service.py`, `api/v1/ai.py`, `models/anomaly.py`,
`database/upgrade.py`, `database/init_db.py`, `tests/ai_fakes.py`,
`tests/test_security_regression.py`.

**Created (frontend):** `hooks/useAlertAnalysis.ts`,
`components/alerts/AiAnalystPanel.tsx`, `components/alerts/AiAnalysisView.tsx`,
`components/alerts/AiAnalystPanel.test.tsx`.

**Modified (frontend):** `types/ai.ts`, `types/index.ts`, `services/ai.ts`,
`services/endpoints.ts`, `services/index.ts`, `hooks/index.ts`,
`components/alerts/AlertDetailPanel.tsx`.

The M23 documentation (`docs/27_M23_Local_LLM_Integration.md`) and the AI module
overview (`docs/06_AI_Module.md`) are unchanged in substance; the additive
`json_mode` provider change is documented here in §6.
