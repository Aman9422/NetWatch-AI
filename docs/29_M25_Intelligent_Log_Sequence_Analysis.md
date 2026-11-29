# M25 — Intelligent Log and Sequence Analysis

**Version:** v0.0.25\
**Baseline:** v0.0.24 (M24 — AI Security Analyst)\
**Next milestone:** M26 — AI Investigation Dashboard

---

## 1. Objective

M24 explains **one** alert. M25 explains the bounded, chronological sequence of
persisted security records around it.

Given an anchor alert, the system answers: what happened before and after it,
which records are reliably associated with the same device, whether related
connections or anomaly evaluations exist, whether the sequence contains repeated
or unusual activity, which patterns the records actually support, which
relationships are uncertain, what information is missing, and what to investigate
next.

**The core engineering principle.** The backend retrieves, relates, orders and
validates the events. The LLM interprets the resulting bounded sequence. It does
not retrieve records, invent events, establish unsupported relationships or
fabricate chronology.

A principle worth restating, because it is the whole milestone in one line:

> One alert with multiple evidence rows is still one timeline event. An anomaly
> without a device-key match is not a related anomaly. A connection that overlaps
> the window must not be missed. A missing baseline after its retention period is
> not evidence of inactivity.

---

## 2. Actual Event Inventory

Verified against the checked-out code, not assumed from a design document.

| Source | Table / storage | Timestamp | Device relationship | Retention | Persistence |
| --- | --- | --- | --- | --- | --- |
| Alerts | `alerts` | `created_at` | via `alert_evidence` JSON | none configured | persistent |
| Alert evidence | `alert_evidence` | `created_at` | JSON `device_id` | cascades with parent | persistent |
| Connections | `connections` | `start_time`, `end_time` | device foreign keys | none configured | persistent |
| Anomaly evaluations | `anomaly_evaluations` | `window_start` | `device_key` | 30 days | persistent |
| Baseline windows | `baseline_windows` | `window_start` | `device_key` | 7 days | persistent |
| Baseline profiles | `baseline_profiles` | `last_observed_at` | `device_key` | none | persistent |
| Packets | `packets` | `timestamp`, `created_at` | device FK | 30 days | persistent |
| Detection rules | `detection_rules` | — | rule metadata | none | persistent |
| Findings | `FindingHistory` deque | in-memory | runtime | 1000 entries | **not persistent** |
| Correlation | `IncidentRegistry` | in-memory | runtime | 3600 s / 1024 entries | **not persistent** |
| Legacy behavioural baselines | `behavioral_baselines` | schema-dependent | device FK | verify | persistent but unwritten |

---

## 3. Supported and Excluded Event Sources

### Supported (the four timeline categories)

1. **Alerts** — one row, one timeline event.
2. **Connections** — an interval, not two events.
3. **ML anomaly evaluations** — one row per completed window.
4. **Behavioural baseline windows** — one row per observation window.

### Deliberately excluded

- `FindingHistory` and `IncidentRegistry` — **volatile**. They do not survive a
  restart, so a historical sequence cannot honestly contain them. Reported as
  unavailable for reconstruction, never as "no activity".
- `alert_evidence` rows — **attributes, not events**. A repeated finding folded
  into one alert appends evidence; the timeline still shows one alert.
- Detection rule metadata — supporting alert context only, never its own event.
- Legacy `behavioral_baselines` — unwritten by the current implementation.
- **Packets** — high-volume observations, deliberately out of scope for M25.

---

## 4. Persistence and Retention Behaviour

| Source | Retention | Consequence |
| --- | --- | --- |
| Alerts | none configured | full history available |
| Connections | none configured | full history available |
| Anomaly evaluations | 30 days | older windows absent |
| Baseline windows | 7 days | older windows absent |
| Packets | 30 days | excluded from M25 |

A ten-day investigation window can legitimately hold alerts and anomaly
evaluations but **no** baseline windows for its oldest three days. That is a
retention gap, and the collector attaches a `retention_note` to the source rather
than reporting "nothing was found". Conflating the two would convert deleted
history into observed inactivity.

---

## 5. Device Identity Recovery

`Alert.source_device_id` and `Alert.destination_device_id` exist on the runtime
model but `Alert.from_record()` **never populates them**. Relying on them would
find no device for any alert and produce an anchor-only timeline that looks like
"nothing else happened".

The identity this system *does* persist is in `alert_evidence`: M11.15 writes one
`device` row per resolved device carrying `device_id` (the M8 key —
`mac:aa:bb:…` or `ip:1.2.3.4`), `role` and `ip_address`.

`resolve_identity()` (in `sequence/device_identity.py`) returns an
`IdentityResolution` — always present, sometimes empty — with one of five bases:

| Basis | Meaning |
| --- | --- |
| `mac_identity_from_alert_evidence` | a hardware identity was recovered |
| `ip_identity_from_alert_evidence` | an address-derived identity (weaker) |
| `no_device_evidence` | the alert carries no device row at all |
| `no_device_identity_in_evidence` | the row exists but holds no usable key |
| `ambiguous_device_identity` | two different keys, subject not established |

**More than one identity is refused, not ranked.** A port-scan alert's subject is
the source; an inbound-flood alert's subject is the destination. Guessing from the
role name would be inventing the detector's intent in the analyst layer, and
retrieving the *wrong* device's anomalies is worse than retrieving none.

**Never done:** an IP address is never promoted to a MAC address, and an `ip:` key
is never presented as a hardware identity.

---

## 6. Connection Relationship Limitations

There is no `alerts.connection_id` column. `Alert.from_record()` recovers a
connection identifier from `correlation_key` component index 5, but the normal
production M10 finding path writes `-` there because it supplies no connection ID.

Therefore connection-ID matching is supported **where an identifier actually
exists** and expected to be unavailable for most production alerts. It is never
fabricated, and it is never a required path for sequence analysis.

Connection device association uses the `connections` foreign keys into `devices`,
bridged from the M8 key by `_anchor_device_row_id()`. That bridge **fails closed**:
an unknown key yields `None` and connections are then classified by address only,
as `contextual`.

---

## 7. Source-Specific Relationship Rules

No uniform IP-matching function. Each source has its own rule.

| Event type | Permitted relationship basis |
| --- | --- |
| Alert | anchor; recovered device identity; shared correlation key |
| Connection | verified device FK; explicit connection ID if available; shared address (contextual) |
| Anomaly evaluation | **exact `device_key` match only** |
| Baseline window | **exact `device_key` match only** |

Anomaly and baseline records are never assigned source IPs, destination IPs,
ports, peers or connection identifiers — those fields do not exist in their stored
records. `test_anomaly_and_baseline_details_carry_no_network_fields` asserts this
against the real tables.

### Vocabulary

- `direct` — explicit persisted relationship (the anchor itself).
- `strong` — verified identity relationship (same device key, same correlation
  key, verified device FK).
- `contextual` — included for context, not proven to belong to the same device.
- `unknown` — in the window, no relationship established.

Temporal proximity alone never produces `direct` or `strong`.

---

## 8. Timestamp Semantics

All timestamps in this SQLite-backed system are **naive UTC** after persistence —
SQLite drops the offset. `mixins.utcnow()` being timezone-aware before a write does
not mean the retrieved value retains an offset.

| Source | Timestamp | Meaning |
| --- | --- | --- |
| Alerts | `alerts.created_at` | observation time |
| Alert evidence | `alert_evidence.created_at` | row write time — **not** a timeline event |
| Connections | `start_time` / `end_time` | connection lifetime |
| Anomaly evaluations | `window_start` | anomaly observation window |
| Baseline windows | `window_start` | behavioural observation window |
| Baseline profiles | `last_observed_at` | profile metadata — not an event |

`ordering.as_utc()` treats a naive value *as* UTC; `as_naive_utc()` is the working
form used for comparisons against stored columns; `to_iso()` re-attaches `+00:00`
once at the wire boundary. Clock-offset differences between sources are
unmeasurable from the stored data and are not claimed.

---

## 9. Connection Interval Retrieval

`ConnectionRepository.list()` filters `start_time >= since`, which **misses a
conversation that began before the window and was still carrying traffic inside
it** — exactly the long-running conversations an investigation cares most about.

The collector issues its own overlap predicate:

```sql
start_time <= :window_end
AND (end_time IS NULL OR end_time >= :window_start)
```

`end_time IS NULL` means still active, which overlaps by definition.
`test_a_connection_that_started_before_the_window_and_ended_inside_is_retrieved`
is the mandatory test for this property.

A connection is represented as **one interval event**: ordered by its start, with
its end exposed separately via `end_at`. It is never split into "started" and
"ended" events.

---

## 10. Chronological Ordering

`ordering.partition()` splits events into a dated list and an undated list.

- The dated list is sorted by `(occurred_at, event_id)`. The id tie-breaker makes
  the order **total** — two records in the same second still sort deterministically
  — so a re-analysis of unchanged data produces an unchanged timeline.
- Undated events are **excluded** from the order and reported separately. Placing
  one at either end would assert an ordering the record does not support.
- The anchor is merged in by timestamp, not assumed to be first.

`ordering_limitation()` states the accuracy actually available, and the prompt
carries it so the model cannot claim finer precision.

---

## 11. Duplicate Handling

Alert deduplication folds repeated observations into one alert row while
appending `alert_evidence` rows. **Only the alert row is a timeline event.**
`test_multiple_evidence_rows_do_not_create_duplicate_alert_events` seeds a repeat
finding through the real service path and asserts one alert id in the sequence.

All other event types use their stable persisted record id, which is also the
citation reference (`alert:12`, `connection:7`, `anomaly:88`, `baseline:41`).
Distinct records are never merged because their descriptions or timestamps look
alike.

---

## 12. Completeness and Truncation

`SequenceCompleteness` is measured from actual retrieval results:

```
window_start / window_end
events_total / events_included / undated_events
events_truncated + truncated_categories
sources: {name: state}
```

Truncation rules, implemented in `prompts.build_evidence_payload()`:

- The **anchor is never dropped**, and neither is any `direct` event.
- Contextual and unknown relationships are dropped first, then the weakest
  verified ones, in a deterministic order (`max` by event id).
- Inclusion is decided by **measured serialized size**, never by a fixed event
  count — an alert with a long title and a baseline window of counters cost very
  different amounts.
- Withheld ids are disclosed in an `OMITTED EVENTS:` line. Rendering the header
  *before* the drop loop was a real defect the tests caught: the prompt claimed
  truncation while naming nothing.
- If the anchor plus one neighbour cannot fit, `ValueError` is raised — refusing
  is the only honest answer, because a prompt with no sequence invites invention.

Measured defaults (`CollectorConfig`): look-back 3600 s, look-forward 900 s,
window cap 86400 s, 50 records per source.

---

## 13. Prompt and Context Budgets

| Setting | M24 | **M25** |
| --- | --- | --- |
| `llm_num_ctx` | 4096 | **8192** |
| `llm_max_output_tokens` | 1024 | **2048** |
| `llm_max_prompt_chars` | 8000 | 8000 |

The validator continues to enforce `output_tokens < num_ctx`, and the prompt
ceiling is unchanged: 8192 context buys room for **generation**, it does not
authorise a bigger prompt.

Separate, deliberately non-M24 budgets:

- `SEQUENCE_SYSTEM_PROMPT_MAX_CHARS = 3500` (actual instructions: 3405 chars)
- `SEQUENCE_EVIDENCE_MAX_CHARS = 4200` — **not** M24's 5000. Reusing 5000 would put
  the prompt at 8505 and refuse every request.
- `prompt_fits()` checks the arithmetic rather than assuming it.

Response-section ceilings: `MAX_SECTION_CHARS = 1400`, 24 timeline entries, 8
observations, 6 relationship claims, 320-char timeline statements.

### Prompt injection protection

All event fields are untrusted: titles, rule ids, hostnames, device labels,
addresses. The instructions are a constant in the module; the evidence is
rendered inside `<<<BEGIN_UNTRUSTED_SEQUENCE>>>` / `<<<END_UNTRUSTED_SEQUENCE>>>`
and never concatenated into the instruction text. The model is told the backend
selected the sequence, owns the ordering and the relationship classifications, and
that it must not invent events, create timestamps, infer unsupported
relationships, read missing evidence as inactivity, claim causation from
proximity, or turn a hypothesis into a confirmed attack.

Injection is tested in **multiple** events, not only the anchor
(`test_an_injected_instruction_in_a_neighbour_is_evidence_not_command`,
`…_in_the_anchor_…`), plus a route-level test that a hostile stored string buys no
citation credit and never reaches the operator.

---

## 14. Structured Response Schema

`SequenceAnalysis` (`sequence/prompts.py`) — nine prose or list sections plus a
structured timeline:

| Section | Shape | Cap |
| --- | --- | --- |
| `executive_summary` | text | 1400 |
| `timeline` | **list of `{event_id, statement}`** | 24 |
| `key_observations` | list of `{statement, evidence_references}` | 8 |
| `relationship_analysis` | list of `{statement, evidence_references, relationship_strength}` | 6 |
| `possible_patterns` | list of strings | 6 |
| `changes_and_anomalies` | list of strings | 6 |
| `unknowns` | list of strings | 10 |
| `recommended_investigation` | list of strings | 8 |
| `assessment_limitations` | text | 1400 |
| `confidence_basis` | text, qualitative only | 1400 |

**Why the timeline is structured.** A free-text chronological paragraph can only
be validated by searching a sentence for identifiers, which accepts a sentence
that mentions one event and asserts something else. The timeline is a list of
identified entries, so every claim can be checked against the exact supplied set
— and a paragraph fails schema validation before it can reach the validator.

**No numeric confidence anywhere.** Certainty is argued from evidence
completeness, relationship strength, timestamp quality, source availability,
event coverage and truncation.

---

## 15. Event Reference Validation

`service._check_citations()` validates **every** structured reference: timeline
`event_id`, observation `evidence_references`, relationship-claim
`evidence_references`. The allowable set is
`SequenceEvidence.references()`, derived from the events that actually reached the
prompt — so a reference to a *truncated* event is rejected exactly as an invented
one is: the model was not shown it either way.

`_canonical()` keeps M24's deliberately narrow normalisation:

- trailing sentence punctuation (one strip)
- one enclosing delimiter pair (`[]`, `()`, `{}`, `<>`, `""`, `''`, ` `` `)
- the literal `reference=` prefix the evidence block prints — added in M25 after a
  live run returned `reference=alert:1` because the 3B model copied the whole
  `key=value` pair. Stripping is **not** a search: `the alert:1` and
  `alert:1 extra` remain refusals.

Rejected outright (and never echoed to the caller): unknown alerts, unsupplied
anomaly evaluations, unsupplied baseline windows, unsupplied connections,
fabricated device identifiers, records outside the supplied sequence.

A valid JSON response is not necessarily a valid evidence-grounded response.
Schema validation **and** reference validation are both mandatory.

---

## 16. API Contract

```
POST /api/v1/ai/alerts/{alert_id}/analyze-sequence
```

Sibling of M24's `POST /api/v1/ai/alerts/{alert_id}/analyze`, which is unchanged.

### Request

The alert id is the whole request. There is no field for an event list, evidence
payload, device key, window, query expression, model, host, system prompt or tool
instruction. `test_a_body_cannot_supply_events_or_choose_a_model` posts all of
those and asserts they change nothing.

### Response

`AiSequenceData`: anchor `alert_id`, `generated_at`, `model`, `window`, the
**backend-ordered** `events`, `undated_events`, `sources` (state + note +
retention note), `completeness`, `dropped_events`, `device_key` / `device_basis`,
the validated `analysis`, `prompt_chars`, `output_tokens`, `duration_ms`,
`done_reason`, and a fixed `disclaimer`.

### Error mapping

| Situation | Response |
| --- | --- |
| Alert not found | `404` |
| Invalid alert id | existing validation `422` |
| Missing/invalid anchor timestamp | `422` (`SequenceValidationError`, field `alert_timestamp`) |
| No usable related events | `422` naming each source's state |
| AI disabled / runtime down / model missing | existing `503` mapping |
| Generation slot busy | `409` |
| Invalid JSON, schema or event reference | existing `503` invalid-response mapping |
| Prompt budget cannot fit evidence | `400` naming `llm_max_prompt_chars` |

Sequence-construction failures are **not** added to the LLM reason vocabulary: a
missing anchor timestamp is a fact about the store, not a model fault, and the
runtime is not implicated in a decision reached before it was called.

---

## 17. Frontend Workflow

`AiSequencePanel` sits directly after `AiAnalystPanel` in `AlertDetailPanel`, so an
operator can move between the single-alert reading and the sequence reading
without leaving the page.

- **Availability** is `useAiStatus` — the four M23 states (`disabled`,
  `unreachable`, `model_missing`, `ready`) and no new vocabulary. The action is
  enabled only for `ready`, and the other three render **why**, not just a greyed
  button.
- **Re-entry** is prevented by `useAction`; no duplicate request-locking is
  implemented.
- **The timeline is rendered from `result.events`** — the backend's order — with
  the model's statements joined on by event id. The page never reorders from the
  reply.
- Direct, strong, contextual and unknown relationships are visually distinct, and
  AI hypotheses are never displayed as confirmed alerts.
- `422` renders as a statement about the evidence (the backend's own sentence);
  `409` as a refused-because-busy; `503` as the runtime; `404` as the alert being
  gone. A previous result stays visible while a re-analysis runs.

The frontend never changes detection, alert, correlation or risk data.

---

## 18. Privacy and Security

Local-first architecture, unchanged:

- local Ollama runtime only — no cloud inference, no external telemetry
- no unrestricted database access for the model, no filesystem access, no shell
  execution, no tool calling
- no credential exposure, **no raw prompt logging, no raw response logging**
- bounded retrieval, bounded prompt, bounded response
- operator-triggered analysis only

The LLM is not connected to capture, processing, detection workers, alert
creation, correlation, risk scoring, baseline workers, or ML training/evaluation.
Sequence analysis is advisory only.

`test_no_failure_response_leaks_a_path_a_host_or_a_traceback` and
`test_a_successful_payload_carries_no_raw_prompt_or_provider_text` assert the
wire contains neither internals nor the raw prompt.

---

## 19. No Detection or Risk Changes

M25 modifies none of: detection rules, alert severity, alert status, alert
records, correlation results, risk scores, baseline calculations, ML training,
anomaly evaluations, packet capture or processing, network blocking, firewall
configuration, incident remediation.

Asserted directly: `test_an_analysis_changes_no_alert_or_risk_record` reads the
anchor's `status, severity, risk_score, title, description` before and after a
successful analysis and compares; `test_a_rejected_analysis_also_changes_nothing`
does the same for a refused one; `test_an_analysis_creates_no_insight_or_anomaly_row`
checks that `ai_insights` and `anomaly_evaluations` are untouched.

Sequence analysis is transient. No investigation history is persisted, and no raw
prompt or raw model output is stored.

---

## 20. Test Instructions

M25 test files, all under `backend/tests/`:

| File | Covers |
| --- | --- |
| `test_ai_sequence_collector.py` | real-persistence inventory, overlap retrieval, device joins, bounds |
| `test_ai_sequence_identity.py` | MAC/IP recovery, ambiguity, invalid evidence, no IP→MAC |
| `test_ai_sequence_relationships.py` | per-source rules, no invented network fields |
| `test_ai_sequence_ordering.py` | naive UTC, tie-breaks, undated, intervals |
| `test_ai_sequence_prompts.py` | boundary, budgets, schema, citation validation |
| `test_ai_sequence_api.py` | the route: success, every failure, nothing written |
| `test_ai_sequence_live.py` | **live Ollama** end-to-end (skips with a stated reason) |

Run them with:

```bash
cd backend
python -m pytest tests/test_ai_sequence_collector.py tests/test_ai_sequence_identity.py \
                 tests/test_ai_sequence_relationships.py tests/test_ai_sequence_ordering.py \
                 tests/test_ai_sequence_prompts.py tests/test_ai_sequence_api.py -q

# Live runtime (skips cleanly when Ollama is absent or has no models):
python -m pytest tests/test_ai_sequence_live.py -q -s
```

The live suite prints its own measurements — prompt size, event count, dropped
count, source states, recovered device, output tokens, `done_reason` and elapsed
time — so a performance claim is checkable rather than asserted.

**Counts at v0.0.25**, collected and run on this tree:

| Suite | Tests |
| --- | --- |
| `test_ai_sequence_collector` + `…_identity` + `…_relationships` + `…_ordering` | 87 |
| `test_ai_sequence_prompts` | 60 |
| `test_ai_sequence_api` | 29 |
| **M25 static total** | **176** |
| `test_ai_sequence_live` | 2 |
| **M25 total** | **178** |

Full backend regression **3284 passed, 0 failed, 0 errors, 0 skipped** (3277 at
M24 plus the 7 M25 tests added on top of the 171-test static suite already
present). Frontend **595 passed** across 22 files; `tsc --noEmit` clean;
`vite build` succeeds (2600 modules, 1.66 s).

---

## 21. Live Ollama Results

Run against a real local `llama3.2:3b` (Q4_K_M, 2.0 GB) with a seeded anchor
carrying one record in each supported category:

```
[M25 live] model=llama3.2:3b prompt=6390 chars (instructions 3405, evidence budget 4200)
ceiling=8000 events=5 dropped=0 undated=0
sources={'alerts': 'available', 'connections': 'available',
         'anomalies': 'available', 'baselines': 'available'}
device=mac:AA:BB:CC:DD:EE:FF output=674 tokens done=stop elapsed=21.06s
```

Verified by that run: event selection across all four categories, MAC identity
recovery from stored evidence, both exact-`device_key` joins, chronological order
including the anchor, structured JSON validity, timeline citation validity through
the production normalizer, per-source availability, retention caveats reaching the
prompt, and a reported duration and token count.

**What this run does not establish.** Semantic accuracy, attack-detection
accuracy, or malicious-activity classification reliability. One run of a 3B model
says the pipeline works; it says nothing about how good the interpretation is.

### What the live run found that the fakes could not

Two prompt defects and one normalisation gap were only visible against a real
model, and all three were fixed rather than worked around:

1. **A header label used as an event id.** The model cited `TRUNCATED` — a bare
   token from the coverage block — as an `event_id`. Fixed by adding a one-line
   `RECORD IDS:` clarification *inside* the evidence block (inside the untrusted
   region, and paid for out of the evidence budget, not the instruction budget).
2. **Budget overflow from a verbose clarification.** The first attempt pushed the
   rendered header past a tight test budget. Fixed by compressing an existing
   header sentence so the clarification cost nothing net.
3. **The `reference=` label copied into citations.** The model returned
   `reference=alert:1` for every reference, because it copies the whole
   `key=value` pair it is shown. Fixed with a literal, non-searching prefix strip
   in `_canonical()` — every "must refuse" case still refuses.

---

## 22. Performance Measurements

Measured on the developer machine (Windows 11, CPU inference, `llama3.2:3b`):

| Metric | Value |
| --- | --- |
| Rendered prompt | 6390 chars (instructions 3405 + evidence ~2900) |
| Prompt ceiling | 8000 chars |
| Events in the sample sequence | 5 (anchor + 4) |
| Events dropped | 0 |
| Output tokens | 674 (one run 798) |
| `done_reason` | `stop` |
| Generation wall time | 21.1 s (range 19–26 s over runs) |

The 8192-token context leaves room for the 2048-token structured reply without
truncating it at the budget. A fuller sequence is bounded by the 4200-char
evidence block, so prompt size does not grow with the database — only the
disclosed truncation does.

---

## 23. Known Limitations

- **Connection device association is usually address-only.** The live device
  registry is in memory, so `connections.source_device_id` is often empty. Those
  connections are classified `contextual`, never `strong`.
- **Connection-ID matching is almost always absent.** The production finding path
  writes `-` for that key component.
- **Behaviour records cannot be joined without a device identity.** Two-ended
  alert evidence yields `identity_unavailable` — deliberately, because retrieving
  the wrong device's history is worse than retrieving none.
- **Baseline retention (7 days) is shorter than anomaly retention (30).** Older
  windows show a retention gap, not inactivity.
- **`ip:` identities are weaker than `mac:` ones.** The same address may have
  belonged to another device earlier; the prompt and the page both say so.
- **Ordering precision is second-resolution.** The id tie-breaker makes the order
  total and reproducible, but no sub-second claim is made.
- **A small model occasionally cites the `reference=` label.** Tolerated by the
  narrow strip described above; the underlying rendering is left unchanged because
  removing the label made citations *worse* in testing.
- **Live semantic quality is unproven.** See §21.

---

## 24. M26 Scope

M26 owns the full AI Investigation Dashboard and the investigation-history
experience. Specifically out of scope for M25 and left to M26:

- persistent investigation history
- long-term AI memory
- a dashboard spanning multiple investigations
- storing analyses for later comparison

Also still out of scope, as for M23/M24: autonomous incident response, automatic
alert creation from hypotheses, automatic blocking, firewall integration, cloud
LLM APIs, model fine-tuning, unbounded historical queries, arbitrary client-supplied
sequences, historical reconstruction of volatile findings or incidents, and
packet-level timeline analysis.
