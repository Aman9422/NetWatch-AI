# M25 — Intelligent Log and Sequence Analysis

## Corrected Implementation Specification

**Project:** NetWatch AI\
**Baseline:** v0.0.24\
**Target:** v0.0.25\
**Previous milestone:** M24 — AI Security Analyst\
**Next milestone:** M26 — AI Investigation Dashboard

## 1. Objective

Extend the M24 AI Security Analyst from single-alert analysis to bounded, chronological analysis of multiple persisted security records.

M25 must allow an operator to select an alert and request an evidence-grounded analysis of the events associated with that alert.

The system should help answer:

1. What happened before and after the selected alert?
2. Which persisted events are reliably associated with the same device?
3. Were there related connections or anomaly evaluations?
4. Did the sequence contain repeated or unusual activity?
5. What patterns are supported by the available records?
6. Which relationships are uncertain?
7. What information is missing?
8. What should the operator investigate next?

**Core engineering principle:**

The backend retrieves, relates, orders, and validates events. The LLM interprets the resulting bounded sequence. It must not independently retrieve records, invent events, establish unsupported relationships, or fabricate chronology.

---

## 2. Mandatory Repository Inspection

Before implementation, inspect the actual v0.0.24 codebase.

Inspect at minimum:

### AI implementation

- `backend/app/ai/service.py`
- Existing M24 analyst implementation.
- `analyst/evidence_schemas.py`
- `analyst/prompts.py`
- `analyst/schemas.py`
- Existing citation normalization and validation.
- Existing `AiService.generate(prompt, *, json_mode=False)`.
- Existing Ollama JSON mode.
- Existing AI configuration and settings validation.

### Data and persistence

- `app/alerts/alert.py`
- `app/alerts/timestamps.py`
- Alert and alert-evidence models.
- Connection models and repository.
- Anomaly evaluation model and repository.
- Baseline window and profile models.
- Packet model and repository.
- Detection history implementation.
- Correlation registry implementation.
- Database initialization and upgrade mechanisms.
- Existing retention configuration and jobs.

### Frontend

- `AlertDetailPanel.tsx`
- `AiAnalystPanel.tsx`
- `AiAnalysisView.tsx`
- `useAiStatus`
- Existing `useAction` patterns.
- Existing API services and response types.

Do not begin implementation until the actual relationships, timestamp fields, retention behaviour, and query paths have been documented.

Do not introduce a generic event abstraction that assumes all source types have identical fields.

---

## 3. Confirmed Event Inventory

Use the following inventory as the starting point. Verify exact model names, columns, indexes, and repository methods against the checked-out code before implementation.

| Source                       | Table / storage                   | Timestamp                 | Device relationship       | Retention                   | Persistence                        |
| ---------------------------- | --------------------------------- | ------------------------- | ------------------------- | --------------------------- | ---------------------------------- |
| Alerts                       | `alerts`                          | `created_at`              | Via `alert_evidence` JSON | No configured expiry        | Persistent                         |
| Alert evidence               | `alert_evidence`                  | `created_at`              | JSON `device_id`          | Cascades with parent alert  | Persistent                         |
| Connections                  | `connections`                     | `start_time`, `end_time`  | Device foreign keys       | No configured expiry        | Persistent                         |
| Anomaly evaluations          | `anomaly_evaluations`             | `window_start`            | `device_key`              | 30 days                     | Persistent                         |
| Baseline windows             | `baseline_windows`                | `window_start`            | `device_key`              | 7 days                      | Persistent                         |
| Baseline profiles            | `baseline_profiles`               | `last_observed_at`        | `device_key`              | No configured expiry        | Persistent                         |
| Packets                      | `packets`                         | `timestamp`, `created_at` | Device foreign key        | 30 days                     | Persistent                         |
| Detection rules              | `detection_rules`                 | No event timestamp        | Rule metadata             | No configured expiry        | Persistent                         |
| Findings                     | `FindingHistory` in-process deque | In-memory                 | Runtime-dependent         | 1000 entries                | Not persistent                     |
| Correlation                  | `IncidentRegistry` in-memory      | Runtime-dependent         | Runtime-dependent         | 3600 seconds / 1024 entries | Not persistent                     |
| Legacy behavioural baselines | `behavioral_baselines`            | Depends on schema         | Device foreign key        | Verify                      | Persistent but currently unwritten |

### 3.1 Supported M25 timeline event sources

The M25 timeline must use these four event categories:

1. Alerts.
2. Connections.
3. ML anomaly evaluations.
4. Behavioural baseline windows.

These are the supported event sources for the M25 timeline.

Do not include the following as independent timeline events:

- `FindingHistory` records.
- `IncidentRegistry` records.
- `alert_evidence` rows.
- Detection rule metadata.
- Legacy `behavioral_baselines` records that are not written by the current implementation.
- Individual packet records.

Packets are persisted, but they are deliberately excluded from the M25 timeline because they are high-volume observations rather than the four selected investigation event categories. Do not silently introduce packet-level sequence analysis into this milestone.

Detection rule metadata may be used as supporting alert context only when it can be retrieved reliably. It must not become a separate timeline event.

### 3.2 Volatile sources

Findings and correlation information must be reported as unavailable for historical sequence reconstruction.

Do not attempt to reconstruct historical findings or incidents from memory-only structures.

If live correlation information is available through an existing reliable runtime path, it may be reported as supplementary runtime context, clearly identified as volatile. It must never be presented as durable historical evidence.

For historical analysis, correlation availability must accurately reflect that the registry does not survive restart.

### 3.3 Alert evidence is not an event source

Alert evidence rows support an alert.

They are attributes and provenance associated with one alert record, not independent timeline events.

Repeated observations folded into one alert must remain one alert timeline event.

Never turn multiple `alert_evidence` rows belonging to the same alert into multiple timeline entries.

---

## 4. Device Identity Recovery

This is a critical implementation requirement.

The runtime `Alert` model exposes `source_device_id` and `destination_device_id`, but `Alert.from_record()` does not populate them.

Do not rely on these fields for historical device relationships.

### 4.1 Required recovery path

Recover device identity from the selected alert's `alert_evidence` rows where the evidence type is `device`.

The evidence JSON contains:

- `device_id`
- `role`
- `ip_address`

The `device_id` uses the M8 identity format, such as:

- `mac:aa:bb:...`
- `ip:...`

Preserve the existing MAC-first identity behaviour.

Do not derive a MAC identity from an IP address.

Do not treat an IP address as proof of a physical device identity.

### 4.2 Anomaly and baseline joins

`anomaly_evaluations` and `baseline_windows` do not store IP addresses, ports, or peer information.

They store `device_key` and their metric data.

The reliable cross-source join is:

```
alerts
  |
  v
alert_evidence
  |
  v
device_id
  |
  v
M8 device identity / device_key
  |
  +----------------------+
  |                      |
  v                      v
anomaly_evaluations   baseline_windows
device_key            device_key
```

Use this join to retrieve anomaly evaluations and baseline windows associated with the selected alert's reliably recovered device identity.

Do not use IP matching to associate anomaly or baseline records.

If the device evidence is missing, invalid, or ambiguous, return `identity_unavailable` for the affected source.

Do not infer a device key.

### 4.3 Connection relationships

Connection records have device foreign keys.

Inspect the actual device model and identity mapping before using those foreign keys to associate connections with the anchor alert.

Only use a connection relationship when the device association can be established through a verified mapping.

### 4.4 Connection ID limitations

There is no `alerts.connection_id` column.

`Alert.from_record()` recovers a connection identifier from `correlation_key` component index 5.

However, the normal production M10 finding path writes `-` for this component because it does not supply a connection ID.

Therefore:

- Keep connection-ID relationship support where an actual identifier exists.
- Expect it to be unavailable for most production alerts.
- Never fabricate a connection identifier.
- Never make connection-ID matching a required path for sequence analysis.

---

## 5. Event-Specific Relationship Classification

Do not implement a uniform IP-based relationship function for every event type.

Relationship rules must be specific to the source type.

| Event type         | Permitted relationship basis                                                      |
| ------------------ | --------------------------------------------------------------------------------- |
| Alert              | Anchor alert; recovered device identity; reliable shared identifiers              |
| Connection         | Verified device foreign-key mapping; explicit connection ID if actually available |
| Anomaly evaluation | Exact `device_key` match                                                          |
| Baseline window    | Exact `device_key` match                                                          |

Anomaly and baseline records must not be assigned source IPs, destination IPs, ports, peers, or connection identifiers.

Those fields do not exist in their stored records.

### Relationship classifications

Use a documented vocabulary:

- `direct`: explicit persisted relationship to the anchor.
- `strong`: verified identity-based relationship.
- `contextual`: included as context but not proven to belong to the same device or connection.
- `unknown`: relationship cannot be established.

Where a source's availability cannot be established, use the existing source availability vocabulary instead of inventing a relationship.

Every event must include its relationship basis.

For example:

```
{
  "event_id": "anomaly:12",
  "event_type": "anomaly",
  "relationship": {
    "type": "device",
    "basis": "exact_device_key_match",
    "strength": "strong"
  }
}
```

Illustrative structure only. Adapt it to existing schema conventions.

Temporal proximity alone must never establish a direct or strong relationship.

---

## 6. Time Semantics and Chronological Ordering

All timestamps in the current SQLite-backed system are naive UTC after persistence.

SQLite drops the timezone offset.

`mixins.utcnow()` being timezone-aware before persistence does not mean the retrieved database timestamp retains that offset.

### 6.1 Timestamp rules

Use the correct timestamp for each source.

| Source              | Timestamp                   | Meaning                                                     |
| ------------------- | --------------------------- | ----------------------------------------------------------- |
| Alerts              | `alerts.created_at`         | Observation time                                            |
| Alert evidence      | `alert_evidence.created_at` | Evidence row write time; not a timeline event               |
| Connections         | `start_time` / `end_time`   | Connection lifetime                                         |
| Anomaly evaluations | `window_start`              | Anomaly observation window                                  |
| Baseline windows    | `window_start`              | Behavioural observation window                              |
| Baseline profiles   | `last_observed_at`          | Profile observation metadata; not a separate timeline event |

Do not conflate observation timestamps with database write timestamps.

For M25:

- Treat persisted naive timestamps as UTC.
- Normalize comparisons consistently.
- Render API timestamps as ISO-8601 with `+00:00`.
- Do not claim that the original timezone offset is available.
- Clock-offset differences between sources are unmeasurable from the current stored data.

Do not invent precision that the database does not provide.

### 6.2 Ordering requirements

- Sort using the source's correct event timestamp.
- Use stable event identifiers as tie-breakers.
- Normalize all comparison values consistently.
- Handle missing timestamps explicitly.
- Handle invalid timestamps explicitly.
- Preserve the source event type and original timestamp value where appropriate.
- Report ordering limitations.

Events without reliable timestamps must not be silently assigned an artificial time.

Either exclude them from the ordered timeline and report them separately, or return them in a clearly identified undated evidence section.

### 6.3 Connection intervals

Connections have a start and end time.

A connection may begin before the investigation window and remain active during it.

Do not use the existing `ConnectionRepository.list()` filter of:

```
start_time >= since
```

for sequence-window retrieval.

That filter misses connections that started before the window but overlapped it.

Use interval overlap logic equivalent to:

```
start_time <= :window_end
AND (end_time IS NULL OR end_time >= :window_start)
```

Respect the actual database and repository conventions.

Represent a connection as an interval event.

Do not pretend that its start and end are two independent connections.

For timeline presentation, use the connection start as its primary ordering timestamp and expose its end time separately.

### 6.4 Duplicate handling

Alert deduplication may fold repeated observations into a single alert row while appending additional `alert_evidence` rows.

Only the alert row is a timeline event.

Its evidence rows are supporting attributes, never separate timeline events.

For all other event types, use stable persisted record identifiers for deduplication.

Do not merge distinct records simply because their descriptions or timestamps are similar.

---

## 7. Retention and Query Design

Respect actual source retention.

| Source              | Retention                           |
| ------------------- | ----------------------------------- |
| Alerts              | No configured expiry                |
| Connections         | No configured expiry                |
| Anomaly evaluations | 30 days                             |
| Baseline windows    | 7 days                              |
| Packets             | 30 days; excluded from M25 timeline |

A ten-day investigation window can contain alerts and anomaly evaluations but no baseline windows for its oldest three days.

That is a retention gap, not proof that the device had no baseline activity.

Report the availability of each source separately.

### 7.1 Bounded queries

Use:

- A configurable default look-back period.
- A configurable default look-forward period.
- A maximum investigation window.
- A maximum number of events.
- A maximum sequence evidence size.
- Bounded database retrieval.

Choose defaults after inspecting current retention and realistic event volumes.

Do not query the entire database.

### 7.2 Anomaly query performance

`anomaly_evaluations` does not have a standalone index on `window_start`.

For sequence retrieval:

1. Recover the device key.
2. Filter by the exact `device_key`.
3. Apply the time-window filter.
4. Use the existing composite index where its column order supports the query.

If a required query cannot use an appropriate index, measure it and consider an additive index through the existing database upgrade mechanism.

Do not add an index without documenting its query benefit and migration behaviour.

### 7.3 Source-specific retrieval failures

Use the existing availability vocabulary:

- `available`
- `empty`
- `not_found`
- `unavailable`
- `identity_unavailable`
- `failed`

Do not describe a failed query as an empty source.

Do not describe unavailable historical data as no activity.

---

## 8. Sequence Completeness and Truncation

Construct completeness metadata from actual retrieval results.

Include:

- Investigation window.
- Number of records retrieved.
- Number of records included.
- Number of records omitted.
- Number of undated records.
- Source availability.
- Retention limitations.
- Relationship limitations.
- Truncation status.
- Truncated event categories.

Example:

```
{
  "window_start": "2026-11-28T08:00:00+00:00",
  "window_end": "2026-11-28T09:00:00+00:00",
  "events_total": 18,
  "events_included": 12,
  "events_truncated": true,
  "undated_events": 1,
  "sources": {
    "alerts": "available",
    "connections": "available",
    "anomalies": "empty",
    "baselines": "available"
  }
}
```

Illustrative values only.

### Truncation rules

- Preserve the anchor alert.
- Prefer direct and strong relationships over contextual records.
- Apply deterministic selection.
- Preserve chronological coverage where possible.
- Avoid selecting only the newest records.
- Disclose omitted categories and counts.
- Never describe a truncated sequence as a complete history.

If required evidence cannot fit the minimum prompt budget, fail safely rather than submitting an empty or misleading sequence.

---

## 9. Sequence Evidence Schema

Create a dedicated Pydantic schema.

Reuse M24 conventions where possible, but do not force sequence evidence into the single-alert schema.

Logical structure:

```
SequenceEvidence
  anchor_alert
  window
  events[]
  relationship_metadata
  source_availability
  completeness
  ordering_metadata
  truncation_metadata
```

Each timeline event should have:

- Stable evidence reference.
- Event type.
- Correct source timestamp.
- Primary ordering timestamp.
- Relevant source identifier.
- Available device identity.
- Available connection identity.
- Event-specific fields.
- Relationship type.
- Relationship basis.
- Relationship strength.

Do not include nonexistent fields.

In particular, anomaly and baseline records must not contain invented network addresses or ports.

Keep evidence bounded and exclude raw packet payloads, secrets, and credentials.

---

## 10. Prompt and Context Budget

Create a dedicated sequence-analysis prompt builder.

Reuse M24's:

- Trusted system instruction boundary.
- `<<<BEGIN_UNTRUSTED_EVIDENCE>>>` boundary.
- Section-priority truncation approach.
- Disclosed dropped-section metadata.
- Narrow citation normalization.
- JSON generation mode.
- Existing `AiService.generate()` path.

Do not duplicate the Ollama HTTP client or add another semaphore.

### 10.1 Configuration changes

The existing M24 configuration is insufficient for a larger structured sequence response.

Update the settings with these target values:

| Setting                 | M24  | M25 target |
| ----------------------- | ---- | ---------- |
| `llm_num_ctx`           | 4096 | 8192       |
| `llm_max_output_tokens` | 1024 | 2048       |
| `llm_max_prompt_chars`  | 8000 | 8000       |

Preserve all existing hard ceilings and configuration validation.

The validator must continue to enforce:

```
output_tokens < num_ctx
```

Add a separate constant:

```
SEQUENCE_EVIDENCE_MAX_CHARS
```

Do not reuse the M24 `ANALYST_EVIDENCE_MAX_CHARS` limit of 5000.

Choose the sequence evidence limit through measured prompt size and the overall prompt ceiling.

Keep the total prompt within the configured `llm_max_prompt_chars`.

The 8192 context setting provides additional room for generation; it does not authorize sending an unbounded prompt.

Measure actual prompt size and generation duration using representative sequences.

### 10.2 Event budgeting

The 5000-character M24 evidence budget is not sufficient for the sequence use case.

At approximately 150–250 characters per event, 5000 characters holds roughly 20–30 compact records, with fewer when event metadata is extensive.

Do not promise 24 events or another fixed count without measuring the serialized evidence.

Calculate event inclusion from actual serialized size.

Keep the anchor alert and the most important relationship evidence.

Disclose omitted events.

### 10.3 Prompt injection protection

All event fields are untrusted.

This includes:

- Hostnames.
- DNS names.
- URLs.
- Device labels.
- Alert descriptions.
- Rule descriptions.
- Other telemetry-derived strings.

The model must be instructed that:

- The backend selected the sequence.
- Event ordering is backend-generated.
- Relationship classifications are backend-generated.
- It must not invent additional events.
- It must not create timestamps.
- It must not infer unsupported relationships.
- It must not interpret missing evidence as inactivity.
- It must not claim causality from temporal proximity.
- It must not turn a hypothesis into a confirmed attack.

Test injection attempts across multiple events, not just the anchor alert.

---

## 11. Structured Sequence Analysis Schema

Create a dedicated structured response schema.

Do not rely on free-text sections for claims that must be validated against event references.

### Required response sections

#### A. Executive summary

A concise summary of the sequence and its evidence limitations.

#### B. Structured timeline

This section must be a structured list, not a free-text chronological paragraph.

Use a schema equivalent to:

```
{
  "timeline": [
    {
      "event_id": "alert:12",
      "statement": "The alert was recorded after the observed connection activity."
    },
    {
      "event_id": "anomaly:8",
      "statement": "An anomaly evaluation was recorded for the same device."
    }
  ]
}
```

Every `event_id` must resolve against the exact supplied sequence reference set.

Do not accept a timeline statement without an event identifier.

Do not allow the model to invent a timestamp in place of the backend timestamp.

The backend owns chronological ordering. The model may explain the significance of the ordered records, but cannot reorder them.

The frontend must render timeline order from the backend sequence, not from model-generated ordering.

#### C. Key observations

Use structured observations.

Each observation must include:

- Statement.
- Supporting event references.

Reuse the M24 `verified_evidence` validation approach where appropriate.

#### D. Relationship analysis

Explain the relationships between events.

Each relationship claim must reference its supporting events and preserve the backend-supplied relationship basis.

#### E. Possible behavioural patterns

Describe possible patterns only where the sequence supports them.

Examples:

- Repeated connection attempts.
- Repeated alerts involving the same device.
- Unusual changes in observed connection behaviour.
- Anomaly evaluations across multiple baseline windows.
- Unusual port activity where the connection records actually support it.

All interpretations must remain hypotheses unless independently established by the source records.

#### F. Changes and anomalies

Use only available anomaly and baseline evidence.

Do not invent baseline comparisons.

#### G. Unknowns and evidence gaps

Explain missing timestamps, retention gaps, unavailable sources, identity limitations, and truncation.

#### H. Recommended investigation steps

Provide read-only recommendations supported by existing application capabilities.

#### I. Assessment limitations

Explain what the sequence does and does not establish.

#### J. Confidence basis

Use qualitative language only.

Do not return numeric confidence percentages.

Base the explanation on:

- Evidence completeness.
- Relationship strength.
- Timestamp quality.
- Source availability.
- Event coverage.
- Truncation.

### 11.1 Output length

M24's per-section 2000-character cap and 20-observation cap must not be applied blindly to a ten-section sequence response.

Design sequence-specific bounded schemas.

Ensure:

- Structured timeline has a defined event cap.
- Observations have a defined count and character cap.
- Relationship claims have a defined count and character cap.
- All text fields have bounded lengths.
- Total response size remains bounded.
- Output token budget is sufficient for the selected schema.

Use the updated 2048-token output limit, but do not assume every model will reliably produce the maximum structured response.

If the model output is incomplete or exceeds limits, reject it safely.

---

## 12. Event Reference Validation

Reuse M24's `_canonical_reference` behaviour.

Keep the same narrow normalization rules:

- One permitted wrapper pair.
- Permitted trailing punctuation.
- No broad normalization that accepts arbitrary text surrounding an identifier.

Create the supplied event reference set from the backend-generated sequence.

Validate every structured reference in:

- Timeline entries.
- Key observations.
- Relationship analysis.
- Possible behavioural patterns.
- Changes and anomalies.
- Recommended investigation claims where they assert a specific event.

Reject references to:

- Unknown alerts.
- Unsupplied anomaly evaluations.
- Unsupplied baseline windows.
- Unsupplied connections.
- Fabricated device identifiers.
- Records outside the supplied sequence.

A valid JSON response is not necessarily a valid evidence-grounded response.

Schema validation and reference validation are mandatory.

The structured timeline must be independently validated. Do not attempt to validate a free-text paragraph by searching for identifiers.

---

## 13. Backend Implementation

Extend the existing analyst implementation without duplicating M23/M24 infrastructure.

Suggested logical components, adapted to the actual repository:

```
app/
  ai/
    analyst/
      evidence.py
      evidence_schemas.py
      prompts.py
      schemas.py
      service.py
      sequence/
        __init__.py
        collector.py
        relationships.py
        ordering.py
        prompts.py
        schemas.py
        service.py
```

### Sequence collector

Responsibilities:

- Retrieve the anchor alert.
- Recover device identity from `alert_evidence`.
- Retrieve bounded alert records.
- Retrieve overlapping connections.
- Retrieve anomaly evaluations by exact `device_key`.
- Retrieve baseline windows by exact `device_key`.
- Track source availability.
- Apply retention awareness.
- Enforce retrieval limits.

### Relationship service

Responsibilities:

- Establish event-specific relationships.
- Use verified identifiers only.
- Preserve relationship provenance.
- Distinguish direct, strong, contextual, and unknown relationships.
- Never use IP matching for anomaly or baseline events.

### Ordering service

Responsibilities:

- Apply correct source timestamp semantics.
- Normalize naive UTC consistently.
- Sort deterministically.
- Handle missing and invalid timestamps.
- Represent connection intervals correctly.
- Avoid converting evidence rows into timeline events.

### Sequence evidence service

Responsibilities:

- Build normalized event objects.
- Apply deterministic truncation.
- Calculate completeness metadata.
- Construct the supplied reference set.
- Validate sequence evidence before generation.

### Sequence analyst service

Responsibilities:

- Build the trusted/untrusted prompt.
- Enforce the sequence evidence limit.
- Reuse `AiService.generate(..., json_mode=True)`.
- Reuse existing concurrency and timeout handling.
- Validate the output schema.
- Validate every event reference.
- Return a structured result.

Do not introduce another LLM client, semaphore, or provider implementation.

---

## 14. API Design

Add a sibling endpoint:

```
POST /api/v1/ai/alerts/{alert_id}/analyze-sequence
```

Place it in the existing AI API router.

### Request

The selected alert ID is the anchor.

Do not accept:

- Client-provided event arrays.
- Arbitrary evidence.
- Database query expressions.
- Client-controlled device identities.
- Model names.
- Ollama URLs.
- System prompts.
- Shell commands.
- Tool execution instructions.

Use server-side time-window and evidence limits.

### Response

Return:

- Anchor alert ID.
- Sequence window.
- Backend-ordered event list.
- Event references.
- Relationship metadata.
- Source availability.
- Completeness metadata.
- Truncation metadata.
- Structured AI analysis.
- Model identifier.
- Generation duration.
- Output token count.
- Completion reason.
- Fixed advisory disclaimer.

The backend timeline order is authoritative.

### Error handling

Reuse M24's `_to_api_error` only for actual AI generation failures.

Existing AI failure reasons are:

- `disabled`
- `busy`
- `invalid_prompt`
- `model_missing`
- `timeout`
- `provider_error`
- `invalid_response`

Do not add sequence construction failures to this AI failure vocabulary.

A missing or unusable anchor timestamp is a sequence validation problem, not an LLM failure.

Handle it directly in the route or sequence service with an appropriate 400 or 422 response.

Suggested mapping:

| Situation                                  | Expected response                                                                                |
| ------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| Alert not found                            | 404                                                                                              |
| Invalid alert ID                           | Existing validation response                                                                     |
| Missing or invalid anchor timestamp        | 422                                                                                              |
| No usable related events                   | Controlled insufficient-evidence response                                                        |
| AI disabled                                | Existing AI error mapping                                                                        |
| Ollama unavailable                         | Existing AI error mapping                                                                        |
| Model missing                              | Existing AI error mapping                                                                        |
| Generation timeout                         | Existing AI error mapping                                                                        |
| Generation slot busy                       | 409                                                                                              |
| Invalid JSON or schema                     | Existing invalid-response handling                                                               |
| Invalid event reference                    | Existing invalid-response handling                                                               |
| Prompt budget cannot fit required evidence | 400 or 422                                                                                       |
| Source retrieval failure                   | Explicit availability result or controlled failure if the minimum evidence cannot be established |

Preserve M23 and M24 endpoint behaviour.

Do not change the existing single-alert endpoint.

---

## 15. Frontend Integration

Extend the existing alert detail interface.

Reuse:

- `useAiStatus`
- `useAction`
- Existing AI service conventions
- Existing response and error types
- Existing alert detail components

Add an operator-triggered action:

**Analyze Event Sequence**

Place it alongside the M24 single-alert analysis capability.

`useAction` already prevents re-entry. Preserve this behaviour rather than implementing a duplicate request-locking mechanism.

### Display requirements

Show:

1. Executive Summary.
2. Backend-ordered Timeline.
3. Key Observations.
4. Relationship Analysis.
5. Possible Behavioural Patterns.
6. Changes and Anomalies.
7. Unknowns and Evidence Gaps.
8. Recommended Investigation Steps.
9. Evidence Completeness.
10. Assessment Limitations.

### Timeline rendering

Render the event list in backend-supplied order.

Each entry should display:

- Event timestamp.
- Event type.
- Event reference.
- Event-specific summary.
- Relationship strength.
- Relationship basis.

Clearly distinguish:

- Directly linked events.
- Strongly related events.
- Contextual events.
- Unknown relationships.
- Verified observations.
- AI-generated hypotheses.

Do not display AI hypotheses as confirmed alerts.

### Availability and errors

Reuse the four existing AI states:

- `disabled`
- `unreachable`
- `model_missing`
- `ready`

Do not introduce another AI health state.

Display:

- Loading.
- Successful analysis.
- Insufficient sequence evidence.
- Missing timestamps.
- Incomplete source coverage.
- Truncated sequence.
- Busy generation slot.
- Runtime unavailable.
- Invalid analysis.

The frontend must never change detection, alert, correlation, or risk data.

Do not implement the M26 investigation dashboard.

---

## 16. Privacy and Security

Maintain the local-first architecture.

Mandatory requirements:

- Existing local Ollama runtime only.
- No cloud inference.
- No external telemetry.
- No unrestricted database access for the model.
- No filesystem access.
- No shell execution.
- No tool calling.
- No credential exposure.
- No raw prompt logging.
- No raw response logging.
- Bounded retrieval.
- Bounded prompt.
- Bounded response.
- Operator-triggered analysis.

Keep telemetry untrusted.

Test prompt injection attempts across multiple sequence events.

The LLM must not connect to:

- Packet capture.
- Packet processing.
- Detection workers.
- Alert creation.
- Correlation workers.
- Risk scoring.
- Behavioural baseline workers.
- ML training or anomaly evaluation.

Sequence analysis is advisory only.

---

## 17. No Detection or Risk Changes

M25 must not modify:

- Detection rules.
- Alert severity.
- Alert status.
- Alert records.
- Correlation results.
- Risk scores.
- Baseline calculations.
- ML training.
- Anomaly evaluations.
- Packet capture.
- Packet processing.
- Network blocking.
- Firewall configuration.
- Incident remediation.

The AI may interpret available records but must never change them.

Do not create new confirmed alerts from AI-generated hypotheses.

---

## 18. Persistence Scope

Keep sequence analysis transient in M25 unless an additive persistence change is technically unavoidable and separately justified.

Do not introduce permanent investigation history.

Do not store raw prompts or raw model output.

M26 owns the full AI Investigation Dashboard and investigation-history experience.

---

## 19. Testing Requirements

### 19.1 Actual persistence inventory tests

Seed real persisted records through the application's actual persistence path.

Verify retrieval for:

- Alerts.
- Connections.
- Anomaly evaluations.
- Baseline windows.

Verify that:

- `alert_evidence` rows are attributes, not timeline events.
- Multiple evidence rows do not create duplicate alert events.
- Findings are reported as unavailable historical records.
- Correlation is reported as volatile/unavailable for historical reconstruction.
- The unwritten legacy behavioural baseline table is not treated as an active source.
- Packets are not included as timeline events.

Do not use a mocked sequence collector for this mandatory test.

### 19.2 Device identity tests

Test:

1. MAC-first device ID recovered from alert evidence.
2. IP-key device ID recovered from alert evidence.
3. Missing device evidence.
4. Invalid device evidence JSON.
5. Multiple device evidence rows with different roles.
6. Missing `source_device_id` and `destination_device_id` on `Alert.from_record`.
7. Exact anomaly `device_key` join.
8. Exact baseline `device_key` join.
9. Device identity unavailable.
10. No fabricated IP-to-MAC conversion.

### 19.3 Connection tests

Test:

1. Connection starting inside the window.
2. Connection starting before the window and ending inside it.
3. Connection overlapping the entire window.
4. Connection ending before the window.
5. Connection with null `end_time`.
6. Connection starting after the window.
7. Missing connection identifier on the alert.
8. Explicit connection identifier where available.
9. Verified device foreign-key mapping.
10. Unverified device mapping.

Prove that the overlap query does not miss connections that began before the window.

### 19.4 Event-specific relationship tests

Test:

- Direct alert relationships.
- Exact device-key anomaly relationships.
- Exact device-key baseline relationships.
- Verified connection device relationships.
- Explicit connection ID where available.
- Shared IP address as contextual evidence only where the source supports it.
- Temporal proximity without a verified relationship.
- Different devices.
- Unknown identity.
- Unavailable correlation.
- Failed source retrieval.

Verify that anomaly and baseline records never receive invented addresses, ports, or peers.

### 19.5 Timestamp and ordering tests

Test:

1. Naive UTC timestamps.
2. API rendering with `+00:00`.
3. Correct source timestamp selection.
4. Stable tie-breaking.
5. Missing timestamps.
6. Invalid timestamps.
7. Connection start/end representation.
8. Evidence row write time not used as alert observation time.
9. Packet timestamps not accidentally used as alert timestamps.
10. Duplicate evidence rows not creating timeline events.

### 19.6 Retention and completeness tests

Test:

- Alerts beyond the baseline retention window.
- Connections without configured expiry.
- Anomaly records beyond 30 days.
- Baseline windows beyond 7 days.
- Empty sources.
- Unavailable sources.
- Failed sources.
- Identity unavailable.
- Event count limits.
- Evidence size limits.
- Truncation.
- Anchor preservation.
- Category-level truncation disclosure.
- Undated records.

Verify that missing baseline data after seven days is described as a retention limitation, not inactivity.

### 19.7 Prompt and schema tests

Test:

- Trusted/untrusted boundaries.
- Injection attempts in multiple events.
- Sequence evidence budget.
- Prompt character ceiling.
- Output token ceiling.
- Structured timeline schema.
- Timeline event references.
- Observation event references.
- Relationship references.
- Invalid references.
- Fabricated timestamps.
- Fabricated event identifiers.
- Incomplete JSON.
- Invalid structured output.
- Output exceeding limits.
- Section-specific character limits.

Verify that a free-text timeline cannot bypass reference validation.

### 19.8 API regression tests

Test:

- Successful sequence analysis.
- Missing anchor alert.
- Invalid alert ID.
- Missing anchor timestamp.
- Insufficient related evidence.
- AI disabled.
- Ollama unavailable.
- Model missing.
- Generation timeout.
- Generation slot busy.
- Invalid JSON.
- Invalid schema.
- Invalid event reference.
- Prompt budget exceeded.
- Client-supplied evidence ignored.
- Client cannot override model or provider.
- Existing M23 endpoints unchanged.
- Existing M24 single-alert analysis unchanged.

### 19.9 Frontend tests

Test:

- Sequence action visibility.
- AI status gating.
- Request initiation.
- Duplicate request prevention.
- Loading state.
- Backend ordering preserved.
- Timeline references rendered.
- Relationship basis rendered.
- Contextual event distinction.
- Missing timestamps.
- Retention gaps.
- Truncated sequence.
- Insufficient evidence.
- Busy generation.
- Runtime unavailable.
- Invalid response.

### 19.10 Live Ollama integration

Run a real sequence analysis using:

- The configured local Ollama runtime.
- The configured installed model, such as `llama3.2:3b` if still available.
- A seeded anchor alert.
- Actual persisted related alerts, connections, anomalies, and baseline windows where available.
- The real sequence collector.
- The real relationship classifier.
- The real ordering service.
- The real prompt builder.
- The real JSON generation and validators.

Verify:

- Event selection.
- Device identity recovery.
- Correct source-specific joins.
- Correct chronological order.
- Structured JSON validity.
- Timeline citation validity.
- Source availability.
- Retention limitations.
- Truncation disclosure.
- Generation duration.
- Output token count.

Do not claim semantic accuracy, attack detection accuracy, or malicious classification reliability based on a single live run.

---

## 20. Full Regression

Run the complete M0–M24 regression suites.

Include:

- Backend tests.
- Security regression tests.
- API tests.
- Frontend tests.
- Type checking.
- Linting.
- Formatting.
- Production build.
- M23 AI Configuration.
- M24 single-alert analysis.
- Monitoring APIs.
- Dashboard APIs.

Verify that:

- Existing AI status behaviour remains unchanged.
- Existing single-alert analysis works.
- Monitoring continues when Ollama is disabled.
- Monitoring continues when Ollama is stopped.
- Monitoring continues when the configured model is missing.
- Sequence analysis failure cannot interrupt monitoring.
- Alert and risk records remain unchanged before and after analysis.

Report exact pass, fail, error, and skip counts.

---

## 21. Documentation

Create:

```
docs/29_M25_Intelligent_Log_Sequence_Analysis.md
```

Verify the existing documentation numbering before creating the file.

Document:

1. M25 objective.
2. Actual event inventory.
3. Supported and excluded event sources.
4. Persistence and retention behaviour.
5. Device identity recovery.
6. Connection relationship limitations.
7. Source-specific relationship rules.
8. Timestamp semantics.
9. Connection interval retrieval.
10. Chronological ordering.
11. Duplicate handling.
12. Completeness and truncation.
13. Prompt and context budgets.
14. Structured response schema.
15. Event reference validation.
16. API contract.
17. Frontend workflow.
18. Privacy and security.
19. Test instructions.
20. Live Ollama results.
21. Performance measurements.
22. Known limitations.
23. M26 scope.

Do not overwrite M23 or M24 milestone documentation.

---

## 22. Explicitly Out of Scope

Do not implement:

- Persistent investigation history.
- Full AI investigation dashboard.
- Long-term AI memory.
- Autonomous incident response.
- Automatic alert creation from AI hypotheses.
- Automatic blocking.
- Firewall integration.
- Cloud LLM APIs.
- Model fine-tuning.
- Model training.
- Automatic model downloads.
- Unbounded historical queries.
- Arbitrary client-supplied event sequences.
- Historical reconstruction of volatile findings.
- Historical reconstruction of volatile incidents.
- Packet-level timeline analysis.
- New detection rules.
- Changes to risk scoring.

M26 remains responsible for the full AI Investigation Dashboard.

---

## 23. Completion Criteria

M25 is complete only when:

- Actual repository and source models have been inspected.
- Event inventory is documented.
- Only the four supported timeline event categories are included.
- Findings and incidents are not fabricated as historical events.
- Alert evidence rows are not independent timeline events.
- Device identity is recovered through `alert_evidence`.
- Anomaly and baseline joins use exact `device_key`.
- Anomaly and baseline records contain no invented network fields.
- Connection interval retrieval uses correct overlap logic.
- Connection ID limitations are respected.
- Timestamp semantics are correct for each source.
- Naive UTC is normalized and rendered as `+00:00`.
- Ordering is deterministic.
- Missing timestamps are handled honestly.
- Retention gaps are disclosed.
- Sequence retrieval is bounded.
- Truncation is deterministic and disclosed.
- A separate sequence evidence budget exists.
- Context and output configuration is updated and validated.
- Timeline output is structured.
- All timeline references are independently validated.
- Other factual event claims are reference-validated.
- Prompt injection protections are tested.
- Existing M23 generation infrastructure is reused.
- No second semaphore or Ollama client is introduced.
- API behaviour is tested.
- Frontend timeline is backend-ordered.
- M24 remains functional.
- Detection and risk logic remain unchanged.
- Real persistence inventory tests pass.
- Live Ollama sequence test is executed.
- Full regression passes.
- Documentation is complete.

Only after all required gates pass, create:

```
git tag -a v0.0.25 -m "M25: Intelligent Log and Sequence Analysis"
```

Do not create the tag if implementation or verification remains incomplete.

---

## 24. Final Implementation Report

Provide a detailed completion report containing:

1. Implementation summary.
2. Actual event inventory.
3. Supported and excluded event sources.
4. Device identity recovery implementation.
5. Relationship classification.
6. Connection overlap query implementation.
7. Timestamp handling.
8. Ordering and deduplication.
9. Retention behaviour.
10. Completeness and truncation.
11. Prompt and context configuration.
12. Structured response schema.
13. Citation validation.
14. Backend files created and modified.
15. Frontend files created and modified.
16. Database migrations or indexes, if any.
17. API changes.
18. Security and privacy controls.
19. Exact automated test counts.
20. Live Ollama results.
21. Performance measurements.
22. Full regression results.
23. Known limitations.
24. Confirmation that detection and risk logic remained unchanged.
25. Commit and tag details.

Distinguish implemented, partially implemented, skipped, and untested functionality.

Do not claim independent verification unless the relevant tests were actually executed.

---

# Final Engineering Principle

M25 must produce a trustworthy chronological sequence from persisted security records.

The backend determines which records exist, what their timestamps mean, and which relationships are supported.

The AI explains the supplied sequence without inventing missing history or strengthening uncertain relationships.

**One alert with multiple evidence rows is still one timeline event. An anomaly without a device-key match is not a related anomaly. A connection that overlaps the window must not be missed. A missing baseline after its retention period is not evidence of inactivity.**

Preserve those distinctions throughout implementation.
