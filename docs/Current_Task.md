# M26 — Investigation Persistence and Backend API
## Implementation Specification — v0.0.26

**Project:** NetWatch AI  
**Target version:** v0.0.26  
**Required baseline:** v0.0.25  
**Milestone:** M26  
**Scope:** Backend persistence, investigation lifecycle, REST APIs, saved AI analysis records, backend tests, and documentation.

---

# 1. Objective

Implement the backend foundation for a persistent investigation management system in NetWatch AI.

M26 must allow an operator to:

1. Create an investigation from an existing alert.
2. Create an investigation independently when appropriate.
3. Retrieve and manage investigations.
4. Associate relevant alerts, connections, anomaly evaluations, baseline windows, and devices with an investigation.
5. Add, retrieve, edit, and delete investigation notes.
6. Run existing M24 alert analysis and M25 sequence analysis for an investigation's associated alert.
7. Persist successful AI analysis results for future retrieval.
8. Retrieve previously saved analysis without invoking the LLM again.
9. Maintain investigation history across application restarts.

This milestone is strictly a backend milestone.

**Do not implement the React investigation dashboard or analysis comparison in M26.**

The implementation must reuse existing M24 and M25 functionality rather than creating another AI generation architecture.

The LLM remains advisory-only. Investigations and saved analyses must never change packet capture, detections, alert severity, alert status, correlation, ML evaluations, baselines, or risk scoring.

# 2. Mandatory Repository Inspection

Before modifying code, inspect the actual repository.

Do not assume that the documentation perfectly reflects the implementation.

Inspect at minimum:

### Backend architecture
- `app/api/v1/`
- `app/models/`
- `app/repositories/`
- `app/services/`
- `app/database/`
- `app/database/upgrade.py`
- `app/database/init_db.py`
- `app/core/settings.py` or the actual settings module
- Existing API error-code definitions
- Existing pagination utilities
- Existing transaction and session-management conventions

### Existing AI implementation
- M23 shared AI service and provider abstraction.
- M24 `AlertAnalyst`, `AnalysisResult`, `AlertAnalysis`, `EvidenceSet`, and evidence-building implementation.
- M25 `SequenceAnalyst`, `SequenceAnalysis`, `AiSequenceData`, event collector, and sequence evidence implementation.
- `app/api/v1/ai.py`
- `get_analyst` and `get_sequence_analyst` dependency factories.
- Existing AI status and concurrency handling.

### Existing persistence conventions
- Alert repository and model.
- Connection repository and model.
- Anomaly evaluation repository and model.
- Baseline window repository and model.
- Existing database upgrade functions.
- Existing retention sweeper.
- Existing database session factories.

### Existing API and tests
- API contract tests, particularly `test_api_contract.py`.
- `COLLECTION_URLS`.
- `EXPECTED_PREFIXES`.
- `ErrorCode` definitions and distinctness tests.
- Existing CRUD, pagination, error-response, and repository test patterns.

### Frontend inspection

Although frontend implementation is out of scope, inspect the existing API and frontend conventions sufficiently to design stable API contracts for M27.

Do not modify the frontend in M26 unless a backend-generated API contract or shared type requires a narrowly justified change. Explain any such change.

## Repository inspection report

Before implementation, record:

- Actual project structure.
- Existing database and migration mechanism.
- Existing API conventions.
- Actual M24 and M25 response structures.
- Existing error-code and pagination conventions.
- Existing settings conventions.
- Any differences between this specification and the actual code.

Resolve discrepancies using repository evidence, not assumptions.

# 3. Architecture and Data Model

Create four new persistent tables.

1. `investigations`
2. `investigation_links`
3. `investigation_notes`
4. `investigation_analyses`

Use the project's existing ORM, naming, timestamp, ID, and database conventions.

Do not introduce Alembic or another migration framework.

Use the existing `create_all` mechanism and idempotent upgrade functions registered through `init_db.py`.

New tables should be created through the existing initialization mechanism. Upgrade functions must tolerate missing tables and repeated execution.

## 3.1 Investigations

The `investigations` table should contain the equivalent of:

- Stable investigation ID.
- Title.
- Optional description.
- Status.
- Priority.
- Optional primary alert ID.
- Created timestamp.
- Updated timestamp.
- Nullable `archived_at` timestamp.

Requirements:

- Use the repository's existing ID conventions.
- Validate title and description lengths.
- Validate priority against a defined set of supported values.
- The primary alert must reference an existing alert.
- An investigation may exist without a primary alert if the existing architecture supports that workflow.
- Deleting or updating an associated alert must not silently corrupt investigation history.
- Use appropriate foreign-key behavior and indexes.

Do not introduce an arbitrary numeric confidence field.

## 3.2 Investigation status lifecycle

Use exactly these four statuses:

- `open`
- `in_progress`
- `under_review`
- `closed`

Archival is represented separately by nullable `archived_at`. Do not add `archived` as a fifth status.

Implement:

`app/investigations/status.py`

Follow the established patterns in:

- `app/alerts/status.py`
- `app/correlation/status.py`

Use:

- Module-level `VALID_TRANSITIONS`.
- `validate_transition`.
- `InvalidTransition`.
- Explicit unit tests for allowed and rejected transitions.

Initial transition path:

```text
open
  |
  v
in_progress
  |
  v
under_review
  |
  v
closed
```

Do not permit arbitrary status assignment through a generic update endpoint.

Use explicit transition actions and validate every transition.

Do not implement reopening of closed or archived investigations in M26. This is an intentional lifecycle decision, not an unfinished optional feature.

### Archival

- Keep `archived_at` nullable.
- Archiving must be an explicit operator action.
- Only allow archiving a closed investigation.
- Do not create an `archived` status.
- Do not implement unarchiving or reopening.
- Archived investigations remain retrievable through an explicitly supported query/filter.
- Archiving must not delete notes, links, or analyses.

If the repository's conventions suggest a different explicit archive operation, document the reason before implementation.

## 3.3 Investigation links

The `investigation_links` table associates an investigation with existing NetWatch AI records.

Support only link types backed by actual persistent records:

- `alert`
- `connection`
- `anomaly_evaluation`
- `baseline_window`
- `device`, only if a stable persistent device identifier exists and can be verified in the repository.

Every link should contain:

- Link ID.
- Investigation ID.
- Link type.
- Referenced record ID or stable key.
- Relationship strength.
- Optional operator description.
- Creation timestamp.

Reuse the established relationship vocabulary:

- `direct`
- `strong`
- `contextual`
- `unknown`

Do not invent relationship strength or automatically promote contextual relationships to direct relationships.

### Important data-integrity restrictions

**Investigations link to alerts, not incidents.**

`CorrelatedIncident` belongs to the in-memory `IncidentRegistry`. It is bounded and lost on application restart. A persistent foreign key or durable incident link would be misleading.

Do not create an incident link type.

**Do not use IP-to-MAC inference.**

Reuse M25 identity-resolution conventions. Do not infer a MAC identity from an IP address.

Only associate records when their identity or relationship can be verified using the existing data model.

### Duplicate links

Prevent accidental duplicate links to the same record within one investigation.

Use an appropriate unique constraint or equivalent repository-level protection.

Return a meaningful conflict response for duplicate links.

## 3.4 Investigation notes

The `investigation_notes` table should contain:

- Note ID.
- Investigation ID.
- Note content.
- Created timestamp.
- Updated timestamp.

There is currently no authentication system.

Therefore:

- Do not invent user identities.
- Do not add fake author IDs.
- Add author information only if a real authenticated identity mechanism is discovered and already supported.
- Validate note length using configuration.
- Reject empty or whitespace-only notes.
- Preserve note creation and update timestamps.

## 3.5 Investigation analyses

The `investigation_analyses` table stores successful M24 and M25 analysis results.

Suggested fields:

- Analysis ID.
- Investigation ID.
- Analysis type (`alert` or `sequence`).
- Associated alert ID.
- Model name.
- Generated timestamp.
- Persisted result payload.
- Snapshot version.
- Creation timestamp.

Use a JSON-compatible representation consistent with the existing database implementation.

The saved result must contain the information needed to reproduce what the operator saw and what evidence was supplied to the model.

### Critical rule: do not invent a second evidence snapshot mechanism

Persist the existing M24/M25 response data and its evidence/event information.

Use a versioned snapshot representation, for example:

`snapshot_version = 1`

Do not independently rebuild evidence from the database during persistence.

Do not replace old evidence with newly retrieved records when an operator opens a saved analysis.

Do not silently remove unavailable or expired evidence from a saved result.

# 4. Required M24 Integration Change

The repository review identified an important limitation in M24.

M25 already exposes `AiSequenceData.events`, which contains the bounded event list supplied to the model.

M24 does not currently expose the full `EvidenceSet` supplied to the model through `AiAnalysisData` or `AnalysisResult`.

M26 must make a small, explicitly scoped M24 change.

## Requirements

1. Extend `AnalysisResult` to expose the actual `EvidenceSet` or its rendered evidence records.
2. Preserve the exact evidence that was supplied to the model.
3. Include the existing evidence completeness and dropped-section information.
4. Ensure the result carries `generated_at`.
5. Move timestamp ownership into the analysis result rather than generating it independently in the API route.
6. Preserve existing M24 response semantics.
7. Keep any public response-contract change additive and backwards-compatible wherever possible.
8. Do not rebuild the evidence independently during persistence.

The saved M24 result must preserve:

- The structured `AlertAnalysis`.
- The actual supplied evidence records.
- Evidence completeness metadata.
- Dropped sections.
- Model information.
- Generated timestamp.
- Snapshot version.

The implementation must clearly distinguish:

- Evidence supplied to the model.
- Evidence cited by the model.
- Evidence that was unavailable or omitted.

These are not interchangeable.

Add tests proving that the persisted M24 snapshot contains the evidence supplied to the model, not merely the evidence the model chose to cite.

## M25 integration

Reuse the existing M25 response structure.

Persist the actual `AiSequenceData.events` and relevant metadata, including:

- Event IDs.
- Event statements.
- Event timestamps.
- Relationship information.
- Device identity and basis.
- Source availability.
- Completeness information.
- Truncation metadata.
- Dropped event information.
- Window information.
- Generated timestamp.
- Model information.

Do not invoke a second event collector to create a separate snapshot.

# 5. Critical SQLite Transaction-Safety Requirement

This is a release-blocking requirement.

M24/M25 generation can take approximately 20 seconds or longer.

The application uses SQLite for packet persistence, connection updates, baselines, anomaly evaluations, alerts, and retention operations.

**Never hold a database session or write transaction open during LLM generation.**

Required execution sequence:

1. Validate the investigation and associated alert.
2. Load the minimum required investigation context.
3. Close any database session used for validation or lookup.
4. Invoke the existing M24 or M25 analysis service outside any database transaction.
5. Wait for generation to finish.
6. If generation succeeds, open a new short-lived database session.
7. Insert the completed analysis record.
8. Commit.
9. Close the session.

The LLM generation call must not be wrapped inside a transaction that remains open for the duration of generation.

The existing AI services may open their own short-lived sessions internally. Reuse their existing session-management behavior.

Do not modify `AiService`, its `BoundedSemaphore`, or its provider concurrency design to implement M26.

### Persistence failure

If AI generation succeeds but persistence fails:

- Return an explicit persistence error.
- Do not claim that the analysis was saved.
- Do not silently discard the distinction between generation success and persistence success.
- Do not corrupt or overwrite previously saved analyses.
- Ensure the transaction is rolled back safely.
- Log only safe operational metadata, not prompts or raw model responses.

Test this failure path.

# 6. Retention Policy and Resource Limits

The repository has an established bounded-retention principle for long-lived collections.

M26 must explicitly document its retention decision.

For this milestone, use the following policy:

**Investigation records are operator-authored records and are not automatically deleted by the retention sweeper.**

This is a deliberate policy similar to the existing persistent alert-history approach.

Consequences:

- Investigations are retained until an explicit future operator deletion capability is designed.
- Notes remain with their investigation.
- Links remain with their investigation.
- Saved analyses remain with their investigation.
- Archiving does not delete data.
- No automatic deletion of investigations or saved analyses is introduced in M26.

Document this decision in the M26 design document and the relevant retention documentation.

Do not silently add a cleanup job.

## Required settings

Add settings following existing naming and validation conventions:

```text
investigation_default_page_size
investigation_max_page_size
investigation_note_max_chars
investigation_max_links
investigation_snapshot_max_chars
```

Requirements:

- Defaults must be reasonable for local deployment.
- Maximum page size must be enforced.
- Note length must be validated before persistence.
- Link count must be enforced per investigation.
- Snapshot size must be checked before persistence.
- Invalid configuration must fail through the existing settings-validation mechanism.

Do not invent a second pagination implementation. Reuse the existing pagination utilities.

### Snapshot size behavior

The persisted snapshot must be bounded.

If a complete snapshot exceeds the configured limit:

- Do not silently truncate it.
- Do not save an incomplete snapshot while presenting it as complete.
- Return a clear persistence or validation error.
- Preserve the fact that generation succeeded but persistence did not.

The default should be selected after examining actual M24/M25 payload sizes and the repository's local resource constraints.

# 7. API Design

Follow existing API naming, dependency injection, response envelopes, pagination, and error conventions.

Do not introduce a generic PATCH-based mutation pattern. Existing API mutations use explicit POST actions.

The following are conceptual API requirements. Adjust exact route details to match actual repository conventions, documenting any changes.

## 7.1 Investigation collection

```text
POST /api/v1/investigations
GET  /api/v1/investigations
```

Creation should support:

- Title.
- Optional description.
- Optional priority.
- Optional primary alert ID.

Allow explicit creation from an existing alert.

Do not automatically create an investigation for every alert.

Allow multiple investigations to reference the same alert. Re-investigation is a legitimate workflow.

Do not impose a partial unique index limiting an alert to one investigation.

The API may return an informational indication that another investigation already references the same alert, but must not block creation.

List requirements:

- Pagination.
- Status filtering.
- Priority filtering.
- Archived/non-archived filtering.
- Optional primary-alert filtering.
- Stable ordering.
- Bounded page size.

## 7.2 Investigation detail and updates

```text
GET  /api/v1/investigations/{investigation_id}
POST /api/v1/investigations/{investigation_id}/update
```

The update action may modify:

- Title.
- Description.
- Priority.
- Primary alert, subject to validation.

It must not accept an arbitrary status string.

Validate all fields and preserve timestamps.

## 7.3 Explicit lifecycle actions

```text
POST /api/v1/investigations/{investigation_id}/start
POST /api/v1/investigations/{investigation_id}/submit-for-review
POST /api/v1/investigations/{investigation_id}/close
POST /api/v1/investigations/{investigation_id}/archive
```

Each action must:

- Load the current status.
- Validate the transition.
- Apply the transition atomically.
- Update timestamps.
- Return a meaningful error for invalid transitions.

Archiving must only be permitted for a closed investigation.

Do not implement reopening.

## 7.4 Investigation links

```text
POST   /api/v1/investigations/{investigation_id}/links
GET    /api/v1/investigations/{investigation_id}/links
DELETE /api/v1/investigations/{investigation_id}/links/{link_id}
```

Validate:

- Investigation exists.
- Referenced record exists.
- Link type is supported.
- Relationship strength is valid.
- Duplicate link does not exist.
- Per-investigation link cap is not exceeded.

Never accept incident links.

## 7.5 Investigation notes

```text
POST   /api/v1/investigations/{investigation_id}/notes
GET    /api/v1/investigations/{investigation_id}/notes
POST   /api/v1/investigations/{investigation_id}/notes/{note_id}/update
DELETE /api/v1/investigations/{investigation_id}/notes/{note_id}
```

Requirements:

- Validate note content.
- Enforce configured character limits.
- Verify note ownership through investigation association.
- Return a not-found error when the note does not belong to the requested investigation.
- Use stable ordering and pagination where needed.

## 7.6 Analysis generation and persistence

Reuse existing M24/M25 generation paths.

Provide investigation-scoped endpoints equivalent to:

```text
POST /api/v1/investigations/{investigation_id}/alerts/{alert_id}/analyze
POST /api/v1/investigations/{investigation_id}/alerts/{alert_id}/analyze-sequence
```

Requirements:

- Alert must exist.
- Investigation must exist.
- Alert must be linked to the investigation, or the endpoint must perform an explicitly documented and validated association operation.
- Reuse `get_analyst` and `get_sequence_analyst`.
- Reuse the shared AI service.
- Do not create another provider or generation semaphore.
- Do not create a second prompt-generation pipeline.
- Do not change M24/M25 evidence-selection semantics.
- Save only successful, schema-valid analysis results.
- Failed generation must not create a successful analysis record.
- Database persistence must occur only after generation, in a new short-lived session.

Do not make an LLM call merely because an investigation is retrieved.

## 7.7 Saved analysis retrieval

```text
GET /api/v1/investigations/{investigation_id}/analyses
GET /api/v1/investigations/{investigation_id}/analyses/{analysis_id}
```

Requirements:

- Return saved records without invoking Ollama.
- Preserve original generated timestamps.
- Preserve original model information.
- Preserve the saved evidence/event snapshot.
- Preserve snapshot version.
- Support pagination for analysis history.
- Ensure an analysis cannot be retrieved through another investigation's ID.

Opening a saved analysis must never silently regenerate it.

# 8. Analysis Comparison — Explicitly Out of Scope

Do not implement analysis comparison in M26.

Do not add:

- Comparison services.
- Comparison API endpoints.
- Comparison UI.
- AI-generated comparison.
- A third LLM generation path.

This functionality belongs to M28.

Important compatibility constraints for M28:

- M25-to-M25 comparison may use deterministic event-ID set differences.
- M24-to-M24 comparisons must not call cited references "all observed events". At most, they may compare model-cited references and prose/completeness metadata.
- M24-to-M25 comparison must be rejected with HTTP 422.
- Numeric confidence comparison is prohibited because M24/M25 use `confidence_basis`, not numeric confidence.

Do not implement any of these comparison features in M26.

# 9. Error Handling and API Contract Tests

Follow existing error-response conventions.

Add distinct error codes where required:

```text
INVESTIGATION_NOT_FOUND
ANALYSIS_NOT_FOUND
NOTE_NOT_FOUND
LINK_NOT_FOUND
INVALID_INVESTIGATION_TRANSITION
```

Add any additional error codes only when justified by existing patterns.

Ensure all error-code values remain unique.

Update:

- `COLLECTION_URLS`
- `EXPECTED_PREFIXES`
- `ErrorCode`
- API contract tests
- Error-code distinctness tests

Register:

```text
/api/v1/investigations
```

as a collection endpoint with the correct expected route prefix.

Test the new API endpoints using the same contract-testing conventions as the existing API.

Do not introduce a new API mutation convention without documenting and justifying it.

# 10. Security and Privacy

M26 must preserve the project's local-first security model.

Requirements:

- No cloud LLM integration.
- No paid API.
- No external telemetry.
- No automatic model downloads.
- No shell execution.
- No filesystem access by the model.
- No model tool calling.
- No autonomous response or remediation.
- No automatic firewall changes.
- No automatic blocking.
- No modification to detection logic.
- No modification to alert severity or risk scores.

The model must continue receiving only the bounded data explicitly supplied by M24/M25.

Investigation notes are operator-provided untrusted content.

Never treat note contents as trusted system instructions.

If notes are included in future AI analysis, they must be explicitly bounded and clearly delimited as untrusted data. Do not silently add notes to M24/M25 prompts in M26.

Do not log:

- Full prompts.
- Raw model responses.
- Sensitive evidence payloads.
- Credentials.
- Local filesystem paths unnecessarily.

Log safe operational metadata such as:

- Investigation ID.
- Analysis type.
- Model identifier.
- Duration.
- Success/failure category.
- Persistence outcome.

Do not expose internal exception traces through API responses.

# 11. Database Integrity and Performance

Requirements:

- Use appropriate foreign keys.
- Use indexes for investigation ID, status, timestamps, and relevant lookup columns.
- Avoid unbounded queries.
- Use pagination for collection endpoints.
- Apply configured per-investigation link limits.
- Keep notes and analysis payloads bounded.
- Avoid N+1 query patterns.
- Use transactions for short persistence operations.
- Do not hold write transactions during model generation.
- Ensure failed writes roll back cleanly.
- Ensure existing monitoring and packet capture continue when AI is disabled or unavailable.

Do not modify existing packet-retention, baseline-retention, anomaly-retention, or alert behavior.

Do not introduce additional background workers or periodic tasks unless a demonstrated requirement makes them necessary.

# 12. Testing Requirements

Add focused tests for each layer.

## 12.1 Status tests

Test:

- Initial status.
- Every allowed transition.
- Every rejected transition.
- Invalid status values.
- Closed investigation cannot be reopened.
- Archived investigation cannot be reopened.
- Archiving an open investigation is rejected.
- Archiving a closed investigation succeeds.
- Repeated archive behavior is deterministic.

## 12.2 Repository tests

Test:

- Investigation creation.
- Investigation retrieval.
- Investigation update.
- Status persistence.
- Archival timestamp persistence.
- Link creation and retrieval.
- Duplicate-link rejection.
- Link deletion.
- Note creation, update, retrieval, deletion.
- Analysis persistence and retrieval.
- Pagination.
- Foreign-key behavior.
- Transaction rollback.
- Persistence across database/application restart.

## 12.3 Service tests

Test:

- Creating an investigation from an alert.
- Creating an investigation without an alert, if supported.
- Multiple investigations referencing one alert.
- Invalid alert references.
- Invalid link references.
- Link count limit.
- Note character limit.
- Snapshot character limit.
- Analysis association validation.
- Failed AI generation does not save an analysis.
- Successful AI generation is persisted.
- Persistence failure after generation is reported accurately.
- Retrieval of a saved analysis does not call Ollama.

## 12.4 M24 snapshot tests

Test:

- Actual `EvidenceSet` is exposed through `AnalysisResult`.
- The snapshot includes the evidence supplied to the model.
- Evidence completeness is preserved.
- Dropped sections are preserved.
- Model-generated citations are not substituted for the complete evidence list.
- `generated_at` is owned by the analysis result.
- Existing M24 API behavior remains backwards-compatible or changes only additively.

## 12.5 M25 snapshot tests

Test:

- Actual `AiSequenceData.events` are persisted.
- Event IDs are preserved.
- Event order is preserved.
- Relationship classifications are preserved.
- Source availability is preserved.
- Truncation and dropped-event metadata are preserved.
- Device identity and identity basis are preserved.
- Generated timestamp and model information are preserved.

## 12.6 SQLite concurrency and transaction tests

These are mandatory.

Test that:

1. Analysis generation begins without an open persistence transaction.
2. The database is not held in a write transaction while the model generates.
3. A separate short-lived session is opened for persistence after generation.
4. A persistence exception rolls back the insert.
5. Existing monitoring/database operations are not blocked by a transaction held during LLM generation.

Use controlled mocks or synchronization barriers where necessary.

Do not use arbitrary sleeps as the only proof of transaction behavior.

## 12.7 API tests

Test:

- All collection and detail routes.
- Creation and update validation.
- Every lifecycle action.
- Invalid transitions.
- Archive behavior.
- Link CRUD.
- Note CRUD.
- M24 generation and persistence.
- M25 generation and persistence.
- Saved analysis retrieval.
- Pagination and filters.
- Missing investigation.
- Missing alert.
- Missing analysis.
- Missing note.
- Missing link.
- Duplicate link.
- Snapshot size violation.
- Link count violation.
- AI disabled.
- AI unavailable.
- Model missing.
- Timeout.
- Busy semaphore.
- Invalid model output.
- Database persistence failure.
- No accidental generation on saved-analysis retrieval.

## 12.8 Regression tests

Run the complete existing backend suite.

M24 and M25 must continue to work.

Verify:

- M23 AI configuration remains functional.
- M24 alert analysis remains functional.
- M25 sequence analysis remains functional.
- Existing alert behavior remains unchanged.
- Existing correlation behavior remains unchanged.
- Existing anomaly and baseline behavior remains unchanged.
- Packet capture and persistence remain functional.
- Retention behavior remains unchanged.

Report newly added test counts separately from the full regression total. Do not confuse existing tests with newly added tests.

# 13. Documentation

Create:

`docs/30_M26_Investigation_Persistence_and_API.md`

Before creating it, verify that this is the correct next design-document number.

Document:

1. M26 objectives.
2. Repository findings.
3. Architecture.
4. Database tables and relationships.
5. Migration and initialization approach.
6. Status lifecycle and transition table.
7. Archival policy.
8. Link types and relationship strengths.
9. Note management.
10. M24 evidence snapshot change.
11. M25 sequence snapshot handling.
12. Snapshot versioning.
13. Analysis generation and persistence flow.
14. SQLite transaction-safety design.
15. API endpoint reference.
16. Error codes.
17. Pagination and settings.
18. Retention policy.
19. Security and privacy.
20. Testing results.
21. Known limitations.
22. M27 and M28 scope boundaries.

### Update `docs/TODO.md`

The existing TODO document is stale and still identifies M23 as the current completed milestone.

Update it to accurately show:

- M23 complete.
- M24 complete.
- M25 complete.
- M26 complete only after implementation and validation.
- M27 as the next frontend milestone.
- M28 as the planned analysis-comparison milestone.

Do not mark a milestone complete before its release gates pass.

Update the main README only if necessary to reflect the new backend capabilities. Avoid unrelated README restructuring.

# 14. Explicitly Out of Scope

Do not implement any of the following in M26:

- React investigation overview.
- Investigation detail workspace.
- Sidebar navigation changes.
- Frontend API hooks or pages.
- Frontend analysis history.
- Frontend notes editor.
- Frontend comparison interface.
- Analysis comparison service.
- M24/M25 comparison endpoint.
- AI-generated comparison.
- A third LLM generation path.
- URL routing or React Router.
- Deep links or bookmarkable investigations.
- Incident persistence.
- Incident-to-investigation links.
- Automatic investigation creation for every alert.
- Automatic investigation based on risk score.
- Autonomous response.
- Firewall changes.
- Automatic blocking.
- Cloud LLM.
- Fine-tuning.
- New ML models.
- Changes to M21, M22, M24, or M25 detection semantics.
- Changes to alert risk scoring.
- Packet-level timeline expansion.
- Automatic deletion of investigation records.

The frontend will be implemented in M27.

Analysis comparison will be implemented in M28.

# 15. Implementation Phases

Follow these phases in order.

### Phase 1 — Repository inspection

Inspect the actual implementation and document findings.

Resolve any specification discrepancies before coding.

### Phase 2 — Data model and initialization

Implement:

- Four database models.
- Database initialization.
- Idempotent upgrade integration.
- Foreign keys.
- Indexes.
- Constraints.

### Phase 3 — Lifecycle and repositories

Implement:

- `app/investigations/status.py`.
- Investigation repository.
- Link repository.
- Note repository.
- Analysis repository.

Add repository tests.

### Phase 4 — Settings and services

Implement the five required settings.

Implement:

- Investigation service.
- Link service.
- Note service.
- Analysis persistence service.

Ensure database transactions remain short-lived.

### Phase 5 — M24/M25 integration

Make the minimum required M24 `AnalysisResult` evidence and timestamp change.

Reuse the existing M24 and M25 generation services.

Implement analysis persistence only after successful generation.

Add snapshot and transaction-safety tests.

### Phase 6 — API implementation

Implement all required investigation, lifecycle, link, note, and analysis endpoints.

Follow existing dependency-injection and error-response conventions.

Update contract tests and error codes.

### Phase 7 — Security and regression validation

Run focused tests.

Run the complete backend test suite.

Run type checking and linting using the repository's actual tools.

Check that packet capture and monitoring remain unaffected.

### Phase 8 — Documentation and release

Update the design document and TODO.

Review the complete diff.

Check for accidental changes to M23–M25 behavior.

Commit and create the annotated release tag only after all release gates pass.

# 16. Git and Release Requirements

Target release:

`v0.0.26`

Baseline:

`v0.0.25`

Before tagging:

1. Verify current branch and working-tree state.
2. Verify the baseline tag.
3. Review all changed files.
4. Run the complete backend test suite.
5. Run type checking and linting.
6. Verify documentation.
7. Verify no unrelated files were modified.
8. Verify no secrets, local model data, database files, or generated artifacts were committed.
9. Confirm all release gates pass.

Create an annotated tag:

`v0.0.26`

Do not create the tag if tests, type checks, linting, or build/release validation fail.

Do not overwrite an existing tag.

Report the actual commit hash and tag status.

# 17. Completion Report — Mandatory

When implementation is finished, provide a detailed report.

Do not simply state that M26 is complete.

Include:

### A. Repository inspection
- Actual architecture findings.
- Existing patterns reused.
- Specification discrepancies discovered.

### B. Database
- Four tables implemented.
- Fields and relationships.
- Indexes and constraints.
- Initialization and upgrade behavior.
- Foreign-key behavior.

### C. Lifecycle
- Status transition table.
- Archive behavior.
- Validation and error handling.

### D. Links and notes
- Supported link types.
- Relationship-strength handling.
- Duplicate prevention.
- Note validation and limits.

### E. M24 integration
- Exact `AnalysisResult` changes.
- Evidence snapshot contents.
- Generated timestamp handling.
- Backwards-compatibility results.

### F. M25 integration
- Sequence snapshot contents.
- Event and completeness preservation.

### G. AI persistence
- Generation and persistence flow.
- Transaction-safety implementation.
- Snapshot versioning.
- Persistence-failure handling.
- Confirmation that retrieval does not regenerate analysis.

### H. API
- All implemented endpoints.
- Request/response examples.
- Error codes.
- Pagination and filtering.

### I. Settings and retention
- Five settings and actual defaults.
- Validation behavior.
- Retention decision.

### J. Security and privacy
- Prompt and response logging behavior.
- Local-only inference confirmation.
- Advisory-only guarantees.
- Confirmation that no incident links or `ai_insights` reuse were introduced.

### K. Tests
Provide exact counts:

- Newly added unit tests.
- Newly added repository tests.
- Newly added service tests.
- Newly added API tests.
- M24/M25 integration tests.
- SQLite transaction-safety tests.
- Full backend regression tests.
- Failed, skipped, and errored tests.

Do not claim a test passed unless it was actually executed.

### L. Quality checks
- Type checking.
- Linting.
- Any other repository-required validation.
- Git diff review.

### M. Documentation
- Files created.
- Files updated.

### N. Git and release
- Commit hash.
- Annotated tag status.
- Working-tree status.

### O. Known limitations
List any incomplete, deferred, or constrained functionality honestly.

### P. Next milestone
State that M27 is the investigation dashboard frontend milestone and M28 is analysis comparison.

# 18. Final Acceptance Criteria

M26 is complete only when all of the following are true:

- [ ] Four investigation-related tables are implemented.
- [ ] Database initialization and upgrades are idempotent.
- [ ] Investigation CRUD operations work.
- [ ] Four-status lifecycle is enforced.
- [ ] Archival uses `archived_at`, not a fifth status.
- [ ] Closed investigations cannot be reopened.
- [ ] Links support only verified persistent record types.
- [ ] Investigations link to alerts, never volatile incidents.
- [ ] Duplicate links are rejected.
- [ ] Notes are bounded and validated.
- [ ] Five required settings are implemented.
- [ ] Investigation retention policy is documented.
- [ ] M24 `AnalysisResult` exposes the actual supplied evidence.
- [ ] M24 generated timestamp is owned by the analysis result.
- [ ] M25 event snapshots preserve the actual supplied event list.
- [ ] Saved analyses preserve their original evidence snapshots.
- [ ] Analysis generation occurs outside database transactions.
- [ ] Persistence uses a separate short-lived session.
- [ ] Persistence failure is reported accurately.
- [ ] Saved analysis retrieval never invokes Ollama.
- [ ] Existing M24/M25 services are reused.
- [ ] No third AI generation path exists.
- [ ] API contract tests are updated.
- [ ] Error-code uniqueness tests pass.
- [ ] Full backend regression suite passes.
- [ ] M23, M24, and M25 behavior remains intact.
- [ ] Documentation and TODO are updated.
- [ ] No frontend or comparison scope has leaked into M26.
- [ ] All release gates pass.
- [ ] Annotated tag `v0.0.26` is created only after successful validation.

**Implementation principle:** Prefer small, explicit, testable changes that reuse existing NetWatch AI architecture. Preserve evidence provenance, keep SQLite transactions short, and never claim that an AI-generated interpretation is stronger than the evidence actually supplied to the model.