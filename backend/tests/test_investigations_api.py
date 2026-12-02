"""API tests for the investigation surface (M26 section 7).

Exercised over HTTP against an isolated in-memory database, so the envelope,
status codes and validation are tested the way a client meets them.

The cases follow the milestone's own failure list (M26 section 12): a missing
alert, a duplicate link, an unknown id, an archived investigation, a transition
the table forbids, and the one property that is easiest to get wrong — that
**opening a saved analysis never invokes the model**.
"""

from __future__ import annotations

from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from app.api.v1 import investigations as investigations_api
from app.config.settings import settings
from app.main import app

BASE = "/api/v1/investigations"


@pytest.fixture
def client(session_factory) -> Generator[TestClient, None, None]:
    """Test client whose M26 writes go to the isolated test database.

    ``get_db`` and the persistence service are overridden so no request can
    reach ``netwatch.db``; the lifespan is skipped for the same reason the alert
    tests skip it.
    """
    from app.database.session import get_db
    from app.investigations.analyses import AnalysisPersistenceService

    def _session() -> Generator:
        session = session_factory()
        try:
            yield session
        finally:
            session.close()

    original_env = settings.app_env
    settings.app_env = "test"
    app.dependency_overrides[get_db] = _session
    app.dependency_overrides[investigations_api.get_persistence] = lambda: (
        AnalysisPersistenceService(session_factory=session_factory)
    )
    app.dependency_overrides[investigations_api.get_session_factory] = lambda: (
        session_factory
    )
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(investigations_api.get_persistence, None)
        app.dependency_overrides.pop(investigations_api.get_session_factory, None)
        settings.app_env = original_env


def create(client: TestClient, **overrides) -> dict:
    """Create one investigation and return its payload."""
    body = {"title": "Suspicious egress", "priority": "high", **overrides}
    response = client.post(BASE, json=body)
    assert response.status_code == 201, response.text
    return response.json()["data"]


def error_of(response) -> tuple[str, str]:
    """Return ``(field, code)`` from a failed response."""
    body = response.json()
    assert body["success"] is False
    first = body["errors"][0]
    return first["field"], first["code"]


# ---------------------------------------------------------------------------
# Collection and summary
# ---------------------------------------------------------------------------


def test_an_empty_store_returns_a_well_formed_page(client: TestClient) -> None:
    """No investigations is an empty page, not an error."""
    body = client.get(BASE).json()
    assert body["success"] is True
    assert body["data"]["count"] == 0
    assert body["data"]["investigations"] == []


def test_the_collection_uses_the_project_envelope(client: TestClient) -> None:
    """Every response carries success/message/data."""
    assert set(client.get(BASE).json()) == {"success", "message", "data"}


def test_creating_an_investigation_returns_201(client: TestClient) -> None:
    """Creation is a 201 with the stored row."""
    created = create(client)
    assert created["title"] == "Suspicious egress"
    assert created["status"] == "open"
    assert created["priority"] == "high"
    assert created["archived"] is False


def test_a_created_investigation_appears_in_the_listing(
    client: TestClient,
) -> None:
    """A write is immediately readable, so the page is never stale."""
    created = create(client)
    listed = client.get(BASE).json()["data"]["investigations"]
    assert [row["investigation_id"] for row in listed] == [
        created["investigation_id"]
    ]


def test_a_blank_title_is_refused(client: TestClient) -> None:
    """A whitespace title cannot reach the database.

    ``422`` if the schema catches it, ``400`` when it is only whitespace - which
    passes the minimum length and is then rejected by the service's trim rule.
    Both are refusals; the status differs by which layer noticed.
    """
    response = client.post(BASE, json={"title": "   "})
    assert response.status_code == 400
    assert error_of(response)[0] == "title"


def test_an_unknown_priority_is_refused(client: TestClient) -> None:
    """A priority outside the four values is a 400 naming the field."""
    response = client.post(BASE, json={"title": "x", "priority": "catastrophic"})
    assert response.status_code == 400
    assert error_of(response) == ("priority", "INVALID_REQUEST")


def test_summary_reports_every_status_and_priority(client: TestClient) -> None:
    """Zeroes are reported rather than omitted, so a page needs no defaults."""
    create(client)
    data = client.get(f"{BASE}/summary").json()["data"]
    assert data["total"] == 1
    assert data["active"] == 1
    assert data["archived"] == 0
    assert set(data["by_status"]) == {
        "open",
        "in_progress",
        "under_review",
        "closed",
    }
    assert data["by_status"]["open"] == 1
    assert set(data["by_priority"]) == {"urgent", "high", "normal", "low"}


def test_vocabulary_is_served_from_the_owning_modules(
    client: TestClient,
) -> None:
    """The closed vocabularies are answered rather than duplicated in a page."""
    data = client.get(f"{BASE}/vocabulary").json()["data"]
    assert data["statuses"] == ["open", "in_progress", "under_review", "closed"]
    assert "device" in data["link_types"]
    assert "contextual" in data["relationship_strengths"]


# ---------------------------------------------------------------------------
# Detail, update and lifecycle
# ---------------------------------------------------------------------------


def test_detail_carries_the_reachable_states(client: TestClient) -> None:
    """The transition table is served, not re-derived by the client.

    From ``open`` only ``in_progress`` is reachable: an investigation is started
    before it is finished, so the page has exactly one forward button rather than
    a way to skip the work.
    """
    created = create(client)
    data = client.get(f"{BASE}/{created['investigation_id']}").json()["data"]
    assert data["allowed_next_states"] == ["in_progress"]


def test_an_unknown_investigation_is_a_404(client: TestClient) -> None:
    """A missing id answers in the standard envelope."""
    response = client.get(f"{BASE}/999999")
    assert response.status_code == 404
    assert error_of(response) == ("investigation_id", "INVESTIGATION_NOT_FOUND")


def test_update_changes_metadata_but_not_status(client: TestClient) -> None:
    """An edit cannot smuggle in a lifecycle move."""
    created = create(client)
    response = client.post(
        f"{BASE}/{created['investigation_id']}/update",
        json={"title": "Renamed", "priority": "urgent"},
    )
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["title"] == "Renamed"
    assert data["priority"] == "urgent"
    assert data["status"] == "open"


def test_lifecycle_moves_follow_the_table(client: TestClient) -> None:
    """open -> in_progress -> under_review -> closed is accepted."""
    created = create(client)
    investigation_id = created["investigation_id"]
    for action, expected in (
        ("start", "in_progress"),
        ("submit-for-review", "under_review"),
        ("close", "closed"),
    ):
        response = client.post(f"{BASE}/{investigation_id}/{action}")
        assert response.status_code == 200, response.text
        assert response.json()["data"]["status"] == expected


def test_a_forbidden_transition_is_a_conflict(client: TestClient) -> None:
    """Submitting an open investigation for review is refused with its own code."""
    created = create(client)
    response = client.post(
        f"{BASE}/{created['investigation_id']}/submit-for-review"
    )
    assert response.status_code == 409
    assert error_of(response)[1] == "INVALID_INVESTIGATION_TRANSITION"


def test_only_a_closed_investigation_can_be_archived(
    client: TestClient,
) -> None:
    """Archiving an open investigation is refused rather than silently allowed."""
    created = create(client)
    response = client.post(f"{BASE}/{created['investigation_id']}/archive")
    assert response.status_code == 409


def _close_investigation(client: TestClient, investigation_id: int) -> None:
    """Walk an investigation to ``closed`` through the legal path.

    The lifecycle is a single forward chain - open, in_progress, under_review,
    closed - with no skipping and no reopen, so a test that wants a closed row
    takes all three moves rather than jumping to the end.
    """
    for action in ("start", "submit-for-review", "close"):
        response = client.post(f"{BASE}/{investigation_id}/{action}")
        assert response.status_code == 200, response.text


def test_archiving_a_closed_investigation_stamps_a_timestamp(
    client: TestClient,
) -> None:
    """Archival is a timestamp, not a fifth status."""
    created = create(client)
    investigation_id = created["investigation_id"]
    _close_investigation(client, investigation_id)
    data = client.post(f"{BASE}/{investigation_id}/archive").json()["data"]
    assert data["archived"] is True
    assert data["archived_at"] is not None
    assert data["status"] == "closed"


def test_an_archived_investigation_is_frozen(client: TestClient) -> None:
    """A filed record refuses new notes, and says so."""
    created = create(client)
    investigation_id = created["investigation_id"]
    _close_investigation(client, investigation_id)
    assert client.post(f"{BASE}/{investigation_id}/archive").status_code == 200
    response = client.post(
        f"{BASE}/{investigation_id}/notes", json={"content": "late thought"}
    )
    assert response.status_code == 409
    assert error_of(response)[1] == "ARCHIVED_INVESTIGATION"


# ---------------------------------------------------------------------------
# Links
# ---------------------------------------------------------------------------


def test_linking_a_nonexistent_record_is_refused(client: TestClient) -> None:
    """A link must name a row that actually exists."""
    created = create(client)
    response = client.post(
        f"{BASE}/{created['investigation_id']}/links",
        json={"link_type": "alert", "record_id": 999999},
    )
    assert response.status_code == 400
    assert error_of(response)[0] == "record_id"


def test_an_unsupported_link_type_is_refused(client: TestClient) -> None:
    """Incidents and findings are not link types: both are volatile."""
    created = create(client)
    response = client.post(
        f"{BASE}/{created['investigation_id']}/links",
        json={"link_type": "incident", "record_id": 1},
    )
    assert response.status_code == 400


def test_a_link_defaults_to_the_weakest_honest_strength(
    client: TestClient, session_factory
) -> None:
    """Omitting a strength stores ``contextual`` rather than asserting a link."""
    alert_id = _insert_alert(session_factory)
    created = create(client, primary_alert_id=alert_id)
    response = client.post(
        f"{BASE}/{created['investigation_id']}/links",
        json={"link_type": "alert", "record_id": alert_id},
    )
    assert response.status_code == 201
    assert response.json()["data"]["relationship_strength"] == "contextual"


def test_a_duplicate_link_is_a_conflict(
    client: TestClient, session_factory
) -> None:
    """Linking the same record twice is refused, not silently stored twice."""
    alert_id = _insert_alert(session_factory)
    created = create(client, primary_alert_id=alert_id)
    url = f"{BASE}/{created['investigation_id']}/links"
    payload = {"link_type": "alert", "record_id": alert_id}
    assert client.post(url, json=payload).status_code == 201
    second = client.post(url, json=payload)
    assert second.status_code == 409
    assert error_of(second)[1] == "DUPLICATE_LINK"


def test_a_link_can_be_removed(client: TestClient, session_factory) -> None:
    """Unlinking removes the association and leaves the investigation."""
    alert_id = _insert_alert(session_factory)
    created = create(client, primary_alert_id=alert_id)
    created_link = client.post(
        f"{BASE}/{created['investigation_id']}/links",
        json={"link_type": "alert", "record_id": alert_id},
    ).json()["data"]
    response = client.delete(
        f"{BASE}/{created['investigation_id']}/links/{created_link['link_id']}"
    )
    assert response.status_code == 200
    assert response.json()["data"]["removed"] is True


def test_an_unknown_link_is_a_404(client: TestClient) -> None:
    """Removing a link that is not there answers in the standard envelope."""
    created = create(client)
    response = client.delete(f"{BASE}/{created['investigation_id']}/links/999")
    assert response.status_code == 404
    assert error_of(response)[1] == "LINK_NOT_FOUND"


# ---------------------------------------------------------------------------
# Notes
# ---------------------------------------------------------------------------


def test_a_note_is_stored_and_listed(client: TestClient) -> None:
    """Operator notes round-trip as text."""
    created = create(client)
    investigation_id = created["investigation_id"]
    client.post(
        f"{BASE}/{investigation_id}/notes", json={"content": "Checked the host"}
    )
    notes = client.get(f"{BASE}/{investigation_id}/notes").json()["data"]["notes"]
    assert [note["content"] for note in notes] == ["Checked the host"]


def test_a_blank_note_is_refused(client: TestClient) -> None:
    """Whitespace is not a note."""
    created = create(client)
    response = client.post(
        f"{BASE}/{created['investigation_id']}/notes", json={"content": "  "}
    )
    assert response.status_code == 400


def test_a_note_can_be_edited_and_deleted(client: TestClient) -> None:
    """Editing replaces the text; deleting removes the row."""
    created = create(client)
    investigation_id = created["investigation_id"]
    note = client.post(
        f"{BASE}/{investigation_id}/notes", json={"content": "first"}
    ).json()["data"]
    edited = client.post(
        f"{BASE}/{investigation_id}/notes/{note['note_id']}/update",
        json={"content": "second"},
    )
    assert edited.json()["data"]["content"] == "second"
    removed = client.delete(
        f"{BASE}/{investigation_id}/notes/{note['note_id']}"
    )
    assert removed.status_code == 200
    assert client.get(f"{BASE}/{investigation_id}/notes").json()["data"]["count"] == 0


# ---------------------------------------------------------------------------
# Saved analyses
# ---------------------------------------------------------------------------


def test_listing_analyses_never_calls_the_model(
    client: TestClient, monkeypatch
) -> None:
    """Opening history is a read. If it generated, this would explode."""
    from app.ai import service as ai_service

    def _explode(*_args, **_kwargs):
        raise AssertionError("listing saved analyses invoked the model")

    monkeypatch.setattr(
        ai_service.AiService, "generate", _explode, raising=True
    )
    created = create(client)
    response = client.get(f"{BASE}/{created['investigation_id']}/analyses")
    assert response.status_code == 200
    assert response.json()["data"]["analyses"] == []


def test_an_unknown_analysis_is_a_404(client: TestClient) -> None:
    """An analysis id from nowhere reads the same as a foreign one."""
    created = create(client)
    response = client.get(
        f"{BASE}/{created['investigation_id']}/analyses/999999"
    )
    assert response.status_code == 404
    assert error_of(response)[1] == "ANALYSIS_NOT_FOUND"


def test_comparison_rejects_an_analysis_from_another_investigation(
    client: TestClient, session_factory
) -> None:
    """Ownership is part of the lookup, so a cross-investigation id is a 404."""
    from app.investigations.analyses import AnalysisPersistenceService

    first = create(client, title="First")
    second = create(client, title="Second")
    persistence = AnalysisPersistenceService(session_factory=session_factory)
    persistence.persist(
        investigation_id=first["investigation_id"],
        analysis_type="sequence",
        alert_id=None,
        payload={"events": [], "analysis": {}},
        model="m",
        generated_at="2026-12-01T09:00:00+00:00",
    )
    response = client.get(
        f"{BASE}/{second['investigation_id']}/compare",
        params={"left": 1, "right": 1},
    )
    assert response.status_code == 404
    assert error_of(response)[1] == "ANALYSIS_NOT_FOUND"


def test_comparison_refuses_two_different_analysis_types(
    client: TestClient, session_factory
) -> None:
    """A sequence and an alert analysis describe different things."""
    from app.investigations.analyses import AnalysisPersistenceService

    created = create(client)
    investigation_id = created["investigation_id"]
    persistence = AnalysisPersistenceService(session_factory=session_factory)
    alert_analysis = persistence.persist(
        investigation_id=investigation_id,
        analysis_type="alert",
        alert_id=None,
        payload={"evidence_supplied": {"references": []}, "analysis": {}},
        model="m",
        generated_at="2026-12-01T09:00:00+00:00",
    )
    sequence_analysis = persistence.persist(
        investigation_id=investigation_id,
        analysis_type="sequence",
        alert_id=None,
        payload={"events": [], "analysis": {}},
        model="m",
        generated_at="2026-12-01T10:00:00+00:00",
    )
    response = client.get(
        f"{BASE}/{investigation_id}/compare",
        params={
            "left": alert_analysis.analysis_id,
            "right": sequence_analysis.analysis_id,
        },
    )
    assert response.status_code == 400


def test_comparing_two_sequence_analyses_orders_the_sides_by_time(
    client: TestClient, session_factory
) -> None:
    """``left`` is always the earlier analysis, whichever id was passed first."""
    from app.investigations.analyses import AnalysisPersistenceService

    created = create(client)
    investigation_id = created["investigation_id"]
    persistence = AnalysisPersistenceService(session_factory=session_factory)
    later = persistence.persist(
        investigation_id=investigation_id,
        analysis_type="sequence",
        alert_id=None,
        payload={
            "events": [{"event_id": "alert:7", "relationship": {"strength": "direct"}}],
            "sources": [{"name": "connections", "state": "available"}],
            "completeness": {"events_total": 1, "events_included": 1},
            "analysis": {},
        },
        model="m",
        generated_at="2026-12-01T10:00:00+00:00",
    )
    earlier = persistence.persist(
        investigation_id=investigation_id,
        analysis_type="sequence",
        alert_id=None,
        payload={
            "events": [
                {"event_id": "alert:7", "relationship": {"strength": "direct"}},
                {"event_id": "connection:3", "relationship": {"strength": "strong"}},
            ],
            "sources": [{"name": "connections", "state": "available"}],
            "completeness": {"events_total": 2, "events_included": 2},
            "analysis": {},
        },
        model="m",
        generated_at="2026-11-30T09:00:00+00:00",
    )

    # Deliberately pass the later id first: the route must not trust it.
    data = client.get(
        f"{BASE}/{investigation_id}/compare",
        params={"left": later.analysis_id, "right": earlier.analysis_id},
    ).json()["data"]

    assert data["left"]["analysis_id"] == earlier.analysis_id
    assert data["right"]["analysis_id"] == later.analysis_id
    assert data["missing_references"] == ["connection:3"]
    assert data["limitations"]


# ---------------------------------------------------------------------------
# Generation routes: validation before any model call
# ---------------------------------------------------------------------------


def test_generation_requires_a_linked_alert(client: TestClient) -> None:
    """An investigation with no alert has nothing to analyse, and says so."""
    created = create(client)
    response = client.post(f"{BASE}/{created['investigation_id']}/analyses/alert")
    assert response.status_code == 400
    assert error_of(response)[0] == "alert_id"


def test_generation_refuses_an_unlinked_alert(
    client: TestClient, session_factory
) -> None:
    """An alert id outside the investigation is refused, not analysed."""
    alert_id = _insert_alert(session_factory)
    other_id = _insert_alert(session_factory)
    created = create(client, primary_alert_id=alert_id)
    response = client.post(
        f"{BASE}/{created['investigation_id']}/analyses/alert",
        json={"alert_id": other_id},
    )
    assert response.status_code == 400
    assert error_of(response)[0] == "alert_id"


def test_generation_for_an_unknown_investigation_is_a_404(
    client: TestClient,
) -> None:
    """Validation happens before anything is generated."""
    response = client.post(f"{BASE}/999999/analyses/sequence")
    assert response.status_code == 404
    assert error_of(response)[1] == "INVESTIGATION_NOT_FOUND"


def test_generation_is_allowed_for_the_primary_alert(
    client: TestClient, session_factory, monkeypatch
) -> None:
    """A linked alert reaches the M24 analyst, and a failed save is not a success.

    The analyst is replaced with a double that raises the controlled LLM error,
    so this asserts the *routing* - the alert was resolved and passed on - without
    needing a model. The 503 is the documented answer for an unavailable runtime.
    """
    from app.ai.exceptions import REASON_MODEL_MISSING, LlmUnavailableError
    from app.api.v1.ai import get_analyst

    alert_id = _insert_alert(session_factory)
    created = create(client, primary_alert_id=alert_id)
    seen: list[int] = []

    class FailingAnalyst:
        def analyze(self, alert: int):
            seen.append(alert)
            raise LlmUnavailableError("model missing", reason=REASON_MODEL_MISSING)

    app.dependency_overrides[get_analyst] = lambda: FailingAnalyst()
    try:
        response = client.post(
            f"{BASE}/{created['investigation_id']}/analyses/alert"
        )
    finally:
        app.dependency_overrides.pop(get_analyst, None)

    assert seen == [alert_id]
    assert response.status_code == 503
    assert error_of(response)[1] == "SERVICE_UNAVAILABLE"


def test_a_failed_generation_saves_nothing(
    client: TestClient, session_factory
) -> None:
    """A refused analysis leaves the history empty (M26 section 12)."""
    from app.ai.exceptions import REASON_MODEL_MISSING, LlmUnavailableError
    from app.api.v1.ai import get_analyst

    alert_id = _insert_alert(session_factory)
    created = create(client, primary_alert_id=alert_id)

    class FailingAnalyst:
        def analyze(self, alert: int):
            raise LlmUnavailableError("model missing", reason=REASON_MODEL_MISSING)

    app.dependency_overrides[get_analyst] = lambda: FailingAnalyst()
    try:
        client.post(f"{BASE}/{created['investigation_id']}/analyses/alert")
    finally:
        app.dependency_overrides.pop(get_analyst, None)

    history = client.get(
        f"{BASE}/{created['investigation_id']}/analyses"
    ).json()["data"]
    assert history["count"] == 0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _insert_alert(session_factory) -> int:
    """Insert one ``alerts`` row and return its id.

    Links and the primary alert carry a real foreign key, so a test that
    exercises them must reference a row that exists - which is the property the
    link check is about.
    """
    from app.models.alert import Alert

    session = session_factory()
    try:
        alert = Alert(
            title="Port Scan",
            description="Many destination ports",
            severity="high",
            status="open",
            source_ip="192.168.1.10",
            destination_ip="8.8.8.8",
            confidence=80,
        )
        session.add(alert)
        session.commit()
        session.refresh(alert)
        return int(alert.id)
    finally:
        session.close()
