"""API tests for the capture control endpoints (status/start/stop)."""

import errno
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.capture_manager import CaptureManager, get_capture_manager
from app.services.interface_manager import InterfaceManager, get_interface_manager
from tests.fakes import FakeCaptureSniffer, make_sniffer_factory


@pytest.fixture
def sniffer_registry() -> list[FakeCaptureSniffer]:
    """List that records every fake sniffer created during a test."""
    return []


@pytest.fixture
def interface_manager() -> InterfaceManager:
    """An interface manager backed by a fixed, valid interface set."""
    return InterfaceManager(
        discovery=lambda: [
            {"name": "Wi-Fi", "ip_addresses": ["192.168.1.20"], "is_up": True},
            {"name": "Ethernet", "ip_addresses": [], "is_up": False},
        ]
    )


@pytest.fixture
def capture_manager(
    interface_manager: InterfaceManager,
    sniffer_registry: list[FakeCaptureSniffer],
) -> CaptureManager:
    """A capture manager wired to fake sniffers via the shared interface manager."""
    return CaptureManager(
        interface_manager=interface_manager,
        sniffer_factory=make_sniffer_factory(registry=sniffer_registry),
    )


@pytest.fixture
def client(
    interface_manager: InterfaceManager,
    capture_manager: CaptureManager,
) -> Generator[TestClient, None, None]:
    """Test client with both managers overridden by in-memory fakes."""
    app.dependency_overrides[get_interface_manager] = lambda: interface_manager
    app.dependency_overrides[get_capture_manager] = lambda: capture_manager
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.pop(get_interface_manager, None)
        app.dependency_overrides.pop(get_capture_manager, None)


def _select_wifi(client: TestClient) -> None:
    """Select the valid Wi-Fi interface through the API."""
    client.put("/api/v1/capture/interface", json={"name": "Wi-Fi"})


# ---------------------------------------------------------------------------
# GET /capture/status
# ---------------------------------------------------------------------------


def test_status_before_start(client: TestClient) -> None:
    """Status is 'stopped' before any capture has started."""
    response = client.get("/api/v1/capture/status")

    assert response.status_code == 200
    body = response.json()
    assert body["success"] is True
    assert body["data"]["status"] == "stopped"
    assert body["data"]["interface"] is None
    assert body["data"]["packet_count"] == 0


# ---------------------------------------------------------------------------
# POST /capture/start
# ---------------------------------------------------------------------------


def test_start_with_valid_interface(client: TestClient) -> None:
    """Starting with a valid selected interface returns 200 and 'running'."""
    _select_wifi(client)

    response = client.post("/api/v1/capture/start")

    assert response.status_code == 200
    body = response.json()
    assert body["success"] is True
    assert body["data"]["status"] == "running"
    assert body["data"]["interface"] == "Wi-Fi"


def test_start_without_interface_is_rejected(client: TestClient) -> None:
    """Starting without a selected interface returns 400 with an error code."""
    response = client.post("/api/v1/capture/start")

    assert response.status_code == 400
    body = response.json()
    assert body["success"] is False
    assert body["errors"][0]["code"] == "CAPTURE_NO_INTERFACE"


def test_start_when_already_running_is_conflict(
    client: TestClient,
    sniffer_registry: list[FakeCaptureSniffer],
) -> None:
    """A second start while running returns 409 and keeps the session alive."""
    _select_wifi(client)
    client.post("/api/v1/capture/start")

    response = client.post("/api/v1/capture/start")

    assert response.status_code == 409
    body = response.json()
    assert body["success"] is False
    assert body["errors"][0]["code"] == "CAPTURE_ALREADY_RUNNING"
    assert sniffer_registry[0].running is True


def test_status_reports_running_state(
    client: TestClient,
    sniffer_registry: list[FakeCaptureSniffer],
) -> None:
    """Status reflects the live packet count while capturing."""
    _select_wifi(client)
    client.post("/api/v1/capture/start")
    sniffer_registry[0].emit(250)

    response = client.get("/api/v1/capture/status")

    assert response.status_code == 200
    assert response.json()["data"]["status"] == "running"
    assert response.json()["data"]["packet_count"] == 250


# ---------------------------------------------------------------------------
# POST /capture/stop
# ---------------------------------------------------------------------------


def test_stop_when_running(client: TestClient) -> None:
    """Stopping an active capture returns 200 and 'stopped'."""
    _select_wifi(client)
    client.post("/api/v1/capture/start")

    response = client.post("/api/v1/capture/stop")

    assert response.status_code == 200
    body = response.json()
    assert body["success"] is True
    assert body["data"]["status"] == "stopped"


def test_stop_when_already_stopped_is_conflict(client: TestClient) -> None:
    """Stopping when nothing is running returns 409."""
    response = client.post("/api/v1/capture/stop")

    assert response.status_code == 409
    body = response.json()
    assert body["success"] is False
    assert body["errors"][0]["code"] == "CAPTURE_NOT_RUNNING"


# ---------------------------------------------------------------------------
# Routing conventions
# ---------------------------------------------------------------------------


def test_invalid_method_on_status(client: TestClient) -> None:
    """POST on /capture/status is not allowed."""
    response = client.post("/api/v1/capture/status")

    assert response.status_code == 405


def test_unknown_capture_route_is_404(client: TestClient) -> None:
    """An unknown capture route returns 404."""
    response = client.get("/api/v1/capture/does-not-exist")

    assert response.status_code == 404


# ---------------------------------------------------------------------------
# POST /capture/start -- permission denied
# ---------------------------------------------------------------------------


def _client_whose_sniffer_fails_with(
    interface_manager: InterfaceManager, exc: BaseException
) -> TestClient:
    """Return a client whose capture manager's sniffer raises ``exc`` on start.

    The interface manager is shared with the caller so a test can select an
    interface through the API first, which keeps the scenario end-to-end through
    the route rather than calling the manager directly.

    The caller is responsible for clearing the dependency overrides, which every
    test below does in a ``finally`` block: a leaked override would change the
    behaviour of every test that runs afterwards in the same session.
    """
    manager = CaptureManager(
        interface_manager=interface_manager,
        sniffer_factory=make_sniffer_factory(start_exception=exc),
    )
    app.dependency_overrides[get_interface_manager] = lambda: interface_manager
    app.dependency_overrides[get_capture_manager] = lambda: manager
    return TestClient(app)


def test_a_raw_socket_permission_error_is_a_503(
    interface_manager: InterfaceManager,
) -> None:
    """An unprivileged raw socket answers ``503``, not the generic ``500``.

    This is the whole defect: the environment cannot capture, and reporting that
    as an internal server error hid both the cause and the remedy.
    """
    exc = PermissionError(errno.EPERM, "Operation not permitted")
    client = _client_whose_sniffer_fails_with(interface_manager, exc)
    try:
        client.put("/api/v1/capture/interface", json={"name": "Wi-Fi"})
        response = client.post("/api/v1/capture/start")
    finally:
        app.dependency_overrides.pop(get_interface_manager, None)
        app.dependency_overrides.pop(get_capture_manager, None)

    assert response.status_code == 503


def test_the_permission_response_carries_the_dedicated_code(
    interface_manager: InterfaceManager,
) -> None:
    """The body names ``CAPTURE_PERMISSION_DENIED`` so a client can branch on it."""
    exc = PermissionError(errno.EPERM, "Operation not permitted")
    client = _client_whose_sniffer_fails_with(interface_manager, exc)
    try:
        client.put("/api/v1/capture/interface", json={"name": "Wi-Fi"})
        body = client.post("/api/v1/capture/start").json()
    finally:
        app.dependency_overrides.pop(get_interface_manager, None)
        app.dependency_overrides.pop(get_capture_manager, None)

    assert body["success"] is False
    assert body["errors"][0]["code"] == "CAPTURE_PERMISSION_DENIED"
    assert body["errors"][0]["field"] == "capture"


def test_the_permission_message_explains_the_requirement(
    interface_manager: InterfaceManager,
) -> None:
    """The message names the missing permission and says what a fix looks like."""
    exc = PermissionError(errno.EPERM, "Operation not permitted")
    client = _client_whose_sniffer_fails_with(interface_manager, exc)
    try:
        client.put("/api/v1/capture/interface", json={"name": "Wi-Fi"})
        body = client.post("/api/v1/capture/start").json()
    finally:
        app.dependency_overrides.pop(get_interface_manager, None)
        app.dependency_overrides.pop(get_capture_manager, None)

    message = body["message"]
    assert "lacks permission" in message
    assert "raw network sockets" in message
    assert "CAP_NET_RAW" in message


def test_the_permission_response_exposes_no_operating_system_detail(
    interface_manager: InterfaceManager,
) -> None:
    """The client learns the situation, never the traceback or the syscall text."""
    exc = PermissionError(errno.EPERM, "Operation not permitted")
    client = _client_whose_sniffer_fails_with(interface_manager, exc)
    try:
        client.put("/api/v1/capture/interface", json={"name": "Wi-Fi"})
        text = client.post("/api/v1/capture/start").text
    finally:
        app.dependency_overrides.pop(get_interface_manager, None)
        app.dependency_overrides.pop(get_capture_manager, None)

    for forbidden in ("Traceback", "AF_PACKET", "socket.socket", "Errno", "app/"):
        assert forbidden not in text, forbidden


def test_a_wrapped_permission_error_also_answers_503(
    interface_manager: InterfaceManager,
) -> None:
    """The real Scapy path wraps the denial, and it is classified the same way."""
    original = PermissionError(errno.EACCES, "Permission denied")
    wrapper = RuntimeError("capture adapter could not open the interface")
    wrapper.__cause__ = original
    client = _client_whose_sniffer_fails_with(interface_manager, wrapper)
    try:
        client.put("/api/v1/capture/interface", json={"name": "Wi-Fi"})
        response = client.post("/api/v1/capture/start")
    finally:
        app.dependency_overrides.pop(get_interface_manager, None)
        app.dependency_overrides.pop(get_capture_manager, None)

    assert response.status_code == 503
    assert response.json()["errors"][0]["code"] == "CAPTURE_PERMISSION_DENIED"


def test_an_unrelated_start_failure_is_still_not_a_permission_error(
    interface_manager: InterfaceManager,
) -> None:
    """A broken driver keeps its pre-existing ``500`` and ``CAPTURE_START_FAILED``.

    The over-classification guard, asserted at the HTTP layer: only a real denial
    may take the 503 path.
    """
    client = _client_whose_sniffer_fails_with(
        interface_manager, OSError(errno.ENODEV, "No such device")
    )
    try:
        client.put("/api/v1/capture/interface", json={"name": "Wi-Fi"})
        response = client.post("/api/v1/capture/start")
    finally:
        app.dependency_overrides.pop(get_interface_manager, None)
        app.dependency_overrides.pop(get_capture_manager, None)

    assert response.status_code == 500
    assert response.json()["errors"][0]["code"] == "CAPTURE_START_FAILED"


def test_a_permission_failure_leaves_the_session_retryable(
    interface_manager: InterfaceManager,
) -> None:
    """After the refusal the manager is not stuck; status reports ``error``."""
    exc = PermissionError(errno.EPERM, "Operation not permitted")
    client = _client_whose_sniffer_fails_with(interface_manager, exc)
    try:
        client.put("/api/v1/capture/interface", json={"name": "Wi-Fi"})
        client.post("/api/v1/capture/start")
        status = client.get("/api/v1/capture/status").json()["data"]
    finally:
        app.dependency_overrides.pop(get_interface_manager, None)
        app.dependency_overrides.pop(get_capture_manager, None)

    assert status["status"] == "error"
    assert status["packet_count"] == 0
