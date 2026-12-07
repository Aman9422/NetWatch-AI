"""Unit tests for the CaptureManager (M4 capture engine)."""

import errno

import pytest

from app.services.capture_manager import (
    PERMISSION_DENIED_HINT,
    WORKER_FAILED_HINT,
    CaptureManager,
    _is_permission_failure,
)
from app.services.capture_state import (
    CaptureAlreadyRunningError,
    CaptureInterfaceError,
    CaptureNotRunningError,
    CapturePermissionDeniedError,
    CaptureStartError,
    CaptureStatus,
    CaptureStopError,
)
from tests.fakes import FakeCaptureSniffer, make_interface_manager, make_sniffer_factory


def _make_manager(
    registry: list[FakeCaptureSniffer] | None = None,
    select: str | None = "Wi-Fi",
    fail_on_start: bool = False,
    fail_on_stop: bool = False,
) -> CaptureManager:
    """Return a CaptureManager with a fake sniffer and an optional selection."""
    interface_manager = make_interface_manager()
    if select is not None:
        interface_manager.select_interface(select)
    return CaptureManager(
        interface_manager=interface_manager,
        sniffer_factory=make_sniffer_factory(
            fail_on_start=fail_on_start,
            fail_on_stop=fail_on_stop,
            registry=registry,
        ),
    )


# ---------------------------------------------------------------------------
# Initial state
# ---------------------------------------------------------------------------


def test_initial_status_is_stopped() -> None:
    """A fresh manager reports 'stopped' with zero packets."""
    status = _make_manager(select=None).get_status()

    assert status.status == CaptureStatus.STOPPED.value
    assert status.interface is None
    assert status.packet_count == 0


def test_is_running_false_initially() -> None:
    """A fresh manager is not running."""
    manager = _make_manager(select=None)
    assert manager.is_running() is False


# ---------------------------------------------------------------------------
# Start
# ---------------------------------------------------------------------------


def test_start_uses_selected_interface() -> None:
    """Starting capture uses the interface selected by the M3 manager."""
    registry: list[FakeCaptureSniffer] = []
    manager = _make_manager(registry=registry)

    status = manager.start()

    assert status.status == CaptureStatus.RUNNING.value
    assert status.interface == "Wi-Fi"
    assert registry[0].interface == "Wi-Fi"


def test_status_is_running_after_start() -> None:
    """After a successful start the manager reports 'running'."""
    manager = _make_manager()
    manager.start()

    assert manager.is_running() is True
    assert manager.get_status().status == CaptureStatus.RUNNING.value


def test_packet_count_tracks_sniffer() -> None:
    """The packet count reflects packets emitted by the sniffer."""
    registry: list[FakeCaptureSniffer] = []
    manager = _make_manager(registry=registry)
    manager.start()

    registry[0].emit(1200)

    assert manager.get_packet_count() == 1200
    assert manager.get_status().packet_count == 1200


def test_packet_count_resets_on_new_session() -> None:
    """A new capture session starts counting from zero."""
    registry: list[FakeCaptureSniffer] = []
    manager = _make_manager(registry=registry)

    manager.start()
    registry[0].emit(500)
    manager.stop()

    manager.start()
    assert manager.get_packet_count() == 0


# ---------------------------------------------------------------------------
# Stop
# ---------------------------------------------------------------------------


def test_stop_returns_to_stopped() -> None:
    """Stopping an active capture sets the state back to 'stopped'."""
    registry: list[FakeCaptureSniffer] = []
    manager = _make_manager(registry=registry)
    manager.start()

    status = manager.stop()

    assert status.status == CaptureStatus.STOPPED.value
    assert registry[0].stopped is True
    assert manager.is_running() is False


def test_stop_preserves_final_packet_count() -> None:
    """The final packet count is preserved after stopping."""
    registry: list[FakeCaptureSniffer] = []
    manager = _make_manager(registry=registry)
    manager.start()
    registry[0].emit(42)

    status = manager.stop()

    assert status.packet_count == 42
    assert manager.get_packet_count() == 42


def test_can_restart_after_stop() -> None:
    """A new capture can start after the previous one stopped."""
    manager = _make_manager()
    manager.start()
    manager.stop()

    status = manager.start()
    assert status.status == CaptureStatus.RUNNING.value


def test_stop_when_not_running_is_rejected() -> None:
    """Stopping an inactive capture raises a controlled error."""
    manager = _make_manager(select=None)

    with pytest.raises(CaptureNotRunningError) as exc_info:
        manager.stop()

    assert exc_info.value.code == "CAPTURE_NOT_RUNNING"


# ---------------------------------------------------------------------------
# Duplicate session prevention
# ---------------------------------------------------------------------------


def test_second_start_is_rejected() -> None:
    """Starting capture twice raises a controlled 'already running' error."""
    manager = _make_manager()
    manager.start()

    with pytest.raises(CaptureAlreadyRunningError) as exc_info:
        manager.start()

    assert exc_info.value.code == "CAPTURE_ALREADY_RUNNING"
    assert manager.is_running() is True


# ---------------------------------------------------------------------------
# Interface validation
# ---------------------------------------------------------------------------


def test_start_without_selection_is_rejected() -> None:
    """Starting capture without a selected interface is rejected."""
    manager = _make_manager(select=None)

    with pytest.raises(CaptureInterfaceError) as exc_info:
        manager.start()

    assert exc_info.value.code == "CAPTURE_NO_INTERFACE"
    assert manager.get_status().status == CaptureStatus.STOPPED.value


def test_start_with_unavailable_interface_is_rejected() -> None:
    """A selected interface that is no longer available is rejected."""
    manager = _make_manager(select="Wi-Fi")
    # Force the interface to disappear/go down after selection.
    manager._interface_manager._discovery = lambda: [  # noqa: SLF001
        {"name": "Wi-Fi", "ip_addresses": [], "is_up": False}
    ]

    with pytest.raises(CaptureInterfaceError):
        manager.start()

    assert manager.get_status().status == CaptureStatus.STOPPED.value


# ---------------------------------------------------------------------------
# Failure handling
# ---------------------------------------------------------------------------


def test_start_failure_is_translated() -> None:
    """A sniffer start failure becomes a controlled CaptureStartError."""
    manager = _make_manager(fail_on_start=True)

    with pytest.raises(CaptureStartError) as exc_info:
        manager.start()

    assert exc_info.value.code == "CAPTURE_START_FAILED"
    assert manager.get_status().status == CaptureStatus.ERROR.value


def test_start_failure_allows_retry() -> None:
    """After a failed start the manager is not stuck in a running state."""
    manager = _make_manager(fail_on_start=True)

    with pytest.raises(CaptureStartError):
        manager.start()

    assert manager.is_running() is False
    with pytest.raises(CaptureStartError):
        manager.start()


def test_stop_failure_is_translated() -> None:
    """A sniffer stop failure becomes a controlled CaptureStopError."""
    registry: list[FakeCaptureSniffer] = []
    manager = _make_manager(registry=registry)
    manager.start()
    registry[0].fail_on_stop = True

    with pytest.raises(CaptureStopError) as exc_info:
        manager.stop()

    assert exc_info.value.code == "CAPTURE_STOP_FAILED"
    assert manager.get_status().status == CaptureStatus.ERROR.value


def test_worker_death_is_detected() -> None:
    """An unexpected worker termination is reported as an error state."""
    registry: list[FakeCaptureSniffer] = []
    manager = _make_manager(registry=registry)
    manager.start()

    registry[0].die()

    assert manager.is_running() is False
    assert manager.get_status().status == CaptureStatus.ERROR.value


# ---------------------------------------------------------------------------
# Permission-denied classification
# ---------------------------------------------------------------------------


def _make_manager_failing_with(exc: BaseException) -> CaptureManager:
    """Return a manager whose sniffer raises ``exc`` on start."""
    interface_manager = make_interface_manager()
    interface_manager.select_interface("Wi-Fi")
    return CaptureManager(
        interface_manager=interface_manager,
        sniffer_factory=make_sniffer_factory(start_exception=exc),
    )


def test_a_raw_socket_permission_error_is_classified_as_permission_denied() -> None:
    """A ``PermissionError`` from the sniffer becomes the dedicated error.

    This is the exact failure an unprivileged process gets from
    ``socket(AF_PACKET, SOCK_RAW)``, and it must not be reported as a generic
    start failure: the two need different HTTP statuses and different advice.
    """
    manager = _make_manager_failing_with(
        PermissionError(errno.EPERM, "Operation not permitted")
    )

    with pytest.raises(CapturePermissionDeniedError) as exc_info:
        manager.start()

    assert exc_info.value.code == "CAPTURE_PERMISSION_DENIED"
    assert manager.get_status().status == CaptureStatus.ERROR.value


def test_the_permission_error_keeps_the_original_as_its_cause() -> None:
    """The operating-system error stays attached for server-side logging.

    The client-facing message is deliberately free of it, so the original must
    remain reachable on ``__cause__`` or the failure can no longer be diagnosed.
    """
    original = PermissionError(errno.EPERM, "Operation not permitted")
    manager = _make_manager_failing_with(original)

    with pytest.raises(CapturePermissionDeniedError) as exc_info:
        manager.start()

    assert exc_info.value.__cause__ is original


def test_a_permission_error_wrapped_in_another_exception_is_still_detected() -> None:
    """Scapy and the adapter re-raise, so the cause chain is walked.

    Without walking it, the common real-world shape -- a ``RuntimeError`` whose
    cause is the ``PermissionError`` -- would be misreported as a generic start
    failure and answer 500 again.
    """
    original = PermissionError(errno.EACCES, "Permission denied")
    wrapped = RuntimeError("capture adapter could not open the interface")
    wrapped.__cause__ = original

    manager = _make_manager_failing_with(wrapped)

    with pytest.raises(CapturePermissionDeniedError):
        manager.start()


def test_a_permission_denial_reached_through_implicit_context_is_detected() -> None:
    """An implicit re-raise (``__context__``) is followed as well as ``__cause__``."""
    original = PermissionError(errno.EPERM, "Operation not permitted")
    wrapper = RuntimeError("could not start capture")
    wrapper.__context__ = original

    manager = _make_manager_failing_with(wrapper)

    with pytest.raises(CapturePermissionDeniedError):
        manager.start()


def test_an_unrelated_start_failure_is_not_classified_as_permission_denied() -> None:
    """A missing device or a broken driver keeps its existing treatment.

    This is the guard against over-classification: only a genuine permission
    denial may become the 503 path.
    """
    manager = _make_manager_failing_with(
        OSError(errno.ENODEV, "No such device")
    )

    with pytest.raises(CaptureStartError) as exc_info:
        manager.start()

    assert not isinstance(exc_info.value, CapturePermissionDeniedError)
    assert exc_info.value.code == "CAPTURE_START_FAILED"


def test_a_plain_runtime_start_failure_is_not_classified_as_permission_denied() -> None:
    """The pre-existing simulated failure still reports ``CAPTURE_START_FAILED``."""
    manager = _make_manager(fail_on_start=True)

    with pytest.raises(CaptureStartError) as exc_info:
        manager.start()

    assert not isinstance(exc_info.value, CapturePermissionDeniedError)
    assert exc_info.value.code == "CAPTURE_START_FAILED"


@pytest.mark.parametrize(
    "exc",
    [
        PermissionError(errno.EPERM, "Operation not permitted"),
        PermissionError(errno.EACCES, "Permission denied"),
        OSError(errno.EACCES, "Permission denied"),
        OSError(errno.EPERM, "Operation not permitted"),
    ],
)
def test_is_permission_failure_recognises_both_errnos(exc: OSError) -> None:
    """``EACCES`` and ``EPERM`` are both a denial, whether raised as ``OSError`` or not."""
    assert _is_permission_failure(exc) is True


@pytest.mark.parametrize(
    "exc",
    [
        None,
        RuntimeError("interface is down"),
        OSError(errno.ENODEV, "No such device"),
        OSError(errno.EBUSY, "Device or resource busy"),
        ValueError("not an error"),
    ],
)
def test_is_permission_failure_rejects_everything_else(exc: BaseException | None) -> None:
    """Nothing that is not a denial is treated as one."""
    assert _is_permission_failure(exc) is False


def test_is_permission_failure_survives_a_self_referential_chain() -> None:
    """A cycle in the cause chain terminates instead of looping forever."""
    looped = RuntimeError("circular")
    looped.__cause__ = looped

    assert _is_permission_failure(looped) is False


# ---------------------------------------------------------------------------
# The reported reason for an errored session
# ---------------------------------------------------------------------------


def test_a_healthy_session_reports_no_error() -> None:
    """A stopped or running session carries ``error=None``."""
    manager = _make_manager()

    assert manager.get_status().error is None

    manager.start()
    assert manager.get_status().error is None


def test_a_permission_denial_is_reported_in_the_status() -> None:
    """The failed status names the permission problem, without OS detail.

    A capture session can fail after ``POST /start`` answered 200, so the reason
    has to be readable from the status payload or it is only in the container log.
    """
    manager = _make_manager_failing_with(
        PermissionError(errno.EPERM, "Operation not permitted")
    )

    with pytest.raises(CapturePermissionDeniedError):
        manager.start()

    status = manager.get_status()
    assert status.status == CaptureStatus.ERROR.value
    assert status.error == PERMISSION_DENIED_HINT
    assert "CAP_NET_RAW" in status.error
    # The operating system's own words must not be echoed to a client.
    assert "Errno" not in status.error
    assert "Operation not permitted" not in status.error


def test_a_non_permission_failure_reports_the_generic_hint() -> None:
    """A driver fault says "see the server log", not "you lack permission"."""
    manager = _make_manager(fail_on_start=True)

    with pytest.raises(CaptureStartError):
        manager.start()

    assert manager.get_status().error == WORKER_FAILED_HINT


def test_the_error_is_cleared_by_a_later_successful_session() -> None:
    """A stale reason cannot outlive the failure that produced it."""
    registry: list[FakeCaptureSniffer] = []
    interface_manager = make_interface_manager()
    interface_manager.select_interface("Wi-Fi")
    manager = CaptureManager(
        interface_manager=interface_manager,
        sniffer_factory=make_sniffer_factory(registry=registry),
    )

    manager.start()
    registry[0].die()
    assert manager.get_status().error == WORKER_FAILED_HINT

    manager.start()
    assert manager.get_status().error is None
    manager.stop()
    assert manager.get_status().error is None
