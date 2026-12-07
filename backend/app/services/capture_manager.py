"""Capture manager: controls the packet capture lifecycle (M4/M5/M6/M8/M9/M10/M11).

The manager owns the state of a capture session and delegates the actual
sniffing to a CaptureSniffer. It uses the interface selected by the M3
InterfaceManager, prevents two sessions at once, tracks the packet count,
exposes a thread-safe status snapshot, translates failures into controlled
errors, and feeds each captured packet through a PacketPipeline that normalizes
it (M5), records traffic statistics (M6), tracks observed devices (M8), groups
the traffic into network conversations (M9), observes it for suspicious
behaviour (M10), turns those observations into alerts (M11) and correlates the
alerts into scored incidents (M12).

It deliberately does NOT implement detection logic, correlation, risk scoring,
alerting or packet storage itself: each of those is a pipeline consumer wired in
by :func:`get_capture_manager`, so this class owns only the capture lifecycle.
"""

import errno
import logging
import threading
from collections.abc import Callable

from app.schemas.capture import CaptureStatusData
from app.services.capture_sniffer import CaptureSniffer, PacketSink, ScapyCaptureSniffer
from app.services.capture_state import (
    CaptureAlreadyRunningError,
    CaptureInterfaceError,
    CaptureNotRunningError,
    CapturePermissionDeniedError,
    CaptureStartError,
    CaptureStatus,
    CaptureStopError,
)
from app.services.interface_manager import InterfaceManager, InterfaceValidationError
from app.services.packet_pipeline import PacketPipeline
from app.websockets.event import EventType
from app.websockets.events import publish_capture
from app.websockets.publisher import EventPublisher, ensure_publisher

logger = logging.getLogger(__name__)

#: Fixed sentences sent as the ``reason`` of a ``capture.error`` event (M14.22).
#: The exception's own text can name a device, a filesystem path or a driver
#: detail, so it is logged and never reaches the wire.
START_FAILED_REASON = "Capture could not start"
STOP_FAILED_REASON = "Capture could not stop"
WORKER_DIED_REASON = "Capture worker stopped unexpectedly"

#: Fixed, client-safe explanations written into ``CaptureStatusData.error``.
#: Both name the *situation* and never the operating system's own text, which can
#: carry a device name, a syscall or a filesystem path.
PERMISSION_DENIED_HINT = (
    "Packet capture was refused by the operating system. The process needs "
    "permission to open raw network sockets (CAP_NET_RAW on Linux)."
)
WORKER_FAILED_HINT = "Packet capture stopped unexpectedly. See the server log."

# Statuses during which a capture session is considered active.
_ACTIVE_STATUSES = (CaptureStatus.STARTING, CaptureStatus.RUNNING, CaptureStatus.STOPPING)

# Callable that builds a sniffer for a given interface and packet sink. The
# factory returns the CaptureSniffer protocol so both the real Scapy sniffer and
# test doubles satisfy it structurally.
SnifferFactory = Callable[[str, PacketSink], CaptureSniffer]

#: ``errno`` values that mean "this process is not allowed to do that".
#: ``EACCES`` is what Linux reports for an unprivileged raw socket and what macOS
#: reports too; ``EPERM`` is what a capability-restricted Linux reports.
_PERMISSION_ERRNOS = frozenset({errno.EACCES, errno.EPERM})

#: How deep a wrapper chain is walked. A driver or third-party library can wrap
#: the original error more than once; the bound stops a pathological chain from
#: being walked forever.
_MAX_CAUSE_DEPTH = 10


def _is_permission_failure(exc: BaseException | None) -> bool:
    """Return True when ``exc``, or anything it wraps, is a permission denial.

    Three shapes must be recognised, because a raw-socket refusal does not arrive
    the same way on every platform or through every library:

    * a :class:`PermissionError` -- what CPython raises when the kernel answers
      ``EACCES``/``EPERM``;
    * a plain :class:`OSError` carrying one of those ``errno`` values, which is
      how some libraries re-raise a failed syscall;
    * either of the above wrapped inside another exception, reachable through
      ``__cause__`` (``raise ... from``) or ``__context__`` (an implicit re-raise
      while handling).

    The chain is walked rather than only ``exc`` itself because the capture
    adapter and Scapy both re-raise: the object that reaches this module is
    frequently a ``RuntimeError`` whose cause is the real ``PermissionError``.
    Anything else -- a missing interface, a bad driver, a dead thread -- is not a
    permission failure and must keep its existing treatment.
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    depth = 0
    while current is not None and depth < _MAX_CAUSE_DEPTH:
        if id(current) in seen:
            break
        seen.add(id(current))
        if isinstance(current, PermissionError):
            return True
        if isinstance(current, OSError) and current.errno in _PERMISSION_ERRNOS:
            return True
        current = current.__cause__ or current.__context__
        depth += 1
    return False


class CaptureManager:
    """Owns the packet capture session lifecycle for a single process."""

    def __init__(
        self,
        interface_manager: InterfaceManager,
        sniffer_factory: SnifferFactory = ScapyCaptureSniffer,
        pipeline: PacketPipeline | None = None,
        events: EventPublisher | None = None,
    ) -> None:
        self._interface_manager = interface_manager
        self._sniffer_factory = sniffer_factory
        self._pipeline = pipeline or PacketPipeline()
        # The M14 sink (M14.13), resolved once so no publish site tests it for
        # ``None``. With nothing supplied this is a null sink, which is what keeps
        # every existing capture test working without a socket.
        self._publisher = ensure_publisher(events)

        self._lock = threading.RLock()
        self._status = CaptureStatus.STOPPED
        self._interface_name: str | None = None
        self._packet_count = 0
        self._sniffer: CaptureSniffer | None = None
        #: Fixed, client-safe explanation of the ERROR state, cleared on every
        #: transition into a healthy state so it can never outlive its cause.
        self._error_message: str | None = None

    # -- public API -------------------------------------------------------

    def start(self) -> CaptureStatusData:
        """Start a capture session on the selected interface."""
        interface = self._begin_start()
        self._pipeline.set_interface(interface)
        try:
            sniffer = self._sniffer_factory(interface, self._pipeline)
            sniffer.start()
        except Exception as exc:  # noqa: BLE001 - translated to controlled error
            self._fail_start(exc)
            # A raw-socket refusal is an environment problem, not a broken
            # request and not an internal fault, so it is classified separately
            # and answers 503. Every other start failure keeps the generic
            # CaptureStartError it has always raised.
            if _is_permission_failure(exc):
                # The log line names the interface and the underlying error; the
                # client-facing message is fixed and carries neither.
                logger.error(
                    "Packet capture on '%s' denied by the operating system: %s",
                    interface,
                    exc,
                )
                raise CapturePermissionDeniedError() from exc
            raise CaptureStartError() from exc

        with self._lock:
            self._sniffer = sniffer
            self._packet_count = sniffer.get_packet_count()
            self._status = CaptureStatus.RUNNING
            self._error_message = None

        logger.info("Packet capture started successfully")
        # Announced after the session is genuinely running, carrying the state the
        # manager just committed to rather than one it merely intended (M14.11).
        started = self._snapshot()
        publish_capture(self._publisher, EventType.CAPTURE_STARTED, started)
        return started

    def stop(self) -> CaptureStatusData:
        """Stop the active capture session."""
        with self._lock:
            if self._status not in _ACTIVE_STATUSES:
                raise CaptureNotRunningError()
            self._status = CaptureStatus.STOPPING
            sniffer = self._sniffer

        logger.info("Packet capture stopping")

        try:
            if sniffer is not None:
                self._packet_count = sniffer.get_packet_count()
                sniffer.stop()
        except Exception as exc:  # noqa: BLE001 - translated to controlled error
            with self._lock:
                self._sniffer = None
                self._status = CaptureStatus.ERROR
            logger.error("Packet capture failed to stop: %s", exc)
            # A failed stop is a capture error a client should see, carrying the
            # manager's state and a fixed sentence rather than the driver's own
            # message, which can name a device or a path (M14.11/M14.22).
            publish_capture(
                self._publisher,
                EventType.CAPTURE_ERROR,
                self._snapshot(),
                reason=STOP_FAILED_REASON,
            )
            raise CaptureStopError() from exc

        # Capture has stopped, so no new packets can arrive: flush whatever the
        # persistence layer still holds (M7.18). A persistence failure is
        # isolated — the session stopped successfully and must still report
        # STOPPED, because a database problem is not a capture problem.
        self._flush_persistence()
        self._flush_connections()

        with self._lock:
            self._sniffer = None
            self._status = CaptureStatus.STOPPED
            self._error_message = None

        logger.info("Packet capture stopped (packets captured: %d)", self._packet_count)
        # Announced after the flush above, so the packet count on
        # ``capture.stopped`` is the final count for the session (M14.11).
        stopped = self._snapshot()
        publish_capture(self._publisher, EventType.CAPTURE_STOPPED, stopped)
        return stopped

    def get_status(self) -> CaptureStatusData:
        """Return a thread-safe snapshot of the current capture state."""
        self._refresh_state()
        return self._snapshot()

    def is_running(self) -> bool:
        """Return True while a capture session is active."""
        self._refresh_state()
        with self._lock:
            return self._status is CaptureStatus.RUNNING

    def get_packet_count(self) -> int:
        """Return the number of packets captured in the current/last session."""
        self._refresh_state()
        with self._lock:
            if self._sniffer is not None:
                self._packet_count = self._sniffer.get_packet_count()
            return self._packet_count

    def get_processed_packet_count(self) -> int:
        """Return how many packets were successfully normalized (M5)."""
        return self._pipeline.get_processed_count()

    def get_processing_error_count(self) -> int:
        """Return how many packets failed normalization (M5)."""
        return self._pipeline.get_processing_error_count()

    def get_statistics_error_count(self) -> int:
        """Return how many statistics updates failed (M6)."""
        return self._pipeline.get_statistics_error_count()

    def get_device_error_count(self) -> int:
        """Return how many device-discovery updates failed (M8.17)."""
        return self._pipeline.get_device_error_count()

    def get_connection_error_count(self) -> int:
        """Return how many connection-tracking updates failed (M9.20)."""
        return self._pipeline.get_connection_error_count()

    def get_detection_error_count(self) -> int:
        """Return how many detection evaluations failed (M10.21).

        Detection isolates its own rule failures (M10.17), so this is normally
        zero; it exists so a detection problem can never be invisible from the
        capture layer that feeds it.
        """
        return self._pipeline.get_detection_error_count()

    def get_alert_error_count(self) -> int:
        """Return how many alert-processing calls failed (M11.21).

        Alerting isolates its own failures (M11.26), so this is normally zero; it
        exists so an alerting problem can never be invisible from the capture
        layer that feeds it.
        """
        return self._pipeline.get_alert_error_count()

    def get_correlation_error_count(self) -> int:
        """Return how many correlation calls failed (M12.25).

        Correlation isolates its own failures (M12.25), so this is normally zero;
        it exists so a correlation problem can never be invisible from the
        capture layer that feeds it.
        """
        return self._pipeline.get_correlation_error_count()

    def get_pipeline(self) -> PacketPipeline:
        """Return the pipeline that normalizes packets and records statistics."""
        return self._pipeline

    # -- internal helpers -------------------------------------------------

    def _begin_start(self) -> str:
        """Validate preconditions and move to the STARTING state."""
        with self._lock:
            if self._status in _ACTIVE_STATUSES:
                raise CaptureAlreadyRunningError()

            interface = self._interface_manager.get_selected_interface()
            if interface is None:
                raise CaptureInterfaceError(
                    "No capture interface selected. Select an interface first."
                )
            try:
                self._interface_manager.validate_interface(interface.name)
            except InterfaceValidationError as exc:
                raise CaptureInterfaceError(
                    f"Selected interface '{interface.name}' is not available"
                ) from exc

            self._status = CaptureStatus.STARTING
            self._interface_name = interface.name
            self._packet_count = 0
            self._error_message = None
            logger.info("Packet capture starting on interface: %s", interface.name)
            return interface.name

    def _fail_start(self, exc: Exception) -> None:
        """Record a failed start attempt and return to a clean state."""
        with self._lock:
            self._sniffer = None
            self._status = CaptureStatus.ERROR
            self._error_message = (
                PERMISSION_DENIED_HINT
                if _is_permission_failure(exc)
                else WORKER_FAILED_HINT
            )
        logger.error("Packet capture failed to start: %s", exc)
        # Announced after the state is ERROR, so a subscriber reading the event
        # and the manager agrees about what happened (M14.11).
        publish_capture(
            self._publisher,
            EventType.CAPTURE_ERROR,
            self._snapshot(),
            reason=START_FAILED_REASON,
        )

    def _flush_persistence(self) -> None:
        """Write pending packets after capture stops (M7.18).

        This runs after ``sniffer.stop()`` has returned, so the capture thread
        is no longer producing packets and a final flush cannot race with new
        arrivals. The pipeline swallows any persistence failure, but the call is
        guarded anyway: a persistence problem must never turn a successful stop
        into a ``CaptureStopError``.
        """
        try:
            written = self._pipeline.flush_persistence()
        except Exception:  # noqa: BLE001 - persistence must not fail a stop
            logger.exception("Failed to flush persisted packets during stop")
            return
        if written:
            logger.info("Flushed %d buffered packet(s) on capture stop", written)

    def _flush_connections(self) -> None:
        """Write the aggregates of the conversations the session observed (M9.17).

        Like the packet flush above, this runs after ``sniffer.stop()`` has
        returned, so no conversation can be updated while its aggregate is being
        written. The call is guarded for the same reason: a storage problem must
        never turn a successful stop into a ``CaptureStopError``.
        """
        try:
            written = self._pipeline.flush_connections()
        except Exception:  # noqa: BLE001 - storage must not fail a stop
            logger.exception("Failed to flush tracked connections during stop")
            return
        if written:
            logger.info("Wrote %d connection aggregate(s) on capture stop", written)

    def _refresh_state(self) -> None:
        """Detect an unexpected worker termination and flag an error."""
        with self._lock:
            sniffer = self._sniffer
            if sniffer is None or self._status is not CaptureStatus.RUNNING:
                return
            self._packet_count = sniffer.get_packet_count()

            failure: BaseException | None = None
            check_health = getattr(sniffer, "check_health", None)
            if callable(check_health):
                try:
                    check_health()
                except Exception as exc:  # noqa: BLE001 - any failure means "not healthy"
                    failure = exc
            if failure is not None or not sniffer.is_running():
                self._sniffer = None
                self._status = CaptureStatus.ERROR
                # The exception itself is logged, not merely summarised. Scapy
                # opens the socket on its worker thread, so a refused raw socket
                # reaches this method rather than being raised by ``start()`` --
                # and without printing it here the only trace left was the word
                # "unexpectedly", which says nothing about what actually failed.
                if failure is not None:
                    logger.error("Packet capture worker stopped: %s", failure)
                    # The client-facing sentence is fixed and carries none of the
                    # exception's text; the detail above is for the server log.
                    self._error_message = (
                        PERMISSION_DENIED_HINT
                        if _is_permission_failure(failure)
                        else WORKER_FAILED_HINT
                    )
                else:
                    self._error_message = WORKER_FAILED_HINT
                    logger.error("Packet capture worker terminated unexpectedly")
                # A worker that died on its own is the one capture change nobody
                # asked for, so it is exactly the change worth streaming (M14.11).
                publish_capture(
                    self._publisher,
                    EventType.CAPTURE_ERROR,
                    self._snapshot(),
                    reason=WORKER_DIED_REASON,
                )

    def _snapshot(self) -> CaptureStatusData:
        """Build a status snapshot from the current state."""
        with self._lock:
            return CaptureStatusData(
                status=self._status.value,
                interface=self._interface_name,
                packet_count=self._packet_count,
                error=self._error_message,
            )


# Shared singleton used by the application at runtime.
_capture_manager: CaptureManager | None = None


def get_capture_manager() -> CaptureManager:
    """FastAPI dependency returning the shared capture manager instance."""
    global _capture_manager
    if _capture_manager is None:
        from app.devices.manager import get_device_manager
        from app.services.interface_manager import get_interface_manager
        from app.statistics.manager import get_statistics_manager

        interface_manager = get_interface_manager()
        statistics = get_statistics_manager()
        devices = get_device_manager()
        # Direction classification (M6.7) uses the real local IP addresses.
        statistics.set_local_addresses_provider(interface_manager.get_local_addresses)
        from app.alerts import get_alert_engine
        from app.config.settings import settings
        from app.connections.manager import get_connection_tracker
        from app.correlation import get_correlation_engine
        from app.detection import get_detection_engine
        from app.persistence.manager import get_packet_persistence
        from app.websockets import get_event_publisher

        # The tracker is a pipeline consumer like persistence and devices, so
        # the master switch only decides whether the capture path feeds it. The
        # read-only connection API keeps its own tracker either way (M9.20).
        connections = (
            get_connection_tracker()
            if settings.connection_tracking_enabled
            else None
        )
        # Detection is wired the same way: the master switch only decides
        # whether the capture path feeds the engine, while the read-only
        # findings API keeps working against the shared engine either way
        # (M10.21). Disabling it therefore removes detection cost from the hot
        # path without removing the detection layer from the application.
        detection = (
            get_detection_engine() if settings.detection_enabled else None
        )
        # Alerting is the final consumer, wired the same way again: the master
        # switch only decides whether the capture path hands M10's findings to
        # the alert engine, while the read-only alert API keeps working against
        # what is already stored (M11.24). With detection off there are no
        # findings to consume, so the engine is left out of the hot path.
        alerts = (
            get_alert_engine()
            if settings.alerts_enabled and detection is not None
            else None
        )
        # Correlation is the last consumer, wired the same way once more: the
        # master switch only decides whether the capture path hands the alerts
        # to the correlation engine, while the read-only incident API keeps
        # working against what the shared engine already holds (M12.25/M12.26).
        # With alerting off there are no alerts to consume, so it is left out of
        # the hot path entirely and costs nothing.
        correlation = (
            get_correlation_engine()
            if settings.correlation_enabled and alerts is not None
            else None
        )

        # The live stream (M14.13). One publisher shared by the pipeline and the
        # capture manager, both over the same process-wide manager, so a packet
        # event and a capture event can never end up on two registries that each
        # believe they see everything (M14.5).
        events = get_event_publisher()

        _capture_manager = CaptureManager(
            interface_manager=interface_manager,
            pipeline=PacketPipeline(
                statistics=statistics,
                devices=devices,
                persistence=get_packet_persistence(),
                connections=connections,
                detection=detection,
                alerts=alerts,
                correlation=correlation,
                events=events,
            ),
            events=events,
        )
    return _capture_manager
