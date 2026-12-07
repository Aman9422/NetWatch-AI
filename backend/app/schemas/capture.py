"""Pydantic schemas for the packet capture engine (M4)."""

from pydantic import BaseModel


class CaptureStatusData(BaseModel):
    """Current state of the packet capture engine.

    Returned by ``GET /api/v1/capture/status`` and by the start/stop endpoints.
    """

    status: str
    interface: str | None = None
    packet_count: int = 0
    #: Why the session is in the ``error`` state, when it is. ``None`` for every
    #: other status, so this is purely additive: a client that ignores it sees the
    #: payload it always saw.
    #:
    #: It exists because a capture session can fail *after* ``POST /start`` has
    #: already answered 200 — the platform opens the socket on the capture thread,
    #: so a refused raw socket surfaces a moment later. Without this field the
    #: client saw ``{"status": "error"}`` and nothing else, which is unfixable
    #: without reading the container log. The text is a fixed, safe sentence: it
    #: never carries the operating system's own message, a device name or a path.
    error: str | None = None
