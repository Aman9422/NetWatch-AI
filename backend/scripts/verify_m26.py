"""Verify the M26 investigation surface without a model or a browser.

Three checks, each answering a question a unit test alone would not:

1. **Are the routes actually mounted?** M26 §7 lists paths; this prints the ones
   the running application registered under ``/api/v1/investigations``, so a
   router that was written but never included is caught here rather than by a 404
   in a browser.
2. **Does the comparison measure what it claims?** Two hand-built snapshots are
   compared and the resulting diff is printed, so the deterministic path is
   demonstrated on values a reader can check by eye.
3. **Does an incompatible pair refuse?** An alert analysis and a sequence
   analysis must not be compared, and the error must say why.

Run from ``backend/``::

    python scripts/verify_m26.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.investigations.analyses import SavedAnalysis
from app.investigations.comparison import (
    IncompatibleComparisonError,
    compare_analyses,
)
from app.main import app


def list_routes() -> list[str]:
    """Return every investigation path the application registered."""
    return sorted(
        route.path
        for route in app.routes
        if getattr(route, "path", "").startswith("/api/v1/investigations")
    )


def _sequence_snapshot(
    analysis_id: int,
    generated_at: str,
    *,
    events: list[tuple[str, str]],
    sources: dict[str, str],
    truncated: bool,
    covered: int,
) -> SavedAnalysis:
    """Build one stored sequence analysis for the comparison check."""
    return SavedAnalysis(
        investigation_id=1,
        analysis_id=analysis_id,
        analysis_type="sequence",
        alert_id=7,
        model="llama3.2:3b",
        generated_at=generated_at,
        snapshot_version=1,
        created_at=generated_at,
        snapshot_chars=len(str(events)),
        payload={
            "events": [
                {
                    "event_id": event_id,
                    "relationship": {"strength": strength},
                }
                for event_id, strength in events
            ],
            "undated_events": [],
            "sources": [
                {"name": name, "state": state} for name, state in sources.items()
            ],
            "completeness": {
                "events_total": covered + 2,
                "events_included": covered,
                "events_truncated": truncated,
                "undated_events": 0,
            },
            "dropped_events": [],
            "analysis": {
                "possible_patterns": ["Repeated outbound attempts"],
                "recommended_investigation": ["Review the destination host"],
            },
        },
    )


def demonstrate_comparison() -> None:
    """Compare two sequence snapshots and print the measured diff."""
    earlier = _sequence_snapshot(
        10,
        "2026-11-30T09:00:00+00:00",
        events=[("alert:7", "direct"), ("connection:3", "strong")],
        sources={"connections": "available", "anomalies": "available"},
        truncated=False,
        covered=2,
    )
    later = _sequence_snapshot(
        11,
        "2026-12-01T09:00:00+00:00",
        events=[
            ("alert:7", "direct"),
            ("connection:3", "contextual"),
            ("anomaly:44", "contextual"),
        ],
        sources={"connections": "available", "anomalies": "unavailable"},
        truncated=True,
        covered=3,
    )

    comparison = compare_analyses(1, earlier, later)
    print("\n-- comparison --")
    print(f"new references       : {list(comparison.new_references)}")
    print(f"missing references   : {list(comparison.missing_references)}")
    print(f"changed relationships: {list(comparison.changed_relationships)}")
    print(f"changed sources      : {list(comparison.changed_sources)}")
    for note in comparison.limitations:
        print(f"limitation           : {note}")


def demonstrate_refusal() -> None:
    """Show that two different analysis types are refused."""
    alert_analysis = SavedAnalysis(
        investigation_id=1,
        analysis_id=20,
        analysis_type="alert",
        alert_id=7,
        model="llama3.2:3b",
        generated_at="2026-12-01T10:00:00+00:00",
        snapshot_version=1,
        created_at="2026-12-01T10:00:00+00:00",
        snapshot_chars=2,
        payload={},
    )
    sequence_analysis = _sequence_snapshot(
        21,
        "2026-12-01T11:00:00+00:00",
        events=[("alert:7", "direct")],
        sources={"connections": "available"},
        truncated=False,
        covered=1,
    )
    try:
        compare_analyses(1, alert_analysis, sequence_analysis)
    except IncompatibleComparisonError as exc:
        print("\n-- refusal --")
        print(str(exc))
        return
    raise AssertionError("an alert and a sequence analysis were compared")


def main() -> int:
    """Run the three checks and print a summary."""
    routes = list_routes()
    print(f"investigation routes registered: {len(routes)}")
    for path in routes:
        print(f"  {path}")

    demonstrate_comparison()
    demonstrate_refusal()
    print("\nM26 verification completed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
