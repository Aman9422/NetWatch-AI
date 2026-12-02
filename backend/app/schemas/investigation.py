"""Wire schemas for the investigation API (M26 §7).

Every payload here is a projection of a persisted row, plus the server-measured
facts a caller needs beside it. Three properties are deliberate:

**Timestamps are ISO-8601 UTC.** The rows store naive UTC — SQLite drops the
offset — so the timezone is re-attached once, here, rather than every client
assuming one. The same convention every other milestone's schemas use.

**``archived`` is a boolean derived from ``archived_at``.** A page needs to know
whether to show a "filed" badge, and it should not have to compare a timestamp to
now or to ``None`` itself. The timestamp is still present, because *when* it was
filed is a fact worth showing.

**``allowed_next_states`` travels with a detail payload.** The transition table
lives on the server, and a page that hard-coded it would be a second copy that
could disagree. Listing the reachable states makes the UI's buttons a rendering
of the server's answer rather than a re-derivation of it.

**What is deliberately absent.** No prompt, no raw model output, no numeric
confidence, and no evidence payload beyond what M24/M25 already measured and
bounded. A saved analysis carries the snapshot *it* stored, not a re-read of the
tables behind it.
"""

from __future__ import annotations

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from app.investigations.links import LINK_TYPES, RELATIONSHIP_STRENGTHS
from app.investigations.priority import DEFAULT_PRIORITY, PRIORITY_VALUES
from app.investigations.status import STATUS_VALUES, allowed_targets
from app.models.investigation import ANALYSIS_TYPES


def to_iso(value: datetime | None) -> str | None:
    """Render a naive-UTC datetime as ISO-8601 with an explicit ``+00:00``."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


class InvestigationView(BaseModel):
    """One investigation, as a listing or a detail view shows it."""

    investigation_id: int
    title: str
    description: str | None = None
    status: str = Field(description="One of: open, in_progress, under_review, closed")
    priority: str = Field(description="One of: urgent, high, normal, low")
    primary_alert_id: int | None = Field(
        default=None,
        description=(
            "The alert this investigation started from. Null when it was created "
            "without one, or when that alert has since been deleted — the "
            "investigation itself survives either way."
        ),
    )
    created_at: str | None = Field(default=None, description="ISO-8601 UTC")
    updated_at: str | None = Field(default=None, description="ISO-8601 UTC")
    archived_at: str | None = Field(
        default=None, description="ISO-8601 UTC when filed away, or null"
    )
    archived: bool = Field(
        default=False,
        description="True when archived_at is set. Not a fifth status.",
    )
    link_count: int = 0
    note_count: int = 0
    analysis_count: int = 0


class InvestigationDetailData(InvestigationView):
    """One investigation with the facts a workspace needs up front."""

    allowed_next_states: list[str] = Field(
        default_factory=list,
        description=(
            "The states this investigation may move to, from the server's "
            "transition table. Empty when it is archived or closed."
        ),
    )
    linked_alerts: list[int] = Field(
        default_factory=list,
        description="Alert ids linked to this investigation, oldest link first",
    )
    other_investigations_for_alert: list[int] = Field(
        default_factory=list,
        description=(
            "Other investigations anchored on the same primary alert. "
            "Informational: re-investigation is permitted, never blocked."
        ),
    )


class InvestigationListData(BaseModel):
    """Payload of the investigation collection endpoint."""

    count: int = 0
    total: int = 0
    limit: int = 50
    offset: int = 0
    has_more: bool | None = None
    investigations: list[InvestigationView] = Field(default_factory=list)


class InvestigationSummaryData(BaseModel):
    """Payload of the investigation summary endpoint."""

    total: int = 0
    archived: int = 0
    active: int = 0
    by_status: dict[str, int] = Field(default_factory=dict)
    by_priority: dict[str, int] = Field(default_factory=dict)


class InvestigationCreateRequest(BaseModel):
    """Body of the investigation-creation endpoint (M26 §7.1).

    ``primary_alert_id`` is optional: an investigation may be opened before the
    alert it concerns is known, and requiring one would force an operator to
    attach the wrong alert to get started.
    """

    title: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=8000)
    priority: str = Field(
        default=DEFAULT_PRIORITY,
        description=f"One of: {', '.join(PRIORITY_VALUES)}",
    )
    primary_alert_id: int | None = Field(
        default=None, ge=1, description="The alert this investigation starts from"
    )


class InvestigationUpdateRequest(BaseModel):
    """Body of the investigation-update endpoint (M26 §7.2).

    **There is no ``status`` field.** A status moves only through the explicit
    lifecycle actions, so this body cannot express one and a mis-typed status
    cannot reach the transition table as a silent edit.
    """

    title: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=8000)
    priority: str | None = Field(
        default=None, description=f"One of: {', '.join(PRIORITY_VALUES)}"
    )
    primary_alert_id: int | None = Field(default=None, ge=1)
    clear_primary_alert: bool = Field(
        default=False,
        description="Detach the primary alert. Separate from a null id, which means 'leave it'.",
    )


class InvestigationLinkView(BaseModel):
    """One link between an investigation and a persisted record."""

    link_id: int
    link_type: str = Field(description=f"One of: {', '.join(LINK_TYPES)}")
    record_id: int
    relationship_strength: str = Field(
        description=f"One of: {', '.join(RELATIONSHIP_STRENGTHS)}"
    )
    description: str | None = None
    created_at: str | None = Field(default=None, description="ISO-8601 UTC")


class InvestigationLinkListData(BaseModel):
    """Payload of the link collection endpoint."""

    count: int = 0
    investigation_id: int
    links: list[InvestigationLinkView] = Field(default_factory=list)


class InvestigationLinkCreateRequest(BaseModel):
    """Body of the link-creation endpoint (M26 §7.4).

    ``relationship_strength`` defaults to ``contextual`` on the server: the
    weakest honest claim, so asserting a direct relationship is a deliberate act
    rather than a default.
    """

    link_type: str = Field(description=f"One of: {', '.join(LINK_TYPES)}")
    record_id: int = Field(ge=1, description="The referenced record's primary key")
    relationship_strength: str | None = Field(default=None)
    description: str | None = Field(default=None, max_length=500)


class InvestigationNoteView(BaseModel):
    """One operator-written note (M26 §3.4).

    Untrusted content: rendered as text, never interpreted as an instruction.
    """

    note_id: int
    content: str
    created_at: str | None = Field(default=None, description="ISO-8601 UTC")
    updated_at: str | None = Field(default=None, description="ISO-8601 UTC")


class InvestigationNoteListData(BaseModel):
    """Payload of the note collection endpoint."""

    count: int = 0
    investigation_id: int
    notes: list[InvestigationNoteView] = Field(default_factory=list)


class InvestigationNoteCreateRequest(BaseModel):
    """Body of the note-creation endpoint."""

    content: str = Field(
        min_length=1,
        description=(
            "The note text. The configured character budget is enforced by the "
            "service and reported when exceeded."
        ),
    )


class InvestigationNoteUpdateRequest(BaseModel):
    """Body of the note-update endpoint."""

    content: str = Field(min_length=1)


class InvestigationAnalysisView(BaseModel):
    """One saved analysis in a history listing (M26 §7.7)."""

    analysis_id: int
    analysis_type: str = Field(description=f"One of: {', '.join(ANALYSIS_TYPES)}")
    alert_id: int | None = None
    model: str = ""
    generated_at: str | None = Field(default=None, description="ISO-8601 UTC")
    created_at: str | None = Field(default=None, description="ISO-8601 UTC")
    snapshot_version: int = 1
    snapshot_chars: int = Field(
        default=0, description="Size of the stored snapshot, in characters"
    )


class InvestigationAnalysisDetailData(InvestigationAnalysisView):
    """One saved analysis with its stored payload (M26 §7.7).

    ``payload`` is the analysis exactly as it was returned and stored. It is
    **not** rebuilt from the database on read, so what a page shows here is what
    the operator saw at the time, including evidence that may since have expired.
    """

    payload: dict[str, object] = Field(default_factory=dict)


class InvestigationAnalysisListData(BaseModel):
    """Payload of the saved-analysis collection endpoint."""

    count: int = 0
    total: int = 0
    limit: int = 50
    offset: int = 0
    has_more: bool | None = None
    investigation_id: int
    analyses: list[InvestigationAnalysisView] = Field(default_factory=list)


class InvestigationAnalysisGenerateRequest(BaseModel):
    """Body of an analysis generation endpoint (M26 §7.6).

    **There is no field for a prompt, a model, a host, a timeout or an evidence
    payload.** The only thing a caller may name is which *already linked* alert to
    analyse, and even that is optional: omitting it uses the investigation's own
    primary alert. A client therefore cannot supply its own evidence or choose
    which model runs — the analysis is grounded in the server's records and the
    server's configuration, or it is refused (M26 §11).

    ``alert_id`` exists because an investigation may link several alerts, and
    "analyse the one I am looking at" is a real workflow. It is validated against
    the investigation's primary alert and its alert links; an id from anywhere
    else is a 400 rather than an analysis of an unrelated record.
    """

    alert_id: int | None = Field(
        default=None,
        ge=1,
        description=(
            "Which linked alert to analyse. Omit to use the investigation's "
            "primary alert. Must be the primary alert or an alert already "
            "linked to this investigation."
        ),
    )


class InvestigationComparisonSide(BaseModel):
    """One side of a comparison, reduced to the facts that were measured.

    Deliberately not the whole snapshot: a comparison view shows what differs,
    and both full payloads are one request away through the saved-analysis
    endpoint. This is the summary the diff was computed from.
    """

    analysis_id: int
    analysis_type: str
    model: str = ""
    generated_at: str | None = Field(default=None, description="ISO-8601 UTC")
    reference_count: int = Field(
        default=0, description="How many record references this snapshot names"
    )
    truncated: bool = Field(
        default=False,
        description=(
            "True when this snapshot records that evidence was withheld. Governs "
            "how an absent reference may be read."
        ),
    )
    sources: dict[str, str] = Field(
        default_factory=dict, description="Source name to availability state"
    )


class InvestigationComparisonData(BaseModel):
    """Payload of the analysis-comparison endpoint (M26 §8).

    **Record-level differences are measured; AI prose differences are quoted.**
    The two are separate fields so a page cannot blur a fact into a hypothesis.
    There is no numeric confidence anywhere, and no field claims that an activity
    stopped — only that a reference was or was not present in each snapshot.
    """

    investigation_id: int
    analysis_type: str = Field(description="The type both sides share")
    left: InvestigationComparisonSide
    right: InvestigationComparisonSide
    new_references: list[str] = Field(
        default_factory=list,
        description="Present in the later snapshot, not in the earlier one",
    )
    missing_references: list[str] = Field(
        default_factory=list,
        description=(
            "Present in the earlier snapshot, not in the later one. NOT evidence "
            "that the activity stopped."
        ),
    )
    changed_relationships: list[dict[str, str]] = Field(
        default_factory=list,
        description="References whose backend classification differs",
    )
    changed_sources: list[dict[str, str]] = Field(
        default_factory=list,
        description="Sources whose availability state differs",
    )
    completeness_changes: list[dict[str, object]] = Field(
        default_factory=list,
        description="Coverage fields whose measured value differs",
    )
    observations_added: list[str] = Field(default_factory=list)
    observations_removed: list[str] = Field(default_factory=list)
    recommendations_added: list[str] = Field(default_factory=list)
    recommendations_removed: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(
        default_factory=list,
        description=(
            "What this comparison cannot conclude. Always non-empty: a diff with "
            "no stated limits invites being read as a measurement of the network."
        ),
    )


class InvestigationAnalysisSavedData(BaseModel):
    """Payload of a successful analysis generation-and-save (M26 §7.6).

    Both halves are reported because they can differ: ``analysis`` is what the
    model produced, and ``saved`` says whether it is now in the history. A
    generation that could not be stored is an error response, not this payload
    with ``saved: false`` — the point of the field is to be redundant with the
    status code, so a caller reading only the body is never misled.
    """

    investigation_id: int
    analysis_id: int
    analysis_type: str
    alert_id: int | None = None
    model: str = ""
    generated_at: str
    snapshot_version: int = 1
    snapshot_chars: int = 0
    saved: bool = True
    payload: dict[str, object] = Field(default_factory=dict)


def investigation_status_values() -> tuple[str, ...]:
    """Return the four lifecycle states, for documentation and validation."""
    return STATUS_VALUES


def investigation_next_states(status: str) -> list[str]:
    """Return the states reachable from ``status``, as the server decides them."""
    return list(allowed_targets(status))


__all__ = [
    "InvestigationAnalysisDetailData",
    "InvestigationAnalysisGenerateRequest",
    "InvestigationAnalysisListData",
    "InvestigationAnalysisSavedData",
    "InvestigationAnalysisView",
    "InvestigationComparisonData",
    "InvestigationComparisonSide",
    "InvestigationCreateRequest",
    "InvestigationDetailData",
    "InvestigationLinkCreateRequest",
    "InvestigationLinkListData",
    "InvestigationLinkView",
    "InvestigationListData",
    "InvestigationNoteCreateRequest",
    "InvestigationNoteListData",
    "InvestigationNoteUpdateRequest",
    "InvestigationNoteView",
    "InvestigationSummaryData",
    "InvestigationUpdateRequest",
    "InvestigationView",
    "investigation_next_states",
    "investigation_status_values",
    "to_iso",
]
