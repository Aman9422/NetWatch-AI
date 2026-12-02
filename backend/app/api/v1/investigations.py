"""Investigation API (M26 section 7).

Four resource groups over the investigation tables -- investigations, their
links, their notes and their saved analyses -- plus two generation routes that
reuse M24 and M25 unchanged.

Three properties of this module are deliberate decisions, not conventions picked
up by habit:

* **No PATCH and no arbitrary status field.** Every mutation is an explicit POST
  action, matching the alert and incident routers. A status moves only through
  /start, /submit-for-review, /close and /archive, each of which goes through
  app.investigations.status.validate_transition.
* **The analysis routes hold no database session across generation.** They do not
  depend on get_db. They open and close a short session to validate the request,
  generate with nothing open, then persist through AnalysisPersistenceService,
  which opens its own session. That is M26 section 5 implemented structurally.
* **Reuse, not a second AI path.** get_analyst and get_sequence_analyst are
  imported from the M23/M24/M25 router, so a generation here shares that
  instance's enabled switch, prompt bound, single generation slot and timeout.

Every failure is a controlled ApiError subclass in the project envelope, naming
the field that failed and never carrying a stack trace, a path, a prompt or raw
model output (M13.30).
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai.analyst.sequence.collector import SequenceWindowError
from app.ai.analyst.sequence.service import (
    InsufficientSequenceError,
    SequenceAnalyst,
)
from app.ai.analyst.service import AlertAnalyst
from app.ai.exceptions import LlmError
from app.api.common import (
    ApiError,
    BadRequestError,
    ConflictError,
    ErrorCode,
    InvalidFilterError,
    NotFoundError,
    PageWindow,
    page_meta,
    success_payload,
)
from app.api.v1.ai import (
    SequenceValidationError,
    _to_api_error,
    get_analyst,
    get_sequence_analyst,
)
from app.config.settings import settings
from app.database.session import get_db
from app.investigations.analyses import (
    ANALYSIS_TYPE_ALERT,
    ANALYSIS_TYPE_SEQUENCE,
    AnalysisPersistenceError,
    AnalysisPersistenceService,
    SavedAnalysis,
    SnapshotTooLargeError,
    build_alert_analysis_payload,
    build_sequence_analysis_payload,
    decode_snapshot,
)
from app.investigations.comparison import (
    AnalysisComparison,
    AnalysisSnapshot,
    IncompatibleComparisonError,
    compare_analyses,
)
from app.investigations.links import (
    LINK_TYPES,
    RELATIONSHIP_STRENGTHS,
    InvalidLinkError,
)
from app.investigations.priority import PRIORITY_VALUES
from app.investigations.service import (
    InvestigationError,
    InvestigationService,
    LinkService,
    NoteService,
)
from app.investigations.status import (
    STATUS_VALUES,
    InvalidArchiveError,
    InvalidInvestigationTransition,
)
from app.models.investigation import (
    Investigation,
    InvestigationAnalysis,
    InvestigationLink,
    InvestigationNote,
)
from app.persistence.session_factory import SessionFactory, app_session_factory
from app.repositories.investigation import InvestigationRepository
from app.schemas.investigation import (
    InvestigationAnalysisDetailData,
    InvestigationAnalysisGenerateRequest,
    InvestigationAnalysisListData,
    InvestigationAnalysisSavedData,
    InvestigationAnalysisView,
    InvestigationComparisonData,
    InvestigationComparisonSide,
    InvestigationCreateRequest,
    InvestigationDetailData,
    InvestigationLinkCreateRequest,
    InvestigationLinkListData,
    InvestigationLinkView,
    InvestigationListData,
    InvestigationNoteCreateRequest,
    InvestigationNoteListData,
    InvestigationNoteUpdateRequest,
    InvestigationNoteView,
    InvestigationSummaryData,
    InvestigationUpdateRequest,
    InvestigationView,
    to_iso,
)

logger = logging.getLogger(__name__)

router = APIRouter()

#: Most links one listing returns. Matches the per-investigation cap, so a full
#: link list is one page rather than a silently truncated view.
MAX_LIST_LINKS = 500

#: Most notes one listing returns. A page of notes is prose; 200 is generous.
MAX_LIST_NOTES = 200


# -- dependencies ----------------------------------------------------------


def get_investigation_service(
    db: Session = Depends(get_db),
) -> InvestigationService:
    """Return the investigation service over this request's session."""
    return InvestigationService(db)


def get_link_service(db: Session = Depends(get_db)) -> LinkService:
    """Return the link service over this request's session."""
    return LinkService(db)


def get_note_service(db: Session = Depends(get_db)) -> NoteService:
    """Return the note service over this request's session."""
    return NoteService(db)


def get_persistence() -> AnalysisPersistenceService:
    """Return the analysis persistence service.

    Bound to the application session factory rather than to a request session,
    because it opens its own short-lived session after generation (M26 section 5).
    """
    return AnalysisPersistenceService()


# -- projections -----------------------------------------------------------


def _counts(db: Session, investigation_id: int) -> tuple[int, int, int]:
    """Return (links, notes, analyses) for one investigation.

    Three cheap COUNT queries rather than loading rows: a listing shows the
    numbers and never the records, so loading them would be work to discard.
    """

    def _count(model) -> int:
        return int(
            db.scalar(
                select(func.count())
                .select_from(model)
                .where(model.investigation_id == investigation_id)
            )
            or 0
        )

    return (
        _count(InvestigationLink),
        _count(InvestigationNote),
        _count(InvestigationAnalysis),
    )


def _view(db: Session, row: Investigation) -> InvestigationView:
    """Project one investigation row onto the listing view."""
    links, notes, analyses = _counts(db, int(row.id))
    return InvestigationView(
        investigation_id=int(row.id),
        title=row.title,
        description=row.description,
        status=row.status,
        priority=row.priority,
        primary_alert_id=row.primary_alert_id,
        created_at=to_iso(row.created_at),
        updated_at=to_iso(row.updated_at),
        archived_at=to_iso(row.archived_at),
        archived=row.archived_at is not None,
        link_count=links,
        note_count=notes,
        analysis_count=analyses,
    )


def _detail(
    db: Session, service: InvestigationService, row: Investigation
) -> InvestigationDetailData:
    """Project one investigation row onto the detail view."""
    base = _view(db, row)
    linked_alerts = [
        int(value)
        for value in db.scalars(
            select(InvestigationLink.record_id)
            .where(
                InvestigationLink.investigation_id == int(row.id),
                InvestigationLink.link_type == "alert",
            )
            .order_by(InvestigationLink.created_at, InvestigationLink.id)
        ).all()
    ]
    others: list[int] = []
    if row.primary_alert_id is not None:
        others = [
            int(other.id)
            for other in service.investigations_for_alert(
                int(row.primary_alert_id)
            )
            if int(other.id) != int(row.id)
        ]
    return InvestigationDetailData(
        **base.model_dump(),
        allowed_next_states=list(service.allowed_next_states(int(row.id))),
        linked_alerts=linked_alerts,
        other_investigations_for_alert=others,
    )


def _link_view(row: InvestigationLink) -> InvestigationLinkView:
    """Project one link row onto the wire view."""
    return InvestigationLinkView(
        link_id=int(row.id),
        link_type=row.link_type,
        record_id=int(row.record_id),
        relationship_strength=row.relationship_strength,
        description=row.description,
        created_at=to_iso(row.created_at),
    )


def _note_view(row: InvestigationNote) -> InvestigationNoteView:
    """Project one note row onto the wire view."""
    return InvestigationNoteView(
        note_id=int(row.id),
        content=row.content,
        created_at=to_iso(row.created_at),
        updated_at=to_iso(row.updated_at),
    )


def _analysis_view(row: InvestigationAnalysis) -> InvestigationAnalysisView:
    """Project one saved-analysis row onto the history view."""
    saved = decode_snapshot(row)
    return InvestigationAnalysisView(
        analysis_id=saved.analysis_id,
        analysis_type=saved.analysis_type,
        alert_id=saved.alert_id,
        model=saved.model,
        generated_at=saved.generated_at or None,
        created_at=saved.created_at or None,
        snapshot_version=saved.snapshot_version,
        snapshot_chars=saved.snapshot_chars,
    )


# -- error translation -----------------------------------------------------


def translate_investigation_error(exc: InvestigationError) -> Exception:
    """Translate a refused service operation onto the documented status.

    A duplicate link and a reached link cap are 409 because the request was
    understood and the state refuses it. An archived investigation is also a 409:
    the record exists and is filed. Everything else is a 400 naming the field,
    because the caller supplied something the server will not accept.
    """
    message = str(exc)
    if "already links" in message:
        return ConflictError(
            message, code=ErrorCode.DUPLICATE_LINK, field="record_id"
        )
    if exc.field == "links":
        return ConflictError(
            message, code=ErrorCode.LINK_LIMIT_REACHED, field="links"
        )
    if "archived" in message:
        return ConflictError(
            message, code=ErrorCode.ARCHIVED_INVESTIGATION, field=exc.field
        )
    return BadRequestError(message, code=ErrorCode.INVALID_REQUEST, field=exc.field)


def not_found(investigation_id: int) -> NotFoundError:
    """Return the standard investigation-not-found error."""
    return NotFoundError(
        f"Investigation {investigation_id} not found",
        code=ErrorCode.INVESTIGATION_NOT_FOUND,
        field="investigation_id",
    )


# -- collection routes -----------------------------------------------------


@router.post("", response_model=None, status_code=201)
def create_investigation(
    body: InvestigationCreateRequest,
    service: InvestigationService = Depends(get_investigation_service),
    db: Session = Depends(get_db),
) -> dict:
    """Create one investigation (M26 section 7.1).

    An optional primary_alert_id anchors it on an existing alert; when supplied
    the alert is verified before the row is written. Creating a second
    investigation for the same alert is permitted -- re-investigation is a real
    workflow -- and the response reports the others that already exist so the
    operator sees them rather than being silently blocked.
    """
    try:
        row = service.create(
            title=body.title,
            description=body.description,
            priority=body.priority,
            primary_alert_id=body.primary_alert_id,
        )
    except InvestigationError as exc:
        raise translate_investigation_error(exc) from exc

    payload = _view(db, row)
    others: list[int] = []
    if row.primary_alert_id is not None:
        others = [
            int(other.id)
            for other in service.investigations_for_alert(
                int(row.primary_alert_id)
            )
            if int(other.id) != int(row.id)
        ]
    logger.info(
        "Investigation %s created (priority=%s, alert=%s, others_for_alert=%d)",
        row.id,
        row.priority,
        row.primary_alert_id,
        len(others),
    )
    return success_payload(
        "Investigation created",
        {
            **payload.model_dump(mode="json"),
            "other_investigations_for_alert": others,
        },
    )


@router.get("", response_model=None)
def list_investigations(
    status: list[str] | None = Query(
        default=None, description="Keep only investigations in these states"
    ),
    priority: list[str] | None = Query(
        default=None, description="Keep only investigations at these priorities"
    ),
    primary_alert_id: int | None = Query(
        default=None, ge=1, description="Keep only investigations on this alert"
    ),
    archived: bool | None = Query(
        default=None,
        description="true for archived only, false for live only, omitted for both",
    ),
    limit: int | None = Query(
        default=None,
        ge=1,
        le=settings.investigation_max_page_size,
        description="Maximum number of investigations to return",
    ),
    offset: int = Query(default=0, ge=0, description="Number to skip"),
    service: InvestigationService = Depends(get_investigation_service),
    db: Session = Depends(get_db),
) -> dict:
    """Return stored investigations, newest first (M26 section 7.1).

    Filters combine with AND. A rejected status or priority is a 400 naming the
    parameter rather than a silently wider result.
    """
    page_limit = int(
        limit if limit is not None else settings.investigation_default_page_size
    )
    try:
        rows, total = service.list(
            statuses=tuple(status) if status else None,
            priorities=tuple(priority) if priority else None,
            primary_alert_id=primary_alert_id,
            archived=archived,
            limit=page_limit,
            offset=offset,
        )
    except ValueError as exc:
        raise InvalidFilterError(str(exc), field="filter") from exc

    views = [_view(db, row) for row in rows]
    payload = InvestigationListData(
        **page_meta(len(views), PageWindow(page_limit, offset), total=total),
        investigations=views,
    )
    logger.info(
        "Returning %d investigation(s) of %d via API", payload.count, payload.total
    )
    return success_payload(
        "Investigations retrieved", payload.model_dump(mode="json")
    )


@router.get("/summary", response_model=None)
def investigation_summary(
    service: InvestigationService = Depends(get_investigation_service),
) -> dict:
    """Return investigation counts by status and priority (M26 section 7.1).

    Registered before /{investigation_id} so "summary" can never be parsed as an
    id.
    """
    summary = service.summary()
    payload = InvestigationSummaryData(
        total=summary.total,
        archived=summary.archived,
        active=summary.active,
        by_status=summary.by_status,
        by_priority=summary.by_priority,
    )
    return success_payload(
        "Investigation summary retrieved", payload.model_dump(mode="json")
    )


@router.get("/vocabulary", response_model=None)
def investigation_vocabulary() -> dict:
    """Return the closed vocabularies a client needs to build a form.

    Statuses, priorities, link types and relationship strengths, each read from
    the module that owns it. A page that hard-coded these would be a second copy
    that could drift.
    """
    return success_payload(
        "Investigation vocabulary retrieved",
        {
            "statuses": list(STATUS_VALUES),
            "priorities": list(PRIORITY_VALUES),
            "link_types": list(LINK_TYPES),
            "relationship_strengths": list(RELATIONSHIP_STRENGTHS),
        },
    )


# -- detail and update -----------------------------------------------------


@router.get("/{investigation_id}", response_model=None)
def get_investigation(
    investigation_id: int,
    service: InvestigationService = Depends(get_investigation_service),
    db: Session = Depends(get_db),
) -> dict:
    """Return one investigation with its counts and reachable states."""
    row = service.get(investigation_id)
    if row is None:
        raise not_found(investigation_id)
    return success_payload(
        "Investigation retrieved",
        _detail(db, service, row).model_dump(mode="json"),
    )


@router.post("/{investigation_id}/update", response_model=None)
def update_investigation(
    investigation_id: int,
    body: InvestigationUpdateRequest,
    service: InvestigationService = Depends(get_investigation_service),
    db: Session = Depends(get_db),
) -> dict:
    """Edit an investigation's metadata (M26 section 7.2).

    Cannot change the status. That moves only through the lifecycle actions, so
    a mis-typed status cannot arrive here as a silent edit.
    """
    try:
        row = service.update(
            investigation_id,
            title=body.title,
            description=body.description,
            priority=body.priority,
            primary_alert_id=body.primary_alert_id,
            clear_primary_alert=body.clear_primary_alert,
        )
    except InvestigationError as exc:
        raise translate_investigation_error(exc) from exc
    if row is None:
        raise not_found(investigation_id)
    logger.info("Investigation %s updated", investigation_id)
    return success_payload(
        "Investigation updated",
        _detail(db, service, row).model_dump(mode="json"),
    )


# -- lifecycle actions -----------------------------------------------------


def apply_transition(
    investigation_id: int,
    target: str,
    service: InvestigationService,
    db: Session,
) -> dict:
    """Run one validated lifecycle move and render the result.

    Shared by the four action routes so there is one implementation of "move an
    investigation" rather than four that could diverge.
    """
    try:
        row = service.transition(investigation_id, target)
    except InvalidInvestigationTransition as exc:
        logger.info(
            "Rejected investigation %s transition: %s", investigation_id, exc
        )
        raise ConflictError(
            str(exc),
            code=ErrorCode.INVALID_INVESTIGATION_TRANSITION,
            field="status",
        ) from exc
    except InvestigationError as exc:
        raise translate_investigation_error(exc) from exc
    if row is None:
        raise not_found(investigation_id)
    return success_payload(
        "Investigation status updated",
        _detail(db, service, row).model_dump(mode="json"),
    )


@router.post("/{investigation_id}/start", response_model=None)
def start_investigation(
    investigation_id: int,
    service: InvestigationService = Depends(get_investigation_service),
    db: Session = Depends(get_db),
) -> dict:
    """Move an investigation to in_progress."""
    return apply_transition(investigation_id, "in_progress", service, db)


@router.post("/{investigation_id}/submit-for-review", response_model=None)
def submit_investigation_for_review(
    investigation_id: int,
    service: InvestigationService = Depends(get_investigation_service),
    db: Session = Depends(get_db),
) -> dict:
    """Move an investigation to under_review."""
    return apply_transition(investigation_id, "under_review", service, db)


@router.post("/{investigation_id}/close", response_model=None)
def close_investigation(
    investigation_id: int,
    service: InvestigationService = Depends(get_investigation_service),
    db: Session = Depends(get_db),
) -> dict:
    """Move an investigation to closed.

    Terminal: M26 implements no reopen, deliberately. A new investigation is the
    honest way to look at the same alert again.
    """
    return apply_transition(investigation_id, "closed", service, db)


@router.post("/{investigation_id}/archive", response_model=None)
def archive_investigation(
    investigation_id: int,
    service: InvestigationService = Depends(get_investigation_service),
    db: Session = Depends(get_db),
) -> dict:
    """File a closed investigation away (M26 section 3.2).

    Only a closed investigation may be archived, and archival is a timestamp
    rather than a fifth status. Nothing is deleted: links, notes and saved
    analyses remain readable.
    """
    try:
        row = service.archive(investigation_id)
    except InvalidArchiveError as exc:
        raise ConflictError(
            str(exc),
            code=ErrorCode.INVALID_INVESTIGATION_TRANSITION,
            field="status",
        ) from exc
    except InvestigationError as exc:
        raise translate_investigation_error(exc) from exc
    if row is None:
        raise not_found(investigation_id)
    logger.info("Investigation %s archived", investigation_id)
    return success_payload(
        "Investigation archived",
        _detail(db, service, row).model_dump(mode="json"),
    )


# -- links -----------------------------------------------------------------


@router.get("/{investigation_id}/links", response_model=None)
def list_links(
    investigation_id: int,
    link_type: list[str] | None = Query(default=None),
    limit: int | None = Query(default=None, ge=1, le=MAX_LIST_LINKS),
    offset: int = Query(default=0, ge=0),
    links: LinkService = Depends(get_link_service),
) -> dict:
    """Return one investigation's links, oldest first."""
    try:
        rows = links.list(
            investigation_id,
            link_types=tuple(link_type) if link_type else None,
            limit=int(limit if limit is not None else MAX_LIST_LINKS),
            offset=offset,
        )
    except InvalidLinkError as exc:
        raise InvalidFilterError(str(exc), field=exc.field) from exc
    if rows is None:
        raise not_found(investigation_id)
    payload = InvestigationLinkListData(
        count=len(rows),
        investigation_id=investigation_id,
        links=[_link_view(row) for row in rows],
    )
    return success_payload(
        "Investigation links retrieved", payload.model_dump(mode="json")
    )


@router.post("/{investigation_id}/links", response_model=None, status_code=201)
def add_link(
    investigation_id: int,
    body: InvestigationLinkCreateRequest,
    links: LinkService = Depends(get_link_service),
) -> dict:
    """Link one persisted record to an investigation (M26 section 7.4).

    The referenced record is verified first, so a link always names something
    that exists. Incidents and findings are not link types -- both live in memory
    and would not survive a restart -- and a request naming one is a 400.
    """
    try:
        row = links.add(
            investigation_id,
            link_type=body.link_type,
            record_id=body.record_id,
            relationship_strength=body.relationship_strength,
            description=body.description,
        )
    except InvalidLinkError as exc:
        raise InvalidFilterError(str(exc), field=exc.field) from exc
    except InvestigationError as exc:
        raise translate_investigation_error(exc) from exc
    if row is None:
        raise not_found(investigation_id)
    logger.info(
        "Investigation %s linked to %s %s",
        investigation_id,
        row.link_type,
        row.record_id,
    )
    return success_payload(
        "Investigation link created", _link_view(row).model_dump(mode="json")
    )


@router.delete("/{investigation_id}/links/{link_id}", response_model=None)
def delete_link(
    investigation_id: int,
    link_id: int,
    links: LinkService = Depends(get_link_service),
) -> dict:
    """Remove one link from an investigation."""
    try:
        removed = links.remove(investigation_id, link_id)
    except InvestigationError as exc:
        if exc.field == "link_id":
            raise NotFoundError(
                str(exc), code=ErrorCode.LINK_NOT_FOUND, field="link_id"
            ) from exc
        raise translate_investigation_error(exc) from exc
    if removed is None:
        raise not_found(investigation_id)
    logger.info("Investigation %s unlinked %s", investigation_id, link_id)
    return success_payload(
        "Investigation link removed",
        {"investigation_id": investigation_id, "link_id": link_id, "removed": True},
    )


# -- notes -----------------------------------------------------------------


@router.get("/{investigation_id}/notes", response_model=None)
def list_notes(
    investigation_id: int,
    limit: int | None = Query(default=None, ge=1, le=MAX_LIST_NOTES),
    offset: int = Query(default=0, ge=0),
    notes: NoteService = Depends(get_note_service),
) -> dict:
    """Return one investigation's notes, oldest first."""
    rows = notes.list(
        investigation_id,
        limit=int(limit if limit is not None else MAX_LIST_NOTES),
        offset=offset,
    )
    if rows is None:
        raise not_found(investigation_id)
    payload = InvestigationNoteListData(
        count=len(rows),
        investigation_id=investigation_id,
        notes=[_note_view(row) for row in rows],
    )
    return success_payload(
        "Investigation notes retrieved", payload.model_dump(mode="json")
    )


@router.post("/{investigation_id}/notes", response_model=None, status_code=201)
def add_note(
    investigation_id: int,
    body: InvestigationNoteCreateRequest,
    notes: NoteService = Depends(get_note_service),
) -> dict:
    """Write one operator note (M26 section 3.4).

    The content is untrusted text. It is stored verbatim, rendered as text, and
    is not included in any AI prompt in M26.
    """
    try:
        row = notes.add(investigation_id, content=body.content)
    except InvestigationError as exc:
        raise translate_investigation_error(exc) from exc
    if row is None:
        raise not_found(investigation_id)
    logger.info("Investigation %s gained note %s", investigation_id, row.id)
    return success_payload(
        "Investigation note created", _note_view(row).model_dump(mode="json")
    )


@router.post("/{investigation_id}/notes/{note_id}/update", response_model=None)
def update_note(
    investigation_id: int,
    note_id: int,
    body: InvestigationNoteUpdateRequest,
    notes: NoteService = Depends(get_note_service),
) -> dict:
    """Replace a note's text."""
    try:
        row = notes.update(investigation_id, note_id, content=body.content)
    except InvestigationError as exc:
        if exc.field == "note_id":
            raise NotFoundError(
                str(exc), code=ErrorCode.NOTE_NOT_FOUND, field="note_id"
            ) from exc
        raise translate_investigation_error(exc) from exc
    if row is None:
        raise not_found(investigation_id)
    return success_payload(
        "Investigation note updated", _note_view(row).model_dump(mode="json")
    )


@router.delete("/{investigation_id}/notes/{note_id}", response_model=None)
def delete_note(
    investigation_id: int,
    note_id: int,
    notes: NoteService = Depends(get_note_service),
) -> dict:
    """Delete one note."""
    try:
        removed = notes.delete(investigation_id, note_id)
    except InvestigationError as exc:
        if exc.field == "note_id":
            raise NotFoundError(
                str(exc), code=ErrorCode.NOTE_NOT_FOUND, field="note_id"
            ) from exc
        raise translate_investigation_error(exc) from exc
    if removed is None:
        raise not_found(investigation_id)
    return success_payload(
        "Investigation note removed",
        {"investigation_id": investigation_id, "note_id": note_id, "removed": True},
    )


# -- saved analyses --------------------------------------------------------


@router.get("/{investigation_id}/analyses", response_model=None)
def list_analyses(
    investigation_id: int,
    analysis_type: list[str] | None = Query(default=None),
    limit: int | None = Query(
        default=None, ge=1, le=settings.investigation_max_page_size
    ),
    offset: int = Query(default=0, ge=0),
    service: InvestigationService = Depends(get_investigation_service),
    persistence: AnalysisPersistenceService = Depends(get_persistence),
) -> dict:
    """Return saved analyses, newest first (M26 section 7.7).

    Never invokes the model. This is a read of stored rows; the payload each one
    carries is the snapshot written when it was generated.
    """
    if service.get(investigation_id) is None:
        raise not_found(investigation_id)
    page_limit = int(
        limit if limit is not None else settings.investigation_default_page_size
    )
    types = tuple(analysis_type) if analysis_type else None
    rows = persistence.list(
        investigation_id, analysis_types=types, limit=page_limit, offset=offset
    )
    total = persistence.count(investigation_id, analysis_types=types)
    views = [_analysis_view(row) for row in rows]
    payload = InvestigationAnalysisListData(
        **page_meta(len(views), PageWindow(page_limit, offset), total=total),
        investigation_id=investigation_id,
        analyses=views,
    )
    return success_payload(
        "Saved analyses retrieved", payload.model_dump(mode="json")
    )


@router.get("/{investigation_id}/analyses/{analysis_id}", response_model=None)
def get_analysis(
    investigation_id: int,
    analysis_id: int,
    service: InvestigationService = Depends(get_investigation_service),
    persistence: AnalysisPersistenceService = Depends(get_persistence),
) -> dict:
    """Return one saved analysis with its stored payload (M26 section 7.7).

    A 404 for an analysis belonging to a different investigation: ownership is
    part of the lookup, so an id from elsewhere is indistinguishable from one
    that does not exist.
    """
    if service.get(investigation_id) is None:
        raise not_found(investigation_id)
    row = persistence.get(investigation_id, analysis_id)
    if row is None:
        raise NotFoundError(
            f"Analysis {analysis_id} not found on this investigation",
            code=ErrorCode.ANALYSIS_NOT_FOUND,
            field="analysis_id",
        )
    saved = decode_snapshot(row)
    payload = InvestigationAnalysisDetailData(
        **_analysis_view(row).model_dump(),
        payload=saved.payload,
    )
    return success_payload(
        "Saved analysis retrieved", payload.model_dump(mode="json")
    )


# -- analysis generation ---------------------------------------------------


def get_session_factory() -> SessionFactory:
    """Return the factory used for the short validation session.

    A dependency rather than a module-level import so a test can point it at an
    isolated database. It is deliberately **not** ``get_db``: a FastAPI
    ``Depends(get_db)`` session stays open until the response is sent, which would
    hold a SQLite connection across a generation that takes twenty seconds or
    more. Opening and closing a session inside the route is what keeps that
    guarantee structural (M26 section 5).
    """
    return app_session_factory


def _resolve_anchor_alert(
    investigation_id: int,
    requested_alert_id: int | None,
    session_factory: SessionFactory,
) -> int:
    """Return the alert to analyse, verifying it belongs to the investigation.

    Args:
        investigation_id: The investigation the request names.
        requested_alert_id: The alert the caller asked for, or ``None`` to use
            the investigation's primary alert.
        session_factory: Opens the short validation session.

    Returns:
        The alert id to analyse.

    Raises:
        NotFoundError: If the investigation does not exist, or it names no
            primary alert and the request named none.
        BadRequestError: If the requested alert is not this investigation's
            primary alert and is not linked to it, or the investigation is
            archived.
    """
    session = session_factory()
    try:
        row = InvestigationRepository(session).get(int(investigation_id))
        if row is None:
            raise not_found(investigation_id)
        if row.archived_at is not None:
            raise ConflictError(
                "This investigation is archived. Reopen a live investigation to "
                "generate a new analysis; a filed record is read-only.",
                code=ErrorCode.ARCHIVED_INVESTIGATION,
                field="investigation_id",
            )
        linked = {
            int(value)
            for value in session.scalars(
                select(InvestigationLink.record_id).where(
                    InvestigationLink.investigation_id == int(investigation_id),
                    InvestigationLink.link_type == "alert",
                )
            ).all()
        }
        allowed = set(linked)
        if row.primary_alert_id is not None:
            allowed.add(int(row.primary_alert_id))

        if requested_alert_id is None:
            if row.primary_alert_id is None:
                raise BadRequestError(
                    "This investigation has no primary alert, so there is no "
                    "alert to analyse. Link one first, or name an alert_id in "
                    "the request.",
                    code=ErrorCode.INVALID_REQUEST,
                    field="alert_id",
                )
            return int(row.primary_alert_id)

        if int(requested_alert_id) not in allowed:
            raise BadRequestError(
                f"Alert {requested_alert_id} is not this investigation's primary "
                "alert and is not linked to it. An investigation analyses only "
                "the records it holds.",
                code=ErrorCode.INVALID_REQUEST,
                field="alert_id",
            )
        return int(requested_alert_id)
    finally:
        session.close()


def _persist_analysis(
    persistence: AnalysisPersistenceService,
    *,
    investigation_id: int,
    analysis_type: str,
    alert_id: int,
    payload: dict[str, object],
    model: str,
    generated_at: str,
) -> SavedAnalysis:
    """Store one generated analysis, translating both failure modes.

    Raises:
        BadRequestError: If the snapshot exceeds the configured budget. The
            message says the analysis was generated but not saved, so a caller
            cannot read this as a truncation that was quietly accepted.
        ApiError: A ``500`` when the insert itself failed. Deliberately not a
            ``503``: the model worked, so telling an operator to check the
            runtime would send them to the wrong place.
    """
    try:
        return persistence.persist(
            investigation_id=investigation_id,
            analysis_type=analysis_type,
            alert_id=alert_id,
            payload=payload,
            model=model,
            generated_at=generated_at,
        )
    except SnapshotTooLargeError as exc:
        raise BadRequestError(
            str(exc), code=ErrorCode.SNAPSHOT_TOO_LARGE, field="snapshot"
        ) from exc
    except AnalysisPersistenceError as exc:
        raise ApiError(
            str(exc), code=ErrorCode.ANALYSIS_NOT_SAVED, field="persistence"
        ) from exc


def _saved_payload(
    investigation_id: int,
    analysis_type: str,
    saved: SavedAnalysis,
) -> dict[str, object]:
    """Render a stored analysis as the generation response."""
    payload = InvestigationAnalysisSavedData(
        investigation_id=int(investigation_id),
        analysis_id=saved.analysis_id,
        analysis_type=analysis_type,
        alert_id=saved.alert_id,
        model=saved.model,
        generated_at=saved.generated_at,
        snapshot_version=saved.snapshot_version,
        snapshot_chars=saved.snapshot_chars,
        saved=True,
        payload=saved.payload,
    )
    return payload.model_dump(mode="json")


@router.post("/{investigation_id}/analyses/alert", response_model=None, status_code=201)
def generate_alert_analysis(
    investigation_id: int,
    body: InvestigationAnalysisGenerateRequest | None = None,
    analyst: AlertAnalyst = Depends(get_analyst),
    persistence: AnalysisPersistenceService = Depends(get_persistence),
    session_factory: SessionFactory = Depends(get_session_factory),
) -> dict:
    """Run M24 analysis for one linked alert and save it (M26 section 7.6).

    The order is the milestone's central rule: validate in a short session, close
    it, generate with nothing open, then persist in a fresh session. A failure at
    any stage leaves earlier saved analyses untouched, and a generation that
    cannot be stored is an error rather than a silent success.

    Raises:
        NotFoundError: If the investigation or the alert does not exist.
        BadRequestError: If the alert is not linked to this investigation, the
            evidence does not fit the prompt budget, or the snapshot is too large
            to store.
        ConflictError: If the investigation is archived or another generation
            holds the only slot.
        ServiceUnavailableError: If local AI is disabled, the runtime or model is
            unavailable, or the generation timed out.
        ApiError: A ``500`` if the generated analysis could not be saved.
    """
    requested = None if body is None else body.alert_id
    anchor = _resolve_anchor_alert(investigation_id, requested, session_factory)

    try:
        result = analyst.analyze(anchor)
    except LlmError as exc:
        raise _to_api_error(exc) from exc
    except ValueError as exc:
        # The only ValueError this path raises deliberately is an evidence set
        # that cannot fit the prompt budget -- a configuration problem, and a 400
        # naming the setting is more useful than an opaque 500.
        logger.info(
            "Alert analysis refused for investigation %s / alert %s: %s",
            investigation_id,
            anchor,
            exc,
        )
        raise BadRequestError(
            "The evidence for this alert does not fit the configured prompt "
            "budget. Raise LLM_MAX_PROMPT_CHARS and try again.",
            code=ErrorCode.INVALID_REQUEST,
            field="llm_max_prompt_chars",
        ) from exc

    if result is None:
        raise NotFoundError(
            f"Alert {anchor} not found",
            code=ErrorCode.ALERT_NOT_FOUND,
            field="alert_id",
        )

    payload = build_alert_analysis_payload(result)
    saved = _persist_analysis(
        persistence,
        investigation_id=investigation_id,
        analysis_type=ANALYSIS_TYPE_ALERT,
        alert_id=anchor,
        payload=payload,
        model=result.model,
        generated_at=result.generated_at,
    )
    logger.info(
        "Saved alert analysis %s for investigation %s (alert %s, %d chars)",
        saved.analysis_id,
        investigation_id,
        anchor,
        saved.snapshot_chars,
    )
    return success_payload(
        "Alert analysis completed and saved",
        _saved_payload(investigation_id, ANALYSIS_TYPE_ALERT, saved),
    )


@router.post(
    "/{investigation_id}/analyses/sequence", response_model=None, status_code=201
)
def generate_sequence_analysis(
    investigation_id: int,
    body: InvestigationAnalysisGenerateRequest | None = None,
    analyst: SequenceAnalyst = Depends(get_sequence_analyst),
    persistence: AnalysisPersistenceService = Depends(get_persistence),
    session_factory: SessionFactory = Depends(get_session_factory),
) -> dict:
    """Run M25 sequence analysis for one linked alert and save it (M26 §7.6).

    The same order as the alert route. The stored snapshot is the sequence
    response itself, which already carries the backend's ordered events and the
    per-source availability, so the saved record preserves the sequence the model
    was *given* rather than only the events it cited.

    A sequence that cannot be built is a ``422`` and not an LLM failure: nothing
    was generated, so the runtime is not implicated.

    Raises:
        NotFoundError: If the investigation or the alert does not exist.
        SequenceValidationError: If the anchor has no usable timestamp, or the
            window holds no record other than the anchor.
        BadRequestError: If the alert is not linked to this investigation, the
            evidence does not fit the prompt budget, or the snapshot is too large.
        ConflictError: If the investigation is archived or another generation
            holds the only slot.
        ServiceUnavailableError: If local AI is disabled, the runtime or model is
            unavailable, or the generation timed out.
        ApiError: A ``500`` if the generated analysis could not be saved.
    """
    requested = None if body is None else body.alert_id
    anchor = _resolve_anchor_alert(investigation_id, requested, session_factory)

    try:
        result = analyst.analyze(anchor)
    except SequenceWindowError as exc:
        logger.info(
            "Sequence refused for investigation %s / alert %s: no timestamp",
            investigation_id,
            anchor,
        )
        raise SequenceValidationError(
            str(exc), code=ErrorCode.INVALID_REQUEST, field="alert_timestamp"
        ) from exc
    except InsufficientSequenceError as exc:
        logger.info(
            "Sequence refused for investigation %s / alert %s: no neighbours",
            investigation_id,
            anchor,
        )
        raise SequenceValidationError(
            str(exc), code=ErrorCode.INVALID_REQUEST, field="sequence"
        ) from exc
    except LlmError as exc:
        raise _to_api_error(exc) from exc
    except ValueError as exc:
        logger.info(
            "Sequence evidence refused for investigation %s / alert %s: %s",
            investigation_id,
            anchor,
            exc,
        )
        raise BadRequestError(
            "The evidence for this sequence does not fit the configured prompt "
            "budget. Raise LLM_MAX_PROMPT_CHARS and try again.",
            code=ErrorCode.INVALID_REQUEST,
            field="llm_max_prompt_chars",
        ) from exc

    if result is None:
        raise NotFoundError(
            f"Alert {anchor} not found",
            code=ErrorCode.ALERT_NOT_FOUND,
            field="alert_id",
        )

    payload = build_sequence_analysis_payload(result)
    saved = _persist_analysis(
        persistence,
        investigation_id=investigation_id,
        analysis_type=ANALYSIS_TYPE_SEQUENCE,
        alert_id=anchor,
        payload=payload,
        model=result.model,
        generated_at=result.generated_at,
    )
    logger.info(
        "Saved sequence analysis %s for investigation %s (alert %s, %d events, "
        "%d chars)",
        saved.analysis_id,
        investigation_id,
        anchor,
        len(payload.get("events") or []),
        saved.snapshot_chars,
    )
    return success_payload(
        "Sequence analysis completed and saved",
        _saved_payload(investigation_id, ANALYSIS_TYPE_SEQUENCE, saved),
    )


# -- analysis comparison ---------------------------------------------------


def _comparison_side(snapshot: AnalysisSnapshot) -> InvestigationComparisonSide:
    """Project one measured side onto its wire shape."""
    return InvestigationComparisonSide(
        analysis_id=snapshot.analysis_id,
        analysis_type=snapshot.analysis_type,
        model=snapshot.model,
        generated_at=snapshot.generated_at or None,
        reference_count=len(snapshot.references),
        truncated=snapshot.truncated,
        sources=dict(snapshot.sources),
    )


@router.get("/{investigation_id}/compare", response_model=None)
def compare_saved_analyses(
    investigation_id: int,
    left: int = Query(ge=1, description="The first saved analysis to compare"),
    right: int = Query(ge=1, description="The second saved analysis to compare"),
    service: InvestigationService = Depends(get_investigation_service),
    persistence: AnalysisPersistenceService = Depends(get_persistence),
) -> dict:
    """Compare two saved analyses of one investigation (M26 section 8).

    **Deterministic and model-free.** The differences are computed from the two
    stored snapshots by :mod:`app.investigations.comparison`; no generation
    happens here, so an analysis whose source records have since expired can
    still be compared with one made yesterday.

    The two ids are ordered by generation time before comparison, so "left" is
    always the earlier analysis and "right" the later one. That ordering is
    applied rather than assumed because the limitations talk about the earlier
    and later evidence sets, and a caller who passed them the other way round
    would otherwise read every conclusion backwards.

    Raises:
        NotFoundError: If the investigation does not exist, or either analysis
            does not belong to it.
        BadRequestError: If the two analyses are of different types, which
            cannot be compared honestly.
    """
    if service.get(investigation_id) is None:
        raise not_found(investigation_id)

    rows = []
    for analysis_id in (left, right):
        row = persistence.get(investigation_id, analysis_id)
        if row is None:
            raise NotFoundError(
                f"Analysis {analysis_id} not found on this investigation",
                code=ErrorCode.ANALYSIS_NOT_FOUND,
                field="analysis_id",
            )
        rows.append(decode_snapshot(row))

    earlier, later = sorted(rows, key=lambda saved: saved.generated_at)
    try:
        comparison = compare_analyses(investigation_id, earlier, later)
    except IncompatibleComparisonError as exc:
        raise BadRequestError(
            str(exc), code=ErrorCode.INVALID_REQUEST, field="analysis_id"
        ) from exc

    payload = InvestigationComparisonData(
        investigation_id=int(investigation_id),
        analysis_type=comparison.analysis_type,
        left=_comparison_side(comparison.left),
        right=_comparison_side(comparison.right),
        new_references=list(comparison.new_references),
        missing_references=list(comparison.missing_references),
        changed_relationships=[
            dict(change) for change in comparison.changed_relationships
        ],
        changed_sources=[dict(change) for change in comparison.changed_sources],
        completeness_changes=[
            dict(change) for change in comparison.completeness_changes
        ],
        observations_added=list(comparison.observations_added),
        observations_removed=list(comparison.observations_removed),
        recommendations_added=list(comparison.recommendations_added),
        recommendations_removed=list(comparison.recommendations_removed),
        limitations=list(comparison.limitations),
    )
    logger.info(
        "Compared analyses %s and %s of investigation %s: %d new, %d missing, "
        "%d changed source(s)",
        earlier.analysis_id,
        later.analysis_id,
        investigation_id,
        len(payload.new_references),
        len(payload.missing_references),
        len(payload.changed_sources),
    )
    return success_payload(
        "Saved analyses compared", payload.model_dump(mode="json")
    )


__all__ = [
    "apply_transition",
    "compare_saved_analyses",
    "generate_alert_analysis",
    "generate_sequence_analysis",
    "get_investigation_service",
    "get_link_service",
    "get_note_service",
    "get_persistence",
    "get_session_factory",
    "not_found",
    "router",
    "translate_investigation_error",
]
