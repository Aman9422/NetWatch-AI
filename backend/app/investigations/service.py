"""Investigation, link and note write paths (M26 §3, §7).

Three services, each owning one kind of record. They sit between the API and the
repositories, and they exist for the decisions a repository must not make:

* **Validation.** A title must not be blank, a priority must be one of four
  values, a note must fit its configured budget, and a lifecycle move must be in
  the transition table. The repositories store; these decide.
* **Target verification.** A link names a record in another table, so before it is
  written the referenced row is looked up. A link to an alert that does not exist
  is refused rather than stored.
* **Bounds.** The per-investigation link cap and the note character budget are
  enforced here, against configuration, before anything reaches SQLite.

**Transactions are short by construction.** Every method here performs a handful
of reads and one write. Nothing in this module calls a model, and nothing holds a
session across a generation — that separation is what lets the analysis path
(M26 §5) generate first and persist second.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config.settings import settings
from app.investigations.links import (
    validate_link_type,
    validate_relationship_strength,
)
from app.investigations.priority import InvalidPriorityError, normalize_priority
from app.investigations.status import (
    allowed_targets,
    from_value,
    validate_archive,
    validate_transition,
)
from app.models.investigation import (
    Investigation,
    InvestigationLink,
    InvestigationNote,
)
from app.repositories.investigation import (
    InvestigationLinkRepository,
    InvestigationNoteRepository,
    InvestigationRepository,
)

logger = logging.getLogger(__name__)

#: Longest title the API accepts. Matches the column width, so a title that
#: passes validation always fits its column.
MAX_TITLE_CHARS = 200

#: Longest description the API accepts. Generous, because a description is
#: prose, but bounded so one paste cannot become an unbounded row.
MAX_DESCRIPTION_CHARS = 8000

#: Longest link explanation the API accepts. Matches the column width.
MAX_LINK_DESCRIPTION_CHARS = 500


class InvestigationError(ValueError):
    """A refused investigation operation, with the field that failed.

    Carries ``field`` so the API can name the parameter in the error envelope,
    the convention :class:`app.api.common.errors.ApiError` established.
    """

    def __init__(self, message: str, *, field: str = "request") -> None:
        self.field = field
        super().__init__(message)


@dataclass(frozen=True)
class LinkTargetCheck:
    """The answer to "does this referenced record exist?".

    Attributes:
        exists: Whether a row with that id was found.
        label: A short description of the target for a log line, never for the
            wire — it names no address and no payload.
    """

    exists: bool
    label: str = ""


@dataclass(frozen=True)
class InvestigationSummary:
    """Counts over the investigation store, for the summary endpoint.

    Every count is an ``int`` and both breakdowns are ``dict[str, int]``, so a
    consumer never has to narrow an untyped value. ``archived`` is a subset of
    ``total`` rather than a status of its own, because archiving is a timestamp
    on the row (M26 §3.2).

    Attributes:
        total: Every investigation, archived ones included.
        archived: Investigations carrying an ``archived_at``.
        active: ``total - archived``, the ones an operator still works on.
        by_status: Count per lifecycle status, zero-count statuses omitted.
        by_priority: Count per priority, zero-count priorities omitted.
    """

    total: int = 0
    archived: int = 0
    active: int = 0
    by_status: dict[str, int] = field(default_factory=dict)
    by_priority: dict[str, int] = field(default_factory=dict)


class InvestigationService:
    """Create, read, edit and move investigations (M26 §7.1-§7.3).

    Every method takes the caller's session rather than opening its own: an HTTP
    request already has one, and the whole operation is a short read-then-write.
    """

    def __init__(self, db: Session) -> None:
        self._db = db
        self._repo = InvestigationRepository(db)

    # -- reads -------------------------------------------------------------

    def get(self, investigation_id: int) -> Investigation | None:
        """Return one investigation, or ``None`` when it does not exist."""
        return self._repo.get(int(investigation_id))

    def list(
        self,
        *,
        statuses: tuple[str, ...] | None = None,
        priorities: tuple[str, ...] | None = None,
        primary_alert_id: int | None = None,
        archived: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[Investigation], int]:
        """Return one page of investigations and the total matching the filters.

        Validating the status and priority values before the query means a typo
        is a ``400`` naming the parameter rather than a silently empty result.
        """
        if statuses is not None:
            for value in statuses:
                from_value(value)
        if priorities is not None:
            for value in priorities:
                normalize_priority(value)
        rows = self._repo.list_investigations(
            statuses=statuses,
            priorities=priorities,
            primary_alert_id=primary_alert_id,
            archived=archived,
            limit=limit,
            offset=offset,
        )
        total = self._repo.count_investigations(
            statuses=statuses,
            priorities=priorities,
            primary_alert_id=primary_alert_id,
            archived=archived,
        )
        return rows, total

    def summary(self) -> InvestigationSummary:
        """Return counts by status and priority, plus the archive split."""
        by_status = self._repo.count_by_status()
        by_priority = self._repo.count_by_priority()
        total = sum(by_status.values())
        archived = self._repo.count_investigations(archived=True)
        return InvestigationSummary(
            total=total,
            archived=archived,
            active=total - archived,
            by_status=by_status,
            by_priority=by_priority,
        )

    def investigations_for_alert(self, alert_id: int) -> list[Investigation]:
        """Return every investigation anchored on ``alert_id``.

        Informational only: M26 §7.1 permits several investigations of the same
        alert, and this exists so the API can say so rather than block it.
        """
        return self._repo.find_by_primary_alert(int(alert_id))

    # -- writes ------------------------------------------------------------

    def create(
        self,
        *,
        title: object,
        description: object = None,
        priority: object = None,
        primary_alert_id: int | None = None,
    ) -> Investigation:
        """Create one investigation, verifying its primary alert if it names one.

        Raises:
            InvestigationError: If the title is blank or too long, the
                description too long, the priority unknown, or the named alert
                does not exist.
        """
        clean_title = _require_text(title, field="title", limit=MAX_TITLE_CHARS)
        clean_description = _optional_text(
            description, field="description", limit=MAX_DESCRIPTION_CHARS
        )
        clean_priority = _normalize_priority(priority)

        values: dict[str, object] = {
            "title": clean_title,
            "description": clean_description,
            "priority": clean_priority,
            "status": "open",
        }
        if primary_alert_id is not None:
            _require_alert_exists(self._db, int(primary_alert_id))
            values["primary_alert_id"] = int(primary_alert_id)

        return self._repo.insert(**values)

    def update(
        self,
        investigation_id: int,
        *,
        title: object = None,
        description: object = None,
        priority: object = None,
        primary_alert_id: object = None,
        clear_primary_alert: bool = False,
    ) -> Investigation | None:
        """Apply edited metadata, leaving the status alone (M26 §7.2).

        Only the fields supplied are changed. ``primary_alert_id`` and
        ``clear_primary_alert`` are separate because ``None`` cannot distinguish
        "leave it" from "remove it" in one parameter.

        Returns:
            The updated investigation, or ``None`` when it does not exist.

        Raises:
            InvestigationError: If a supplied field is invalid, or the named
                alert does not exist.
        """
        row = self._repo.get(int(investigation_id))
        if row is None:
            return None

        values: dict[str, object] = {}
        if title is not None:
            values["title"] = _require_text(
                title, field="title", limit=MAX_TITLE_CHARS
            )
        if description is not None:
            values["description"] = _optional_text(
                description, field="description", limit=MAX_DESCRIPTION_CHARS
            )
        if priority is not None:
            values["priority"] = _normalize_priority(priority)
        if clear_primary_alert:
            values["primary_alert_id"] = None
        elif primary_alert_id is not None:
            # ``primary_alert_id`` arrives as ``object`` because the API body is
            # untrusted; it is validated into a positive integer here so an id of
            # ``"abc"`` or ``0`` is refused rather than coerced.
            alert_id = _positive_int(primary_alert_id, field="primary_alert_id")
            _require_alert_exists(self._db, alert_id)
            values["primary_alert_id"] = alert_id

        if not values:
            return row
        return self._repo.update_fields(row, updated_at=_utcnow(), **values)

    def transition(
        self, investigation_id: int, target: str
    ) -> Investigation | None:
        """Move an investigation along the lifecycle (M26 §7.3).

        Returns:
            The updated investigation, or ``None`` when it does not exist.

        Raises:
            InvalidInvestigationTransition: If the move is not allowed.
            InvestigationError: If the investigation is archived. An archived
                investigation is filed away and is not moved again, which is
                stated explicitly rather than left to the transition table.
        """
        row = self._repo.get(int(investigation_id))
        if row is None:
            return None
        if row.archived_at is not None:
            raise InvestigationError(
                "This investigation is archived and cannot change status. "
                "Archived investigations are filed records.",
                field="status",
            )
        changed = validate_transition(row.status, target)
        if not changed:
            return row
        return self._repo.update_status(
            row, status=from_value(target).value, updated_at=_utcnow()
        )

    def archive(self, investigation_id: int) -> Investigation | None:
        """File a closed investigation away (M26 §3.2).

        Returns:
            The updated investigation, or ``None`` when it does not exist.

        Raises:
            InvalidArchiveError: If the investigation is not closed.
            InvestigationError: If it is already archived. A second archive is a
                no-op the caller is told about rather than a silent success, so
                the reported ``archived_at`` is never mistaken for a new action.
        """
        row = self._repo.get(int(investigation_id))
        if row is None:
            return None
        if row.archived_at is not None:
            raise InvestigationError(
                "This investigation is already archived.", field="archived_at"
            )
        validate_archive(row.status)
        now = _utcnow()
        return self._repo.archive(row, archived_at=now, updated_at=now)

    def allowed_next_states(self, investigation_id: int) -> tuple[str, ...]:
        """Return the states an investigation may move to.

        An empty tuple for an unknown or archived investigation, because in
        neither case is a move available.
        """
        row = self._repo.get(int(investigation_id))
        if row is None or row.archived_at is not None:
            return ()
        return allowed_targets(row.status)


class LinkService:
    """Add, list and remove investigation links (M26 §7.4)."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._links = InvestigationLinkRepository(db)
        self._investigations = InvestigationRepository(db)

    def list(
        self,
        investigation_id: int,
        *,
        link_types: tuple[str, ...] | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> list[InvestigationLink] | None:
        """Return one investigation's links, or ``None`` when it does not exist."""
        if self._investigations.get(int(investigation_id)) is None:
            return None
        if link_types is not None:
            for value in link_types:
                validate_link_type(value)
        return self._links.list_links(
            int(investigation_id),
            link_types=link_types,
            limit=limit,
            offset=offset,
        )

    def add(
        self,
        investigation_id: int,
        *,
        link_type: object,
        record_id: object,
        relationship_strength: object = None,
        description: object = None,
    ) -> InvestigationLink | None:
        """Link one persisted record to an investigation.

        Returns:
            The created link, or ``None`` when the investigation does not exist.

        Raises:
            InvestigationError: If the investigation is archived, the link type
                or strength is unsupported, the record id is not a positive
                integer, the referenced record does not exist, the link already
                exists, the link cap is reached, or the description is too long.
            InvalidLinkError: If the link type or strength is unknown.
        """
        row = self._investigations.get(int(investigation_id))
        if row is None:
            return None
        if row.archived_at is not None:
            raise InvestigationError(
                "This investigation is archived; its links are a filed record.",
                field="investigation_id",
            )

        clean_type = validate_link_type(link_type)
        clean_strength = validate_relationship_strength(relationship_strength)
        target_id = _positive_int(record_id, field="record_id")

        existing = self._links.find_existing(
            int(investigation_id), link_type=clean_type, record_id=target_id
        )
        if existing is not None:
            raise InvestigationError(
                f"This investigation already links {clean_type} {target_id} "
                f"(link {existing.id}).",
                field="record_id",
            )

        count = self._links.count_links(int(investigation_id))
        if count >= settings.investigation_max_links:
            raise InvestigationError(
                f"This investigation already carries {count} links, which is the "
                f"configured limit of {settings.investigation_max_links}.",
                field="links",
            )

        check = check_link_target(self._db, clean_type, target_id)
        if not check.exists:
            raise InvestigationError(
                f"No {clean_type} record with id {target_id} exists, so it cannot "
                "be linked.",
                field="record_id",
            )

        clean_description = _optional_text(
            description, field="description", limit=MAX_LINK_DESCRIPTION_CHARS
        )
        return self._links.insert(
            investigation_id=int(investigation_id),
            link_type=clean_type,
            record_id=target_id,
            relationship_strength=clean_strength,
            description=clean_description,
        )

    def remove(self, investigation_id: int, link_id: int) -> bool | None:
        """Delete one link.

        Returns:
            ``True`` when it was removed, ``None`` when the investigation does
            not exist.

        Raises:
            InvestigationError: If no such link belongs to this investigation, or
                the investigation is archived.
        """
        row = self._investigations.get(int(investigation_id))
        if row is None:
            return None
        if row.archived_at is not None:
            raise InvestigationError(
                "This investigation is archived; its links are a filed record.",
                field="investigation_id",
            )
        link = self._db.scalar(
            select(InvestigationLink).where(
                InvestigationLink.id == int(link_id),
                InvestigationLink.investigation_id == int(investigation_id),
            )
        )
        if link is None:
            raise InvestigationError(
                f"Link {link_id} not found on this investigation.",
                field="link_id",
            )
        self._links.delete(link)
        return True


class NoteService:
    """Add, list, edit and delete investigation notes (M26 §7.5)."""

    def __init__(self, db: Session) -> None:
        self._db = db
        self._notes = InvestigationNoteRepository(db)
        self._investigations = InvestigationRepository(db)

    def list(
        self, investigation_id: int, *, limit: int = 200, offset: int = 0
    ) -> list[InvestigationNote] | None:
        """Return one investigation's notes, or ``None`` when it does not exist."""
        if self._investigations.get(int(investigation_id)) is None:
            return None
        return self._notes.list_notes(
            int(investigation_id), limit=limit, offset=offset
        )

    def add(
        self, investigation_id: int, *, content: object
    ) -> InvestigationNote | None:
        """Write one note.

        Returns:
            The created note, or ``None`` when the investigation does not exist.

        Raises:
            InvestigationError: If the content is blank or exceeds the configured
                character budget, or the investigation is archived.
        """
        row = self._investigations.get(int(investigation_id))
        if row is None:
            return None
        if row.archived_at is not None:
            raise InvestigationError(
                "This investigation is archived; its notes are a filed record.",
                field="investigation_id",
            )
        clean = _note_content(content)
        now = _utcnow()
        return self._notes.insert(
            investigation_id=int(investigation_id),
            content=clean,
            created_at=now,
            updated_at=now,
        )

    def update(
        self, investigation_id: int, note_id: int, *, content: object
    ) -> InvestigationNote | None:
        """Replace a note's text.

        Returns:
            The updated note, or ``None`` when the investigation does not exist.

        Raises:
            InvestigationError: If the note does not belong to this
                investigation, the content is invalid, or the investigation is
                archived.
        """
        row = self._investigations.get(int(investigation_id))
        if row is None:
            return None
        if row.archived_at is not None:
            raise InvestigationError(
                "This investigation is archived; its notes are a filed record.",
                field="investigation_id",
            )
        note = self._notes.get_for_investigation(
            int(note_id), investigation_id=int(investigation_id)
        )
        if note is None:
            raise InvestigationError(
                f"Note {note_id} not found on this investigation.",
                field="note_id",
            )
        return self._notes.update_content(
            note, content=_note_content(content), updated_at=_utcnow()
        )

    def delete(self, investigation_id: int, note_id: int) -> bool | None:
        """Delete one note.

        Returns:
            ``True`` when it was removed, ``None`` when the investigation does
            not exist.

        Raises:
            InvestigationError: If the note does not belong to this
                investigation, or the investigation is archived.
        """
        row = self._investigations.get(int(investigation_id))
        if row is None:
            return None
        if row.archived_at is not None:
            raise InvestigationError(
                "This investigation is archived; its notes are a filed record.",
                field="investigation_id",
            )
        note = self._notes.get_for_investigation(
            int(note_id), investigation_id=int(investigation_id)
        )
        if note is None:
            raise InvestigationError(
                f"Note {note_id} not found on this investigation.",
                field="note_id",
            )
        self._notes.delete(note)
        return True


# -- helpers ---------------------------------------------------------------


def _utcnow() -> datetime:
    """Return the current UTC instant as a naive datetime.

    Naive because every persisted timestamp in this application is naive UTC:
    SQLite drops the offset, and M25 §8 records that fact. Converting here keeps
    the comparison between a stored value and a caller's clock honest.
    """
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _require_text(value: object, *, field: str, limit: int) -> str:
    """Return ``value`` as a trimmed non-empty string within ``limit``.

    Raises:
        InvestigationError: If ``value`` is blank or longer than ``limit``.
    """
    text = "" if value is None else str(value).strip()
    if not text:
        raise InvestigationError(f"{field} must not be empty", field=field)
    if len(text) > limit:
        raise InvestigationError(
            f"{field} must be at most {limit} characters (got {len(text)})",
            field=field,
        )
    return text


def _optional_text(value: object, *, field: str, limit: int) -> str | None:
    """Return ``value`` as a trimmed string, ``None``, or raise on oversize.

    Raises:
        InvestigationError: If the text exceeds ``limit``.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if len(text) > limit:
        raise InvestigationError(
            f"{field} must be at most {limit} characters (got {len(text)})",
            field=field,
        )
    return text


def _normalize_priority(value: object) -> str:
    """Return a validated priority, translating the vocabulary's own error.

    Raises:
        InvestigationError: If the value is not one of the four priorities.
    """
    try:
        return normalize_priority(None if value is None else str(value))
    except InvalidPriorityError as exc:
        raise InvestigationError(str(exc), field="priority") from exc


def _note_content(value: object) -> str:
    """Return validated note content.

    Raises:
        InvestigationError: If the note is blank or exceeds the configured
            budget. The budget is a setting rather than a constant so an operator
            can widen it without a code change (M26 §6).
    """
    limit = settings.investigation_note_max_chars
    return _require_text(value, field="content", limit=limit)


def _positive_int(value: object, *, field: str) -> int:
    """Return ``value`` as a positive integer.

    Raises:
        InvestigationError: If it is not an integer, or is not positive. A link
            to record ``0`` is not a link to anything.
    """
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise InvestigationError(f"{field} must be an integer", field=field) from exc
    if number < 1:
        raise InvestigationError(f"{field} must be a positive integer", field=field)
    return number


def _require_alert_exists(db: Session, alert_id: int) -> None:
    """Confirm an alert row exists.

    Raises:
        InvestigationError: If no alert has this id. Named separately from a link
            check because a *primary* alert is part of the investigation's own
            identity rather than one association among many.
    """
    from app.models.alert import Alert

    found = db.scalar(select(Alert.id).where(Alert.id == int(alert_id)))
    if found is None:
        raise InvestigationError(
            f"No alert with id {alert_id} exists, so it cannot be this "
            "investigation's primary alert.",
            field="primary_alert_id",
        )


def check_link_target(db: Session, link_type: str, record_id: int) -> LinkTargetCheck:
    """Return whether the record a link names actually exists (M26 §3.3).

    One lookup per supported type, each against the table that owns it. This is
    the check that makes "a link names a persisted record" true rather than
    aspirational — a link to a record that is not there would be a fabricated
    association, which §3.3 forbids.

    Args:
        db: The caller's session.
        link_type: A validated link type.
        record_id: The referenced primary key.

    Returns:
        Whether the record exists, with a short label for a log line.
    """
    from app.models.alert import Alert
    from app.models.anomaly import AnomalyEvaluation
    from app.models.baseline_observation import BaselineWindow
    from app.models.connection import NetworkConnection
    from app.models.device import Device

    models = {
        "alert": (Alert, "alert"),
        "connection": (NetworkConnection, "connection"),
        "anomaly_evaluation": (AnomalyEvaluation, "anomaly evaluation"),
        "baseline_window": (BaselineWindow, "baseline window"),
        "device": (Device, "device"),
    }
    entry = models.get(link_type)
    if entry is None:
        return LinkTargetCheck(exists=False, label="")
    model, label = entry
    found = db.scalar(select(model.id).where(model.id == int(record_id)))
    return LinkTargetCheck(exists=found is not None, label=label)


__all__ = [
    "InvestigationError",
    "InvestigationService",
    "InvestigationSummary",
    "LinkService",
    "LinkTargetCheck",
    "MAX_DESCRIPTION_CHARS",
    "MAX_LINK_DESCRIPTION_CHARS",
    "MAX_TITLE_CHARS",
    "NoteService",
    "check_link_target",
]
