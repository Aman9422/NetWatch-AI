"""Repositories for the four investigation tables (M26 §3).

One repository per table, each owning every SQL statement that touches it — the
convention :mod:`app.repositories.alert` established. Nothing here validates a
lifecycle move, promotes a relationship, or decides what a link means; those
decisions belong to :mod:`app.investigations.status` and
:mod:`app.investigations.links`, and this module only stores their outcome.

**Transactions.** Every write commits exactly once, immediately after the
statement it performs. That is what keeps a SQLite write lock held for
microseconds rather than for the duration of a request — and it is the reason
analysis persistence can be moved *outside* the generation path (M26 §5) without
this layer changing at all.

**Ordering is total.** Every listing ends in ``id`` so two identical requests
return the same page, the property M13.24 requires of every collection.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.investigation import (
    Investigation,
    InvestigationAnalysis,
    InvestigationLink,
    InvestigationNote,
)
from app.repositories.base import BaseRepository


class InvestigationRepository(BaseRepository[Investigation]):
    """Reads and writes ``investigations`` (M26 §3.1)."""

    def __init__(self, db: Session) -> None:
        super().__init__(db, Investigation)

    # -- reads -------------------------------------------------------------

    def list_investigations(
        self,
        *,
        statuses: Sequence[str] | None = None,
        priorities: Sequence[str] | None = None,
        primary_alert_id: int | None = None,
        archived: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[Investigation]:
        """Return investigations matching the filters, newest first.

        Args:
            statuses: Restrict to these lifecycle states. An explicitly empty
                sequence selects nothing, which is what a client asking for an
                empty status list meant.
            priorities: Restrict to these priority values.
            primary_alert_id: Restrict to investigations anchored on one alert.
            archived: ``True`` for archived only, ``False`` for live only,
                ``None`` for both.
            limit: Maximum rows in this page.
            offset: How many matching rows to skip.

        Raises:
            ValueError: If ``limit`` is below 1 or ``offset`` is negative.
        """
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if offset < 0:
            raise ValueError("offset must not be negative")
        statement = self._filtered(
            select(Investigation),
            statuses=statuses,
            priorities=priorities,
            primary_alert_id=primary_alert_id,
            archived=archived,
        )
        statement = (
            statement.order_by(
                Investigation.created_at.desc(), Investigation.id.desc()
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self.db.scalars(statement).all())

    def count_investigations(
        self,
        *,
        statuses: Sequence[str] | None = None,
        priorities: Sequence[str] | None = None,
        primary_alert_id: int | None = None,
        archived: bool | None = None,
    ) -> int:
        """Count investigations matching the same filters as the listing."""
        statement = self._filtered(
            select(func.count()).select_from(Investigation),
            statuses=statuses,
            priorities=priorities,
            primary_alert_id=primary_alert_id,
            archived=archived,
        )
        return int(self.db.scalar(statement) or 0)

    def find_by_primary_alert(self, alert_id: int) -> list[Investigation]:
        """Return every investigation anchored on ``alert_id``.

        Used to *inform* a creation request that the alert is already under
        investigation, never to refuse one: re-investigation is a legitimate
        workflow and M26 §7.1 forbids limiting an alert to a single
        investigation.
        """
        statement = (
            select(Investigation)
            .where(Investigation.primary_alert_id == int(alert_id))
            .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        )
        return list(self.db.scalars(statement).all())

    def count_by_status(self) -> dict[str, int]:
        """Return how many investigations exist per status, archived included.

        Every state is reported even when its count is zero, so a caller never
        has to read a missing key as "none".
        """
        from app.investigations.status import STATUS_VALUES

        statement = (
            select(Investigation.status, func.count())
            .select_from(Investigation)
            .group_by(Investigation.status)
        )
        counts = {
            str(value): int(count)
            for value, count in self.db.execute(statement).all()
        }
        return {name: counts.get(name, 0) for name in STATUS_VALUES}

    def count_by_priority(self) -> dict[str, int]:
        """Return how many investigations exist per priority value."""
        from app.investigations.priority import PRIORITY_VALUES

        statement = (
            select(Investigation.priority, func.count())
            .select_from(Investigation)
            .group_by(Investigation.priority)
        )
        counts = {
            str(value): int(count)
            for value, count in self.db.execute(statement).all()
        }
        return {name: counts.get(name, 0) for name in PRIORITY_VALUES}

    # -- writes ------------------------------------------------------------

    def insert(self, **values: object) -> Investigation:
        """Create one investigation, committing it and reading it back."""
        row = Investigation(**values)
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def update_fields(
        self, row: Investigation, *, updated_at: datetime, **values: object
    ) -> Investigation:
        """Apply edited metadata to an existing investigation.

        Deliberately does **not** accept ``status`` or ``archived_at``: those
        move only through :meth:`update_status` and :meth:`archive`, so a generic
        edit cannot bypass the transition table (M26 §7.2).
        """
        for name, value in values.items():
            if name in {"status", "archived_at", "id", "created_at"}:
                raise ValueError(
                    f"{name} cannot be changed through update_fields"
                )
            setattr(row, name, value)
        row.updated_at = updated_at
        self.db.commit()
        self.db.refresh(row)
        return row

    def update_status(
        self, row: Investigation, *, status: str, updated_at: datetime
    ) -> Investigation:
        """Persist a validated lifecycle change.

        Validation happens before this call, in
        :func:`app.investigations.status.validate_transition`. This method's job
        is only to write the outcome.
        """
        row.status = status
        row.updated_at = updated_at
        self.db.commit()
        self.db.refresh(row)
        return row

    def archive(
        self, row: Investigation, *, archived_at: datetime, updated_at: datetime
    ) -> Investigation:
        """Persist an explicit archive action."""
        row.archived_at = archived_at
        row.updated_at = updated_at
        self.db.commit()
        self.db.refresh(row)
        return row

    # -- internals ---------------------------------------------------------

    @staticmethod
    def _filtered(
        statement,
        *,
        statuses: Sequence[str] | None,
        priorities: Sequence[str] | None,
        primary_alert_id: int | None,
        archived: bool | None,
    ):
        """Apply the shared investigation filters to a statement."""
        if statuses is not None:
            values = [str(value) for value in statuses]
            if not values:
                statement = statement.where(Investigation.id < 0)
            else:
                statement = statement.where(Investigation.status.in_(values))
        if priorities is not None:
            values = [str(value) for value in priorities]
            if not values:
                statement = statement.where(Investigation.id < 0)
            else:
                statement = statement.where(Investigation.priority.in_(values))
        if primary_alert_id is not None:
            statement = statement.where(
                Investigation.primary_alert_id == int(primary_alert_id)
            )
        if archived is True:
            statement = statement.where(Investigation.archived_at.is_not(None))
        elif archived is False:
            statement = statement.where(Investigation.archived_at.is_(None))
        return statement


class InvestigationLinkRepository(BaseRepository[InvestigationLink]):
    """Reads and writes ``investigation_links`` (M26 §3.3)."""

    def __init__(self, db: Session) -> None:
        super().__init__(db, InvestigationLink)

    def list_links(
        self,
        investigation_id: int,
        *,
        link_types: Sequence[str] | None = None,
        limit: int = 500,
        offset: int = 0,
    ) -> list[InvestigationLink]:
        """Return one investigation's links, oldest first.

        Oldest first rather than newest: a link list reads as the order the
        operator built it up, which is what makes the trail comprehensible.
        """
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if offset < 0:
            raise ValueError("offset must not be negative")
        statement = select(InvestigationLink).where(
            InvestigationLink.investigation_id == int(investigation_id)
        )
        if link_types is not None:
            values = [str(value) for value in link_types]
            if not values:
                statement = statement.where(InvestigationLink.id < 0)
            else:
                statement = statement.where(
                    InvestigationLink.link_type.in_(values)
                )
        statement = (
            statement.order_by(
                InvestigationLink.created_at, InvestigationLink.id
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self.db.scalars(statement).all())

    def count_links(self, investigation_id: int) -> int:
        """Return how many links one investigation carries."""
        statement = (
            select(func.count())
            .select_from(InvestigationLink)
            .where(InvestigationLink.investigation_id == int(investigation_id))
        )
        return int(self.db.scalar(statement) or 0)

    def find_existing(
        self, investigation_id: int, *, link_type: str, record_id: int
    ) -> InvestigationLink | None:
        """Return the link for one target, or ``None``.

        The duplicate check reads before it writes so the service can report a
        meaningful conflict rather than letting the unique constraint surface as
        an opaque ``IntegrityError``. The constraint remains the authority: this
        check narrows the window, it does not replace the guarantee.
        """
        statement = select(InvestigationLink).where(
            InvestigationLink.investigation_id == int(investigation_id),
            InvestigationLink.link_type == str(link_type),
            InvestigationLink.record_id == int(record_id),
        )
        return self.db.scalar(statement)

    def insert(self, **values: object) -> InvestigationLink:
        """Create one link, committing it and reading it back."""
        row = InvestigationLink(**values)
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def delete(self, obj: InvestigationLink) -> None:
        """Delete one link and commit.

        Overrides :meth:`BaseRepository.delete` only to narrow the parameter type;
        the behaviour is identical, and the parameter name matches the base
        signature so the override stays type-compatible.
        """
        self.db.delete(obj)
        self.db.commit()


class InvestigationNoteRepository(BaseRepository[InvestigationNote]):
    """Reads and writes ``investigation_notes`` (M26 §3.4)."""

    def __init__(self, db: Session) -> None:
        super().__init__(db, InvestigationNote)

    def list_notes(
        self, investigation_id: int, *, limit: int = 200, offset: int = 0
    ) -> list[InvestigationNote]:
        """Return one investigation's notes, oldest first."""
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if offset < 0:
            raise ValueError("offset must not be negative")
        statement = (
            select(InvestigationNote)
            .where(InvestigationNote.investigation_id == int(investigation_id))
            .order_by(InvestigationNote.created_at, InvestigationNote.id)
            .limit(limit)
            .offset(offset)
        )
        return list(self.db.scalars(statement).all())

    def count_notes(self, investigation_id: int) -> int:
        """Return how many notes one investigation carries."""
        statement = (
            select(func.count())
            .select_from(InvestigationNote)
            .where(InvestigationNote.investigation_id == int(investigation_id))
        )
        return int(self.db.scalar(statement) or 0)

    def get_for_investigation(
        self, note_id: int, *, investigation_id: int
    ) -> InvestigationNote | None:
        """Return a note only when it belongs to ``investigation_id``.

        Ownership is part of the lookup rather than a check afterwards, so a note
        id from another investigation is indistinguishable from one that does not
        exist — which is exactly the answer the API should give (M26 §7.5).
        """
        statement = select(InvestigationNote).where(
            InvestigationNote.id == int(note_id),
            InvestigationNote.investigation_id == int(investigation_id),
        )
        return self.db.scalar(statement)

    def insert(self, **values: object) -> InvestigationNote:
        """Create one note, committing it and reading it back."""
        row = InvestigationNote(**values)
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row

    def update_content(
        self, row: InvestigationNote, *, content: str, updated_at: datetime
    ) -> InvestigationNote:
        """Replace a note's text and stamp its update time."""
        row.content = content
        row.updated_at = updated_at
        self.db.commit()
        self.db.refresh(row)
        return row

    def delete(self, obj: InvestigationNote) -> None:
        """Delete one note and commit.

        Same shape as the link repository's override: the parameter is narrowed
        for the type checker and its name matches the base signature.
        """
        self.db.delete(obj)
        self.db.commit()


class InvestigationAnalysisRepository(BaseRepository[InvestigationAnalysis]):
    """Reads and writes ``investigation_analyses`` (M26 §3.5)."""

    def __init__(self, db: Session) -> None:
        super().__init__(db, InvestigationAnalysis)

    def list_analyses(
        self,
        investigation_id: int,
        *,
        analysis_types: Sequence[str] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[InvestigationAnalysis]:
        """Return one investigation's saved analyses, newest first.

        Newest first because the most recent reading of the same evidence is the
        one an operator wants at the top; the saved snapshots below it are
        history.
        """
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if offset < 0:
            raise ValueError("offset must not be negative")
        statement = select(InvestigationAnalysis).where(
            InvestigationAnalysis.investigation_id == int(investigation_id)
        )
        if analysis_types is not None:
            values = [str(value) for value in analysis_types]
            if not values:
                statement = statement.where(InvestigationAnalysis.id < 0)
            else:
                statement = statement.where(
                    InvestigationAnalysis.analysis_type.in_(values)
                )
        statement = (
            statement.order_by(
                InvestigationAnalysis.generated_at.desc(),
                InvestigationAnalysis.id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self.db.scalars(statement).all())

    def count_analyses(
        self,
        investigation_id: int,
        *,
        analysis_types: Sequence[str] | None = None,
    ) -> int:
        """Return how many saved analyses one investigation carries."""
        statement = (
            select(func.count())
            .select_from(InvestigationAnalysis)
            .where(InvestigationAnalysis.investigation_id == int(investigation_id))
        )
        if analysis_types is not None:
            values = [str(value) for value in analysis_types]
            if not values:
                statement = statement.where(InvestigationAnalysis.id < 0)
            else:
                statement = statement.where(
                    InvestigationAnalysis.analysis_type.in_(values)
                )
        return int(self.db.scalar(statement) or 0)

    def get_for_investigation(
        self, analysis_id: int, *, investigation_id: int
    ) -> InvestigationAnalysis | None:
        """Return an analysis only when it belongs to ``investigation_id``.

        Ownership is part of the lookup, so an analysis id belonging to another
        investigation answers exactly as an unknown id does (M26 §7.7).
        """
        statement = select(InvestigationAnalysis).where(
            InvestigationAnalysis.id == int(analysis_id),
            InvestigationAnalysis.investigation_id == int(investigation_id),
        )
        return self.db.scalar(statement)

    def insert(self, **values: object) -> InvestigationAnalysis:
        """Create one saved analysis, committing it and reading it back."""
        row = InvestigationAnalysis(**values)
        self.db.add(row)
        self.db.commit()
        self.db.refresh(row)
        return row


__all__ = [
    "InvestigationAnalysisRepository",
    "InvestigationLinkRepository",
    "InvestigationNoteRepository",
    "InvestigationRepository",
]
