"""Persistent investigation models (M26 §3).

Four tables, each with one job:

``investigations``
    One row per piece of operator-authored work: what they are looking into, how
    far along it is, how important they judge it, and which alert it started
    from. This is the row a listing and a detail view read.

``investigation_links``
    One row per association between an investigation and a persisted record —
    an alert, a connection, an anomaly evaluation, a baseline window or a device.
    The referenced id is a plain integer rather than a foreign key, because one
    column cannot point at five tables; existence is checked by the service
    before the row is written, and a link whose target disappears reads as a
    dangling reference rather than a fabricated record.

``investigation_notes``
    Operator-authored prose. Untrusted content by definition: notes are never
    included in an AI prompt in M26, and nothing here treats them as
    instructions.

``investigation_analyses``
    A saved M24 or M25 result, exactly as the API returned it, plus the snapshot
    version needed to read it back. **Immutable.** Opening one never generates
    anything, which is why the payload is stored verbatim rather than
    reconstructed from the database later.

**What none of these tables do.** Nothing here references
:class:`~app.correlation.incident.CorrelatedIncident` (volatile, in-memory) or a
detection finding (volatile, in-memory), and nothing writes to ``alerts``,
``connections``, ``anomaly_evaluations``, ``baseline_windows`` or ``devices``.
An investigation is a notebook beside those records, not an input to them.

**Timestamps are naive UTC**, like every other persisted table in this
application: SQLite drops the offset, and ``TimestampMixin`` supplies the
server-side defaults. The API re-attaches ``+00:00`` at the wire boundary.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base
from app.models.mixins import TimestampMixin, utcnow

if TYPE_CHECKING:
    from app.models.alert import Alert

#: Analysis type for an M24 single-alert analysis.
ANALYSIS_TYPE_ALERT = "alert"
#: Analysis type for an M25 event-sequence analysis.
ANALYSIS_TYPE_SEQUENCE = "sequence"

#: Every analysis type this table may hold.
ANALYSIS_TYPES: tuple[str, ...] = (ANALYSIS_TYPE_ALERT, ANALYSIS_TYPE_SEQUENCE)

#: The snapshot format version written by this milestone.
#:
#: Bumped only when the stored payload shape changes in a way an older reader
#: could not interpret. A saved analysis records the version it was written
#: under, so a future milestone can read old rows without guessing.
SNAPSHOT_VERSION = 1


class Investigation(TimestampMixin, Base):
    """One investigation: a piece of operator-authored work (M26 §3.1).

    Attributes:
        id: Primary key, and the identifier the API exposes.
        title: Short human label. Required, because an untitled investigation is
            indistinguishable from every other one in a list.
        description: Optional longer note about what this is for.
        status: One of ``open``, ``in_progress``, ``under_review`` or ``closed``,
            as :mod:`app.investigations.status` defines them. The service always
            writes it through the transition table, so this column never holds a
            value reached by an arbitrary update.
        priority: One of ``urgent``, ``high``, ``normal`` or ``low``, as
            :mod:`app.investigations.priority` defines them. The operator's own
            triage label — never a computed severity or risk score.
        primary_alert_id: The alert this investigation started from, when there
            is one. ``ON DELETE SET NULL``, so removing an alert leaves the
            investigation readable with its title, notes and saved analyses
            intact rather than deleting a human's work as a side effect.
        archived_at: When the investigation was filed away, or ``None``. Archival
            is *not* a fifth status: one fact with two representations would
            eventually disagree. Only reachable from ``closed``.
    """

    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")
    priority: Mapped[str] = mapped_column(
        String(20), nullable=False, default="normal"
    )
    primary_alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id", ondelete="SET NULL"),
        nullable=True,
    )
    archived_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    primary_alert: Mapped["Alert | None"] = relationship(
        foreign_keys=[primary_alert_id]
    )
    links: Mapped[list["InvestigationLink"]] = relationship(
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    notes: Mapped[list["InvestigationNote"]] = relationship(
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    analyses: Mapped[list["InvestigationAnalysis"]] = relationship(
        back_populates="investigation",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        # The status vocabulary, spelled out as a literal for the same reason
        # ``alerts.status`` is: a CHECK cannot import a Python tuple, and the
        # repository tests assert this literal against the runtime table.
        CheckConstraint(
            "status IN ('open', 'in_progress', 'under_review', 'closed')",
            name="ck_investigations_status",
        ),
        CheckConstraint(
            "priority IN ('urgent', 'high', 'normal', 'low')",
            name="ck_investigations_priority",
        ),
        # A title of only whitespace is not a title. Enforced here as well as in
        # the service because a row written by any other path must still be
        # describable in a listing.
        CheckConstraint("length(trim(title)) > 0", name="ck_investigations_title"),
        Index("idx_investigations_status", "status"),
        Index("idx_investigations_priority", "priority"),
        Index("idx_investigations_created_at", "created_at"),
        Index("idx_investigations_updated_at", "updated_at"),
        Index("idx_investigations_archived_at", "archived_at"),
        Index("idx_investigations_primary_alert", "primary_alert_id"),
    )


class InvestigationLink(Base):
    """One association between an investigation and a persisted record (M26 §3.3).

    Attributes:
        id: Primary key.
        investigation_id: The investigation this link belongs to. Cascade-deleted
            with it: a link has no meaning without its investigation.
        link_type: One of :data:`app.investigations.links.LINK_TYPES`.
        record_id: The referenced record's primary key. A plain integer rather
            than a foreign key, because one column cannot reference five tables;
            the service checks existence before writing, and this column records
            what was linked rather than asserting the target still exists.
        relationship_strength: ``direct``, ``strong``, ``contextual`` or
            ``unknown``, in M25's vocabulary. Stored exactly as the operator
            chose — never promoted.
        description: Optional operator explanation of why this record is
            relevant. This is the field that makes a ``contextual`` link useful.
        created_at: When the link was made.
    """

    __tablename__ = "investigation_links"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
    )
    link_type: Mapped[str] = mapped_column(String(32), nullable=False)
    record_id: Mapped[int] = mapped_column(Integer, nullable=False)
    relationship_strength: Mapped[str] = mapped_column(
        String(16), nullable=False, default="contextual"
    )
    description: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow
    )

    investigation: Mapped["Investigation"] = relationship(back_populates="links")

    __table_args__ = (
        # The duplicate-link guard (M26 §3.3). One investigation may reference a
        # given record once per link type: linking the same alert twice adds no
        # information and makes every count on the page wrong.
        UniqueConstraint(
            "investigation_id",
            "link_type",
            "record_id",
            name="uq_investigation_links_target",
        ),
        CheckConstraint(
            "link_type IN ('alert', 'connection', 'anomaly_evaluation', "
            "'baseline_window', 'device')",
            name="ck_investigation_links_type",
        ),
        CheckConstraint(
            "relationship_strength IN ('direct', 'strong', 'contextual', 'unknown')",
            name="ck_investigation_links_strength",
        ),
        CheckConstraint("record_id > 0", name="ck_investigation_links_record_id"),
        Index("idx_investigation_links_investigation", "investigation_id"),
        Index(
            "idx_investigation_links_target", "link_type", "record_id"
        ),
    )


class InvestigationNote(Base):
    """One operator-written note on an investigation (M26 §3.4).

    Attributes:
        id: Primary key.
        investigation_id: The investigation this note belongs to. Cascade-deleted
            with it.
        content: The note text. **Untrusted operator content**: it is rendered as
            text and is never interpreted as an instruction, and M26 does not
            include it in any AI prompt.
        created_at / updated_at: When the note was written and last edited.
    """

    __tablename__ = "investigation_notes"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow
    )

    investigation: Mapped["Investigation"] = relationship(back_populates="notes")

    __table_args__ = (
        CheckConstraint("length(trim(content)) > 0", name="ck_investigation_notes_content"),
        Index("idx_investigation_notes_investigation", "investigation_id"),
        Index("idx_investigation_notes_created", "created_at"),
    )


class InvestigationAnalysis(Base):
    """A saved M24 or M25 analysis result (M26 §3.5).

    The row is an **immutable record of what a model said at a moment**. It is
    written once, after a successful generation, and never rewritten. Opening it
    returns the stored payload without calling the model.

    Attributes:
        id: Primary key.
        investigation_id: The investigation this analysis belongs to.
        analysis_type: ``alert`` (M24) or ``sequence`` (M25).
        alert_id: The anchor alert the analysis concerned. ``ON DELETE SET NULL``
            so removing an alert does not delete the record of what the model
            said about it — the stored snapshot still names the event, which is
            exactly the distinction the milestone requires between the reference
            and the evidence.
        model: The model identifier the runtime reported. A fact about the
            generation, kept for display rather than for reproducibility.
        generated_at: When the analysis was produced, as reported by the analyst.
        snapshot_json: The complete API payload the analysis endpoint returned,
            serialised. Storing the response verbatim is what makes the saved
            analysis show what the operator actually saw, including the evidence
            the model was supplied rather than only what it cited.
        snapshot_version: The format version of ``snapshot_json``.
        created_at: When this row was written.
    """

    __tablename__ = "investigation_analyses"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    investigation_id: Mapped[int] = mapped_column(
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
    )
    analysis_type: Mapped[str] = mapped_column(String(16), nullable=False)
    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id", ondelete="SET NULL"),
        nullable=True,
    )
    model: Mapped[str] = mapped_column(String(100), nullable=False, default="")
    generated_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow
    )
    snapshot_json: Mapped[str] = mapped_column(Text, nullable=False)
    snapshot_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=SNAPSHOT_VERSION
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, nullable=False, default=utcnow
    )

    investigation: Mapped["Investigation"] = relationship(
        back_populates="analyses"
    )

    __table_args__ = (
        CheckConstraint(
            "analysis_type IN ('alert', 'sequence')",
            name="ck_investigation_analyses_type",
        ),
        CheckConstraint(
            "snapshot_version > 0", name="ck_investigation_analyses_version"
        ),
        Index("idx_investigation_analyses_investigation", "investigation_id"),
        Index("idx_investigation_analyses_generated", "generated_at"),
        Index(
            "idx_investigation_analyses_type", "investigation_id", "analysis_type"
        ),
    )


__all__ = [
    "ANALYSIS_TYPES",
    "ANALYSIS_TYPE_ALERT",
    "ANALYSIS_TYPE_SEQUENCE",
    "SNAPSHOT_VERSION",
    "Investigation",
    "InvestigationAnalysis",
    "InvestigationLink",
    "InvestigationNote",
]
