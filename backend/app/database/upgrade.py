"""Schema upgrades that ``create_all`` cannot perform (M11).

``Base.metadata.create_all()`` only creates *missing* tables. It never changes an
existing one, so a table created by an earlier milestone keeps its original
constraints forever — and SQLite has no ``ALTER TABLE ... DROP CONSTRAINT``.

M11 found one such constraint that genuinely blocks the milestone: the M2
``alerts.status`` CHECK allows
``('new', 'acknowledged', 'investigating', 'resolved', 'false_positive')``, while
the M11 lifecycle writes ``open`` and ``dismissed`` (M11.6). Persisting an M11
alert into a database created before M11 therefore fails with an
``IntegrityError``. That is not a text change — the constraint has to be rebuilt.

The only way to change a CHECK in SQLite is to rebuild the table, following
SQLite's documented sequence:

1. a ``ck_alerts_status`` CHECK that already accepts the M11 values → no-op;
2. otherwise: turn foreign keys **off**, open one transaction, create the
   replacement table with the corrected constraint, copy every row, drop the
   original, rename, recreate the indexes, commit;
3. turn foreign keys back on.

Foreign keys are disabled for the rebuild on purpose and it is not optional:
``alert_evidence.alert_id`` and ``ai_insights.alert_id`` both cascade on delete,
so dropping the ``alerts`` table with enforcement on would silently delete every
alert's evidence and insight rows. With enforcement off, child rows are untouched
and still reference the same primary keys afterwards.

This module deliberately does **not** rewrite the whole table definition. It
copies the existing DDL and replaces only the status CHECK, so an upgrade can
never alter a column, a foreign key or an index that M11 has no business
touching — the only thing that changes is the constraint that has to.

A later upgrade is additive and needs no rebuild at all: M11.7 declares a trail
from an alert back to the M10 finding that raised it, and the M2 ``alerts`` table
has no column for it. Because a finding id is unique per observation it cannot
travel in ``correlation_key`` the way the rule id does — the key has to stay
stable for deduplication to fold a repeat observation into the same alert — so
the trail needs a column of its own. Adding one is exactly the shape of the M17
report upgrade below: additive, nullable, and idempotent.
"""

from __future__ import annotations

import logging
import re

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine

from app.alerts.status import STORED_STATUS_VALUES

logger = logging.getLogger(__name__)

#: Table the upgrade operates on.
_ALERTS_TABLE = "alerts"

#: Temporary name the replacement table is built under, before it is renamed
#: onto the original. Namespaced so it cannot collide with a real table.
_REPLACEMENT_TABLE = "alerts_m11_upgrade"

#: The named CHECK that carries the status vocabulary. The clause is
#: ``CONSTRAINT ck_alerts_status CHECK (status IN (...))`` — one *nested*
#: parenthesised group, because the values live inside ``IN (...)``. The pattern
#: therefore consumes the inner value list **and** the CHECK's own closing
#: parenthesis. Stopping at the first ``)`` would end the match inside the
#: IN-list and leave the CHECK's closing parenthesis behind, producing invalid
#: DDL, so the nesting is matched explicitly.
_STATUS_CHECK_PATTERN = re.compile(
    r"CONSTRAINT\s+ck_alerts_status\s+CHECK\s*\([^()]*\([^()]*\)[^()]*\)",
    re.IGNORECASE,
)

#: Matches only the leading ``CREATE TABLE alerts`` clause of a statement.
_CREATE_TABLE_PATTERN = re.compile(
    rf"CREATE\s+TABLE\s+\"?{_ALERTS_TABLE}\"?", re.IGNORECASE
)


class SchemaUpgradeError(RuntimeError):
    """Raised when a required schema upgrade cannot be applied."""


def _status_check_clause(values: tuple[str, ...]) -> str:
    """Render the status CHECK clause for ``values`` (M11.6)."""
    rendered = ", ".join(f"'{value}'" for value in values)
    return f"CONSTRAINT ck_alerts_status CHECK (status IN ({rendered}))"


def _read_alerts_ddl(connection: Connection) -> str | None:
    """Return the stored ``CREATE TABLE alerts`` statement, or ``None``.

    ``None`` means the table does not exist, which is a legitimate state: a test
    may run the upgrade against an empty database.
    """
    row = connection.execute(
        text(
            "SELECT sql FROM sqlite_master "
            "WHERE type = 'table' AND name = :name"
        ),
        {"name": _ALERTS_TABLE},
    ).fetchone()
    if row is None or row[0] is None:
        return None
    return str(row[0])


def _read_alerts_index_ddl(connection: Connection) -> list[str]:
    """Return the ``CREATE INDEX`` statements belonging to ``alerts``.

    Only explicit indexes have a stored statement; the implicit
    ``sqlite_autoindex_*`` entries created for a PRIMARY KEY or UNIQUE constraint
    have ``sql IS NULL`` and are recreated by SQLite itself, so they are excluded
    by the ``IS NOT NULL`` filter rather than by matching on their names.
    """
    rows = connection.execute(
        text(
            "SELECT sql FROM sqlite_master "
            "WHERE type = 'index' AND tbl_name = :name AND sql IS NOT NULL"
        ),
        {"name": _ALERTS_TABLE},
    ).fetchall()
    return [str(row[0]) for row in rows if row[0]]


def _replace_table_name(ddl: str) -> str:
    """Point a ``CREATE TABLE alerts`` statement at the replacement table name.

    Only the leading ``CREATE TABLE`` clause is rewritten: the body's foreign
    keys reference ``detection_rules`` and ``devices``, never ``alerts``, so a
    blanket replacement would be both unnecessary and unsafe.
    """
    rewritten, count = _CREATE_TABLE_PATTERN.subn(
        f"CREATE TABLE {_REPLACEMENT_TABLE}", ddl, count=1
    )
    if count != 1:
        raise SchemaUpgradeError(
            f"Could not rewrite the CREATE TABLE clause of the {_ALERTS_TABLE} DDL"
        )
    return rewritten


def _rebuild_alerts_table(
    connection: Connection, replacement_ddl: str, index_ddl: list[str]
) -> None:
    """Rebuild ``alerts`` with ``replacement_ddl``, preserving every row.

    The connection must already be in AUTOCOMMIT isolation, which is what makes
    the foreign-key pragma effective: SQLite silently ignores the pragma inside a
    transaction, and dropping the parent table with enforcement on would
    cascade-delete every alert's evidence (see the module docstring). Atomicity
    is kept by opening an explicit transaction after the pragma — SQLite's DDL is
    transactional, so a failure rolls the drop back.

    Raises:
        Exception: Whatever SQLite raised. The transaction has been rolled back,
            so a failed rebuild leaves the original table intact.
    """
    connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
    try:
        connection.exec_driver_sql("BEGIN")
        try:
            connection.exec_driver_sql(replacement_ddl)
            connection.exec_driver_sql(
                f"INSERT INTO {_REPLACEMENT_TABLE} SELECT * FROM {_ALERTS_TABLE}"
            )
            connection.exec_driver_sql(f"DROP TABLE {_ALERTS_TABLE}")
            connection.exec_driver_sql(
                f"ALTER TABLE {_REPLACEMENT_TABLE} RENAME TO {_ALERTS_TABLE}"
            )
            for statement in index_ddl:
                connection.exec_driver_sql(statement)
            connection.exec_driver_sql("COMMIT")
        except Exception:
            connection.exec_driver_sql("ROLLBACK")
            raise
    finally:
        connection.exec_driver_sql("PRAGMA foreign_keys=ON")


def upgrade_alert_status_constraint(engine: Engine) -> bool:
    """Widen the ``alerts.status`` CHECK to the M11 vocabulary (M11.6).

    Args:
        engine: The engine whose database should be upgraded.

    Returns:
        ``True`` when the table was rebuilt, ``False`` when it already accepted
        the M11 statuses (or did not exist). ``False`` is the common answer: a
        database created after M11 already carries the wider constraint, so the
        upgrade is a no-op and startup stays cheap.

    Raises:
        SchemaUpgradeError: If the table exists but its status CHECK cannot be
            found, because that means the schema is not the one this module
            understands and guessing at it would be worse than failing.
        Exception: Whatever SQLite raised during the rebuild, after rollback.
    """
    target_clause = _status_check_clause(STORED_STATUS_VALUES)
    with engine.connect() as connection:
        ddl = _read_alerts_ddl(connection)
        if ddl is None:
            logger.debug("No %s table to upgrade", _ALERTS_TABLE)
            return False
        if target_clause in ddl:
            logger.debug("%s.status already accepts the M11 values", _ALERTS_TABLE)
            return False
        if not _STATUS_CHECK_PATTERN.search(ddl):
            raise SchemaUpgradeError(
                f"The {_ALERTS_TABLE} table has no ck_alerts_status constraint to "
                "upgrade; refusing to rewrite a schema this upgrade does not know"
            )
        # A function replacement, not a template string: SQLite DDL carries no
        # backslashes today, but this keeps a future literal safe regardless.
        upgraded_ddl = _STATUS_CHECK_PATTERN.sub(lambda _: target_clause, ddl, count=1)
        replacement_ddl = _replace_table_name(upgraded_ddl)
        index_ddl = _read_alerts_index_ddl(connection)

    logger.info(
        "Upgrading %s.status to the M11 vocabulary (%d values), rebuilding the table",
        _ALERTS_TABLE,
        len(STORED_STATUS_VALUES),
    )
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        _rebuild_alerts_table(connection, replacement_ddl, index_ddl)
    logger.info("%s.status constraint upgraded", _ALERTS_TABLE)
    return True


# ---------------------------------------------------------------------------
# M17: additive columns on the reports table
# ---------------------------------------------------------------------------

#: The ``reports`` table the M17 upgrade operates on.
_REPORTS_TABLE = "reports"

#: The columns M17.9 adds to ``reports``, as ``name -> column DDL``. Kept as an
#: ordered tuple rather than a dict literal built inline, so the order the columns
#: are added in is fixed and a diff between two runs is empty.
#:
#: Every clause is *additive* and every added column is nullable except ``status``,
#: which SQLite can still add because it carries a default. That is what makes this
#: an upgrade rather than a rebuild: unlike the M11 status CHECK, no existing
#: constraint has to change, so the table's rows, indexes and foreign keys are all
#: left exactly as they were -- and a half-applied upgrade cannot corrupt anything,
#: because each statement is independently valid.
_REPORT_COLUMNS: tuple[tuple[str, str], ...] = (
    ("period_start", "DATETIME"),
    ("period_end", "DATETIME"),
    ("status", "VARCHAR(20) NOT NULL DEFAULT 'completed'"),
    ("file_size", "INTEGER"),
    ("error", "TEXT"),
)


def _existing_report_columns(connection: Connection) -> set[str] | None:
    """Return the columns ``reports`` currently has, or ``None`` when it is absent.

    ``PRAGMA table_info`` is SQLite's own description of a table, which is the only
    authority on what an *existing* database actually holds: the ORM's metadata
    describes what the current code wants, and the whole point of this module is
    that the two can differ.
    """
    row = connection.execute(
        text(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name = :name"
        ),
        {"name": _REPORTS_TABLE},
    ).fetchone()
    if row is None:
        return None
    rows = connection.execute(
        text(f"PRAGMA table_info({_REPORTS_TABLE})")
    ).fetchall()
    # ``table_info`` yields (cid, name, type, notnull, dflt_value, pk).
    return {str(entry[1]) for entry in rows}


def upgrade_report_metadata_columns(engine: Engine) -> bool:
    """Add the M17.9 report columns to an existing ``reports`` table.

    Args:
        engine: The engine whose database should be upgraded.

    Returns:
        ``True`` when at least one column was added, ``False`` when the table
        already had them all (or does not exist). ``False`` is the common answer:
        a database created after M17 already carries every column, so startup does
        no work.

    Raises:
        Exception: Whatever SQLite raised. Each statement is independently valid,
            so a failure leaves the table with the columns added so far -- all of
            which are additive and nullable (bar ``status``, which has a default)
            -- and the *next* startup adds the remainder. There is no state in which
            a failure here makes an existing row unreadable.
    """
    with engine.connect() as connection:
        existing = _existing_report_columns(connection)
        if existing is None:
            logger.debug("No %s table to upgrade", _REPORTS_TABLE)
            return False
        missing = [
            (name, ddl) for name, ddl in _REPORT_COLUMNS if name not in existing
        ]
        if not missing:
            logger.debug("%s already carries the M17 columns", _REPORTS_TABLE)
            return False
        for name, ddl in missing:
            logger.info("Adding %s.%s for M17", _REPORTS_TABLE, name)
            connection.execute(
                text(f"ALTER TABLE {_REPORTS_TABLE} ADD COLUMN {name} {ddl}")
            )
        connection.commit()
    logger.info(
        "%s upgraded with %d M17 column(s)", _REPORTS_TABLE, len(missing)
    )
    return True


# ---------------------------------------------------------------------------
# M18: the alerts.finding_id column
# ---------------------------------------------------------------------------

#: The columns M18 adds to ``alerts``, as ``name -> column DDL``. Kept as an
#: ordered tuple for the same reason ``_REPORT_COLUMNS`` is: the order a run adds
#: them in is then fixed, so two runs diff cleanly.
#:
#: The clause is *additive* and the column is nullable, which is what makes this
#: an upgrade rather than a rebuild. A pre-M18 row simply reads back with no
#: finding id, which is the honest answer for an alert whose finding id was never
#: recorded — and it is strictly better than the alternative of guessing one.
_ALERT_COLUMNS: tuple[tuple[str, str], ...] = (("finding_id", "VARCHAR(64)"),)

#: Name of the index the added column carries, matching the model's declaration
#: so a fresh database and an upgraded one end up with the same schema. The
#: statement is only run when the index is absent, so a current database still
#: does no work at startup.
_ALERT_FINDING_INDEX_NAME = "idx_alerts_finding_id"
_ALERT_FINDING_INDEX = (
    f"CREATE INDEX {_ALERT_FINDING_INDEX_NAME} ON {_ALERTS_TABLE} (finding_id)"
)


def _existing_alert_columns(connection: Connection) -> set[str] | None:
    """Return the columns ``alerts`` currently has, or ``None`` when it is absent.

    ``PRAGMA table_info`` is SQLite's own description of the live table, which is
    the only authority on what an existing database actually holds — the reason
    this module exists at all is that the ORM's metadata and a stored database
    can differ.
    """
    row = connection.execute(
        text(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name = :name"
        ),
        {"name": _ALERTS_TABLE},
    ).fetchone()
    if row is None:
        return None
    rows = connection.execute(
        text(f"PRAGMA table_info({_ALERTS_TABLE})")
    ).fetchall()
    # ``table_info`` yields (cid, name, type, notnull, dflt_value, pk).
    return {str(entry[1]) for entry in rows}


def _existing_alert_indexes(connection: Connection) -> set[str]:
    """Return the index names ``alerts`` currently carries (M18)."""
    rows = connection.execute(
        text(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'index' AND tbl_name = :name"
        ),
        {"name": _ALERTS_TABLE},
    ).fetchall()
    return {str(row[0]) for row in rows}


def upgrade_alert_finding_column(engine: Engine) -> bool:
    """Add the ``alerts.finding_id`` column to an existing table (M11.7).

    A fresh database gets the column from the model through ``create_all``, so
    this only has work to do for a database created before the column existed.
    Without it, such a database would keep rejecting nothing — SQLAlchemy would
    simply omit the column from its statements — and every alert read back from
    it would report no finding, silently breaking the trail M11.7 declares.

    Args:
        engine: The engine whose database should be upgraded.

    Returns:
        ``True`` when the column or its index was created, ``False`` when the
        table already carried both (or does not exist). ``False`` is the common
        answer, so a current database does no work at startup.

    Raises:
        Exception: Whatever SQLite raised. ``ALTER TABLE ... ADD COLUMN`` is
            atomic per statement and the column is nullable, so a failure leaves
            the table with the column absent or added — never with an existing
            row unreadable, and the next startup finishes the job.
    """
    with engine.connect() as connection:
        existing = _existing_alert_columns(connection)
        if existing is None:
            logger.debug("No %s table to upgrade", _ALERTS_TABLE)
            return False
        missing = [
            (name, ddl) for name, ddl in _ALERT_COLUMNS if name not in existing
        ]
        has_index = _ALERT_FINDING_INDEX_NAME in _existing_alert_indexes(connection)
        if not missing and has_index:
            logger.debug("%s already carries the M18 column", _ALERTS_TABLE)
            return False
        for name, ddl in missing:
            logger.info("Adding %s.%s for M18", _ALERTS_TABLE, name)
            connection.execute(
                text(f"ALTER TABLE {_ALERTS_TABLE} ADD COLUMN {name} {ddl}")
            )
        if not has_index:
            # ``ALTER TABLE ADD COLUMN`` cannot carry an index, so it is created
            # separately — otherwise an upgraded database would hold a column the
            # application queries by and no index to serve it.
            connection.execute(text(_ALERT_FINDING_INDEX))
        connection.commit()
    logger.info(
        "%s upgraded with %d M18 column(s)", _ALERTS_TABLE, len(missing)
    )
    return True


# ---------------------------------------------------------------------------
# M24: the anomaly_evaluations.alert_id index
# ---------------------------------------------------------------------------

#: The table the M24 upgrade operates on.
_ANOMALY_EVALUATIONS_TABLE = "anomaly_evaluations"

#: The index M24 adds, named to match the model's declaration so a fresh database
#: and an upgraded one end up with an identical schema.
_ANOMALY_ALERT_INDEX_NAME = "idx_anomaly_evaluations_alert_id"
_ANOMALY_ALERT_INDEX = (
    f"CREATE INDEX {_ANOMALY_ALERT_INDEX_NAME} "
    f"ON {_ANOMALY_EVALUATIONS_TABLE} (alert_id)"
)


def _existing_anomaly_indexes(connection: Connection) -> set[str] | None:
    """Return the index names ``anomaly_evaluations`` carries, or ``None``.

    ``None`` means the table does not exist, which is a legitimate state for a
    database created before M22 - the convention every other probe in this module
    follows.
    """
    row = connection.execute(
        text(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name = :name"
        ),
        {"name": _ANOMALY_EVALUATIONS_TABLE},
    ).fetchone()
    if row is None:
        return None
    rows = connection.execute(
        text(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'index' AND tbl_name = :name"
        ),
        {"name": _ANOMALY_EVALUATIONS_TABLE},
    ).fetchall()
    return {str(entry[0]) for entry in rows}


def upgrade_anomaly_alert_index(engine: Engine) -> bool:
    """Add the ``anomaly_evaluations.alert_id`` index to an existing table (M24).

    M22 stores the alert an anomalous window produced in ``alert_id``, but that
    column is a plain integer - deliberately, so the anomaly record survives a
    failed alerting attempt - and nothing indexed it. M24's analyst asks "which ML
    evaluation raised this alert?" on every analysis, so the index is what keeps
    that a bounded lookup rather than a scan of the whole evaluation history.

    The upgrade is **purely additive**: no column, constraint, foreign key or row
    changes, and no existing index is touched. ``CREATE INDEX`` is therefore safe
    against a populated table, and a database created after M24 already has the
    index from the model through ``create_all``, so this is a no-op there.

    Args:
        engine: The engine whose database should be upgraded.

    Returns:
        ``True`` when the index was created, ``False`` when it already existed or
        the table does not exist.

    Raises:
        Exception: Whatever SQLite raised. A failed ``CREATE INDEX`` leaves the
            table exactly as it was, so the next startup retries it and no
            existing row becomes unreadable at any point.
    """
    with engine.connect() as connection:
        existing = _existing_anomaly_indexes(connection)
        if existing is None:
            logger.debug("No %s table to upgrade", _ANOMALY_EVALUATIONS_TABLE)
            return False
        if _ANOMALY_ALERT_INDEX_NAME in existing:
            logger.debug(
                "%s already carries the M24 alert index", _ANOMALY_EVALUATIONS_TABLE
            )
            return False
        logger.info("Adding %s.alert_id index for M24", _ANOMALY_EVALUATIONS_TABLE)
        connection.execute(text(_ANOMALY_ALERT_INDEX))
        connection.commit()
    logger.info("%s upgraded with the M24 alert index", _ANOMALY_EVALUATIONS_TABLE)
    return True
