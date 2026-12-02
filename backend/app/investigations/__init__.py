"""Investigation management: persistent investigations and their evidence (M26).

This package owns the *investigation* concept: what an operator has decided to
look into, which persisted records bear on it, what they have written down, and
what the AI analyst said when they asked. It owns no detection, no scoring and no
model access of its own.

**The division of responsibility inside the package.**

* :mod:`app.investigations.status` — the four lifecycle states and the moves
  between them. A transition table, and nothing else.
* :mod:`app.investigations.priority` — the closed priority vocabulary.
* :mod:`app.investigations.links` — which record types may be linked, and the
  relationship vocabulary shared with M25.
* :mod:`app.investigations.service` — the investigation, link and note write
  paths, each a short transaction.
* :mod:`app.investigations.analyses` — persisting a completed M24/M25 analysis
  and reading it back. **Generation happens outside every transaction**: it is
  the caller's job to generate first and call this package second.

**What this package must never do.** It must not change packet capture,
detection, alert severity or status, correlation, risk scores, baselines or ML
evaluations. An investigation is an operator's notebook beside those records, not
an input to them. Two structural consequences follow, and both are enforced by
tests rather than by care:

* an investigation references an alert by id and never rewrites it;
* a saved analysis is an immutable record of what a model said at a moment, and
  opening it never generates anything.
"""

from __future__ import annotations

from app.investigations.links import (
    LINK_TYPES,
    RELATIONSHIP_STRENGTHS,
    InvalidLinkError,
    validate_link_type,
    validate_relationship_strength,
)
from app.investigations.priority import (
    PRIORITY_VALUES,
    InvalidPriorityError,
    normalize_priority,
)
from app.investigations.status import (
    STATUS_VALUES,
    VALID_TRANSITIONS,
    InvalidInvestigationTransition,
    InvestigationStatus,
    allowed_targets,
    from_value,
    is_terminal,
    is_valid_transition,
    validate_archive,
    validate_transition,
)

__all__ = [
    "InvalidInvestigationTransition",
    "InvalidLinkError",
    "InvalidPriorityError",
    "InvestigationStatus",
    "LINK_TYPES",
    "PRIORITY_VALUES",
    "RELATIONSHIP_STRENGTHS",
    "STATUS_VALUES",
    "VALID_TRANSITIONS",
    "allowed_targets",
    "from_value",
    "is_terminal",
    "is_valid_transition",
    "normalize_priority",
    "validate_archive",
    "validate_link_type",
    "validate_relationship_strength",
    "validate_transition",
]
