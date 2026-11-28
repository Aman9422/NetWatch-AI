"""AI Security Analyst (M24).

An operator-triggered, evidence-grounded explanation of one stored alert, built on
the local LLM integration M23 established. The package is split so each
responsibility can be tested without the others:

* :mod:`app.ai.analyst.evidence` retrieves the alert and the records that support
  it, applying availability semantics and a bounded size.
* :mod:`app.ai.analyst.prompts` builds the prompt, with trusted instructions
  strictly separated from untrusted telemetry.
* :mod:`app.ai.analyst.schemas` holds the evidence shape and the validated reply.
* :mod:`app.ai.analyst.service` orchestrates the three and refuses rather than
  fabricates when the model's answer cannot be validated.

**What this package never does.** It does not write a row. It does not change an
alert's severity, status, correlation result or risk score. It does not train,
score or retrain anything. It does not execute model output, call a tool, or reach
the network except through the M23 service. The analyst is a reader of records that
already exist, and its only output is a document returned to the operator who asked
for it (M24 section 16).
"""

from __future__ import annotations
