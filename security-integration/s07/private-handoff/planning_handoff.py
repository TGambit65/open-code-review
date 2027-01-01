# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

"""Detached presentation of two closed, caller-supplied aggregate views."""
import json

from projection import SupportedHandoff, SupportedStageView, project_supported


def require(condition):
    if not condition:
        raise ValueError("Inconsistent planning aggregate.")


def fields(value, names):
    require(type(value) is dict and len(value) == len(names)
            and all(type(k) is str for k in value) and value.keys() == set(names))


def count(value):
    require(type(value) is int and 0 <= value <= 10000)
    return value


def token(value, choices):
    require(type(value) is str and value in choices)
    return value


def advisory(plan, handoff):
    fields(plan, ("kind", "starting_distinct_paths", "ending_distinct_paths", "maximum_paths",
                  "accepted_cohorts", "stop", "padding_allowed", "new_draft_created", "requires_root"))
    token(plan["kind"], ("compatible-280-count-preview",))
    require(count(plan["maximum_paths"]) == 280 and plan["padding_allowed"] is False
            and plan["new_draft_created"] is False and plan["requires_root"] is True)
    start = current = count(plan["starting_distinct_paths"])
    rows = plan["accepted_cohorts"]
    require(type(rows) is list and len(rows) <= 64)
    fully_overlapping = 0
    for index, row in enumerate(rows, 1):
        fields(row, ("cohort_index", "new_distinct_paths", "cumulative_distinct_paths"))
        added = count(row["new_distinct_paths"])
        require(added or current)  # Accepted cohorts are nonempty.
        current += added
        fully_overlapping += int(added == 0)
        require(count(row["cohort_index"]) == index and
                count(row["cumulative_distinct_paths"]) == current <= 280)
    require(count(plan["ending_distinct_paths"]) == current)
    stop = plan["stop"]
    fields(stop, ("cohort_index", "reason", "projected_distinct_paths", "boundary_reason"))
    reason = token(stop["reason"], ("hold_over_cap_existing_batch", "stop_before_overflow",
                                    "at_cap", "smaller_boundary"))
    projected = count(stop["projected_distinct_paths"])
    first, boundary = stop["cohort_index"], stop["boundary_reason"]
    if reason == "stop_before_overflow":
        require(len(rows) < 64 and count(first) == len(rows) + 1 and
                current <= 280 < projected and boundary is None)
    else:
        require(first is None and projected == current)
        if reason == "hold_over_cap_existing_batch":
            require(not rows and current > 280 and boundary is None)
        else:
            token(boundary, ("final_scope", "dependency_hold", "no_eligible_work"))
            require(current <= 280 and (current == 280) == (reason == "at_cap"))

    layout = project_supported(()).stages
    require(type(handoff) is SupportedHandoff and type(handoff.stages) is tuple and
            len(handoff.stages) == len(layout))
    token(handoff.qualification, ("HELD",))
    records = []
    codes = {"complete": "passed", "blocked": "blocked", "unrun": "unrun"}
    for row, expected in zip(handoff.stages, layout):
        require(type(row) is SupportedStageView)
        token(row.stage, (expected.stage,))
        declared = token(row.reported_status, (*codes, "missing"))
        if declared != "missing":
            records.append({"stage": expected.stage, "result": codes[declared]})
    canonical = project_supported(tuple(records))
    require(handoff == canonical)
    return {"qualification": "HELD", "start": start, "end": current,
            "accepted_cohorts": len(rows), "fully_overlapping_cohorts": fully_overlapping,
            "stop": {"reason": reason, "first_stopped_cohort": first,
                     "projected_count": projected, "boundary": boundary},
            "stages": [{"stage": r.stage, "declared": r.reported_status, "supported": r.status}
                       for r in canonical.stages],
            "missing_declarations": [r.stage for r in canonical.stages if r.reported_status == "missing"]}


def render_json(plan, handoff):
    return json.dumps(advisory(plan, handoff), sort_keys=True, separators=(",", ":")) + "\n"


def render_text(plan, handoff):
    a = advisory(plan, handoff)
    s = a["stop"]
    lines = ["HELD (caller declarations only; no evidence verified).",
             f"Distinct count: {a['start']} to {a['end']}; accepted cohorts: {a['accepted_cohorts']}; "
             f"fully overlapping: {a['fully_overlapping_cohorts']}.",
             f"Stop: {s['reason']}; first stopped cohort: {s['first_stopped_cohort'] or 'none'}; "
             f"projected count: {s['projected_count']}; boundary: {s['boundary'] or 'none'}.",
             "Missing declarations: " + (", ".join(a["missing_declarations"]) or "none") + "."]
    lines.extend(f"{r['stage']}: declared {r['declared']}; supported {r['supported']}."
                 for r in a["stages"])
    return "\n".join(lines) + "\n"
