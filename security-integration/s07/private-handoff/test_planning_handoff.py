# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors

import json
import unittest
from dataclasses import replace

from planning_handoff import advisory, render_json, render_text
from projection import project_supported


class PlanningTest(unittest.TestCase):
    def test_overlap_stop_and_inconsistency(self):
        plan = dict(kind="compatible-280-count-preview", starting_distinct_paths=279,
                    ending_distinct_paths=279, maximum_paths=280, padding_allowed=False,
                    new_draft_created=False, requires_root=True,
                    accepted_cohorts=[dict(cohort_index=1, new_distinct_paths=0, cumulative_distinct_paths=279)],
                    stop=dict(cohort_index=2, reason="stop_before_overflow",
                              projected_distinct_paths=281, boundary_reason=None))
        view = project_supported(({"stage": "rendering", "result": "passed"},))
        payload = render_json(plan, view)
        result = json.loads(payload)
        self.assertEqual(result, advisory(plan, view))
        self.assertEqual(payload, json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
        self.assertEqual(result["fully_overlapping_cohorts"], 1)
        self.assertEqual(result["qualification"], "HELD")
        self.assertIn("rendering: declared complete; supported blocked.", render_text(plan, view))
        with self.assertRaises(ValueError):
            advisory(plan, replace(view, stages=tuple(replace(r, status="complete")
                     if r.stage == "rendering" else r for r in view.stages)))
        plan["stop"]["cohort_index"] = 3
        with self.assertRaises(ValueError):
            advisory(plan, view)
