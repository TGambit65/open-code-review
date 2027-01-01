# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 alibaba/open-code-review Contributors
"""Run the S01 library tests against a stand-in policy. TEST FIXTURE ONLY.

The adopted policy and adoption record are external and pinned by digest. This
module writes obviously synthetic stand-ins to a temporary directory and pins
them for this process only; the shipped pins stay as they are and are checked
below. A pass here is a regression signal. It is not S01 qualification evidence
and does not replace the run that S01 VALIDATION.md requires.
"""

import atexit
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

TESTS = Path(__file__).absolute().parents[1] / "s01" / "tests"
sys.path[:0] = [str(TESTS), str(TESTS.parent)]
from ocr_security import policy as authority
from ocr_security.acceptance import qualify_sprint
from ocr_security.common import STAGES, Refusal, canonical, digest, now_utc
from ocr_security.isolation import ExecutionRefusal, run_fixture
from ocr_security.policy import TrustContext, TrustedRef, resolve_policy

NOTICE = "TEST FIXTURE ONLY - NOT AN ADOPTED POLICY"
SHIPPED_PINS = (authority.POLICY_SHA256, authority.ADOPTION_SHA256)


def stand_ins():
    # The profile deliberately differs from the pinned runtime profile, so
    # run_fixture refuses this policy even if a test forgets to mock it.
    profile = {"fixture_notice": NOTICE, "filter_sha256": authority.FILTER_SHA256}
    prior = {"schema_version": "s00-disabled-v1", "fixture_notice": NOTICE, "raw_model_fallback": False}
    policy = canonical({
        "schema_version": "1.0", "fixture_notice": NOTICE,
        "isolation": {"profile": profile, "profile_canonical_sha256": digest(canonical(profile)),
                      "approved_backend_file_sha256": authority.BACKEND_SHA256},
        "activation": {"scanner_adapters_enabled": False, "model_providers_enabled": False},
        "acceptance": {"authorized_exceptions": []},
        "rollback": {"approved_prior_configurations": [
            {"config": prior, "canonical_sha256": digest(canonical(prior))}]}})
    adoption = canonical({
        "fixture_notice": NOTICE, "state": "ADOPTED_FOR_LOCAL_IMPLEMENTATION_ONLY",
        "execution_authorized": False,
        "exact_pins": {"security-acceptance.proposed-v4.json": digest(policy)}})
    return policy, adoption


WORKSPACE = tempfile.TemporaryDirectory(prefix="ocr-s01-test-fixture-policy-")
atexit.register(WORKSPACE.cleanup)
REFS = []
for name, raw in zip(("policy", "adoption"), stand_ins()):
    path = Path(WORKSPACE.name) / ("TEST-FIXTURE-ONLY-" + name + ".json")
    path.write_bytes(raw)
    REFS.append(TrustedRef(str(path), digest(raw)))

# test_snapshot_views copies the pins when imported, so they are replaced first.
authority.POLICY_SHA256, authority.ADOPTION_SHA256 = (ref.sha256 for ref in REFS)
import test_results_policy
import test_rollback
import test_snapshot_views
test_snapshot_views.CONFIG = SimpleNamespace(policy=REFS[0].path, adoption=REFS[1].path)


class StandInBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.context = TrustContext((str(TESTS.parents[2]),), ())

    def test_shipped_pins_refuse_the_stand_ins(self):
        with mock.patch.multiple(authority, POLICY_SHA256=SHIPPED_PINS[0], ADOPTION_SHA256=SHIPPED_PINS[1]):
            for refs, code in ((REFS, "unapproved_policy"),
                               ([TrustedRef(ref.path, pin) for ref, pin in zip(REFS, SHIPPED_PINS)], "authority_mismatch")):
                with self.subTest(code=code), self.assertRaises(Refusal) as refused:
                    resolve_policy(*refs, self.context)
                self.assertEqual(refused.exception.code, code)

    def test_stand_in_policy_cannot_launch(self):
        fixture = test_snapshot_views.Fixture()
        self.addCleanup(fixture.close)
        with mock.patch("ocr_security.isolation.subprocess.Popen") as launch:
            with self.assertRaises(ExecutionRefusal) as refused:
                run_fixture(fixture.snapshot(), fixture.policy, fixture.context, REFS[0], REFS[0], REFS[0], REFS[0])
        self.assertEqual((refused.exception.code, refused.exception.execution_state), ("profile_mismatch", "not_started"))
        launch.assert_not_called()


class AdditionalRefusalTests(unittest.TestCase):
    def setUp(self):
        self.fixture = test_snapshot_views.Fixture()
        self.addCleanup(self.fixture.close)

    def test_symlink_with_matching_bytes_is_refused(self):
        # Matching size and digest leave the no-follow open as the only defence.
        original = self.fixture.inputs / "input-00.txt"
        outside = self.fixture.root / "outside"
        outside.mkdir()
        (outside / "copy").write_bytes(original.read_bytes())
        (self.fixture.inputs / "leaf").symlink_to(outside / "copy")
        (self.fixture.inputs / "ancestor").symlink_to(outside, target_is_directory=True)
        for source in ("leaf", "ancestor/copy"):
            with self.subTest(source=source), self.assertRaises(Refusal):
                self.fixture.snapshot([dict(self.fixture.entries[0], source=source)])

    def test_implementer_cannot_be_the_independent_reviewer(self):
        subject = {"repository": {"name": "synthetic/fixture", "id": 123}, "base_commit": "1" * 40,
                   "head_commit": "2" * 40, "frozen_diff_sha256": "3" * 64, "source_manifest_sha256": "4" * 64}
        refs = {stage: self.fixture.write_ref({
            "schema_version": "1.0", "kind": "sprint-stage-evidence", "stage": stage,
            "subject_sha256": digest(canonical(subject)), "policy_sha256": self.fixture.policy.sha256,
            "state": "complete", "actor": "same-actor", "at": "2026-11-01T00:00:00Z", "artifact_sha256": "5" * 64,
            "validation_ids": ["S01.V01", "S01.V02", "S01.V03", "S01.V04"] if stage == "applicable_validation" else []})
            for stage in STAGES[:-1]}
        with self.assertRaises(Refusal) as refused:
            qualify_sprint(subject, self.fixture.policy, self.fixture.context, refs, REFS[0], now_utc())
        self.assertEqual(refused.exception.code, "review_not_independent")


def load_tests(loader, tests, pattern):
    for module in (test_snapshot_views, test_results_policy, test_rollback):
        tests.addTests(loader.loadTestsFromModule(module))
    return tests


if __name__ == "__main__":
    unittest.main()
