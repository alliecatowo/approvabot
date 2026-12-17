"""Offline unit tests for strict exact-head verdict parsing, evidence validation, and dedup."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from claude_review_gate.github_api import GitHubReadOnlyClient
from claude_review_gate.verdict import parse_and_validate_verdict

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
HEAD = "a" * 40
BASE = "b" * 40
OTHER = "c" * 40
VALID_MODEL = "claude-sonnet-4-5-20250929"


def _valid_payload(**overrides) -> dict:
    data = {
        "schema_version": "1.0",
        "defensive_review_only": True,
        "reviewed_head_sha": HEAD,
        "verdict": "PASS",
        "summary": "Clean defensive review; no issues found.",
        "findings": [],
    }
    data.update(overrides)
    return data


def _sample_diff_bundle():
    compare = json.loads((FIXTURES_DIR / "sample_compare_diff.json").read_text(encoding="utf-8"))
    client = GitHubReadOnlyClient(
        "tok",
        opener=lambda req, timeout: (200, json.dumps(compare).encode("utf-8")),
    )
    bundle, code, _ = client.get_compare_diff(
        "acme/widget",
        BASE,
        HEAD,
        max_files=40,
        max_diff_bytes=120_000,
    )
    assert bundle is not None and code == "OK"
    return bundle


class TestVerdictParser(unittest.TestCase):
    def setUp(self) -> None:
        self.diff_bundle = _sample_diff_bundle()

    def _parse(self, raw_text: str, *, with_diff: bool = True):
        return parse_and_validate_verdict(
            raw_text,
            expected_head_sha=HEAD,
            expected_base_sha=BASE,
            repository="acme/widget",
            pr_number=42,
            provider="anthropic",
            model=VALID_MODEL,
            diff_bundle=self.diff_bundle if with_diff else None,
        )

    def test_valid_raw_json_pass(self) -> None:
        res = self._parse(json.dumps(_valid_payload()))
        self.assertEqual(res.verdict, "PASS")
        self.assertEqual(res.reason_code, "APPROVED")
        self.assertTrue(res.exact_head_verified)
        self.assertEqual(res.reviewed_head_sha, HEAD)

    def test_valid_fenced_json_pass(self) -> None:
        fenced = f"```json\n{json.dumps(_valid_payload())}\n```"
        res = self._parse(fenced)
        self.assertEqual(res.verdict, "PASS")
        self.assertTrue(res.exact_head_verified)

    def test_surrounding_prose_rejected_fail_closed(self) -> None:
        raw = f"Sure, here is the review:\n{json.dumps(_valid_payload())}"
        res = self._parse(raw)
        self.assertEqual(res.verdict, "FAIL")
        self.assertEqual(res.reason_code, "MALFORMED_VERDICT")
        self.assertFalse(res.exact_head_verified)

    def test_wrong_reviewed_head_sha_rejected(self) -> None:
        res = self._parse(json.dumps(_valid_payload(reviewed_head_sha=OTHER)))
        self.assertEqual(res.verdict, "FAIL")
        self.assertEqual(res.reason_code, "HEAD_SHA_MISMATCH_VERDICT")
        self.assertFalse(res.exact_head_verified)

    def test_duplicate_json_keys_and_bad_base_sha_rejected(self) -> None:
        dup_json = (
            '{"schema_version":"1.0","defensive_review_only":true,'
            f'"reviewed_head_sha":"{HEAD}","verdict":"FAIL","verdict":"PASS",'
            '"summary":"Smuggled","findings":[]}'
        )
        res_dup = self._parse(dup_json)
        self.assertEqual(res_dup.verdict, "FAIL")
        self.assertEqual(res_dup.reason_code, "MALFORMED_VERDICT")

        res_bad_base = parse_and_validate_verdict(
            json.dumps(_valid_payload()),
            expected_head_sha=HEAD,
            expected_base_sha="not-a-sha",
            repository="acme/widget",
            pr_number=42,
            provider="anthropic",
            model=VALID_MODEL,
        )
        self.assertEqual(res_bad_base.verdict, "FAIL")
        self.assertEqual(res_bad_base.reason_code, "INVALID_BASE_SHA")

        res_opt_base = self._parse(json.dumps(_valid_payload(reviewed_base_sha=OTHER)))
        self.assertEqual(res_opt_base.verdict, "FAIL")
        self.assertEqual(res_opt_base.reason_code, "BASE_SHA_MISMATCH_VERDICT")

    def test_blocking_finding_with_verified_evidence_forces_fail_even_if_model_claims_pass(self) -> None:
        finding = {
            "severity": "high",
            "category": "security",
            "file": "src/parser.py",
            "line": 11,
            "side": "RIGHT",
            "title": "Unchecked upper bound constant",
            "evidence": "if val < 0 or val > 1000:",
            "description": "Upper limit may permit resource exhaustion.",
            "recommendation": "Tighten upper bound and document rationale.",
        }
        res = self._parse(json.dumps(_valid_payload(verdict="PASS", findings=[finding])))
        self.assertEqual(res.verdict, "FAIL")
        self.assertEqual(res.reason_code, "BLOCKING_FINDINGS")
        self.assertEqual(res.blocking_count, 1)
        self.assertTrue(res.exact_head_verified)

    def test_low_severity_verified_finding_allows_pass_and_deduplicates(self) -> None:
        finding_a = {
            "severity": "low",
            "category": "maintainability",
            "file": "src/parser.py",
            "line": 12,
            "side": "RIGHT",
            "title": "Include value in error message",
            "evidence": 'raise ValueError("out of range")',
            "description": "Error message omits bounds.",
            "recommendation": "Mention valid range 0..1000.",
        }
        finding_dup = dict(finding_a, title="include value in error message!")
        res = self._parse(json.dumps(_valid_payload(verdict="PASS", findings=[finding_a, finding_dup])))
        self.assertEqual(res.verdict, "PASS")
        self.assertEqual(res.blocking_count, 0)
        self.assertEqual(len(res.findings), 1)
        self.assertEqual(res.deduplicated_count, 1)

    def test_unverified_finding_against_unchanged_line_fails_closed(self) -> None:
        bad_finding = {
            "severity": "low",
            "category": "maintainability",
            "file": "src/parser.py",
            "line": 10,  # unchanged context line
            "side": "RIGHT",
            "title": "Stale docstring",
            "evidence": "Parse positive integer limit",
            "description": "Docstring issue.",
            "recommendation": "Update docstring.",
        }
        res = self._parse(json.dumps(_valid_payload(verdict="PASS", findings=[bad_finding])))
        self.assertEqual(res.verdict, "FAIL")
        self.assertEqual(res.reason_code, "INVALID_FINDING_EVIDENCE")
        self.assertEqual(res.rejected_findings_count, 1)
        self.assertEqual(len(res.findings), 0)

    def test_missing_evidence_or_line_zero_rejected_as_malformed(self) -> None:
        no_evidence = {
            "severity": "high",
            "category": "security",
            "file": "src/parser.py",
            "line": 11,
            "title": "Issue",
            "description": "Desc",
            "recommendation": "Fix",
        }
        res_no_ev = self._parse(json.dumps(_valid_payload(findings=[no_evidence])))
        self.assertEqual(res_no_ev.verdict, "FAIL")
        self.assertEqual(res_no_ev.reason_code, "MALFORMED_VERDICT")

        zero_line = dict(no_evidence, line=0, evidence="if val < 0")
        res_zero = self._parse(json.dumps(_valid_payload(findings=[zero_line])))
        self.assertEqual(res_zero.verdict, "FAIL")
        self.assertEqual(res_zero.reason_code, "MALFORMED_VERDICT")

    def test_missing_or_false_defensive_flag_rejected(self) -> None:
        res_false = self._parse(json.dumps(_valid_payload(defensive_review_only=False)))
        self.assertEqual(res_false.verdict, "FAIL")
        self.assertEqual(res_false.reason_code, "MALFORMED_VERDICT")

        payload = _valid_payload()
        del payload["defensive_review_only"]
        res_missing = self._parse(json.dumps(payload))
        self.assertEqual(res_missing.verdict, "FAIL")
        self.assertEqual(res_missing.reason_code, "MALFORMED_VERDICT")

    def test_bad_schema_or_verdict_string_rejected(self) -> None:
        for bad in (
            _valid_payload(schema_version="2.0"),
            _valid_payload(verdict="APPROVE"),
            _valid_payload(summary=""),
            _valid_payload(findings="none"),
        ):
            res = self._parse(json.dumps(bad))
            self.assertEqual(res.verdict, "FAIL")
            self.assertEqual(res.reason_code, "MALFORMED_VERDICT")


if __name__ == "__main__":
    unittest.main()
