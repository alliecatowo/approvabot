"""Offline unit tests for strict exact-head verdict parsing."""

from __future__ import annotations

import json
import unittest

from claude_review_gate.verdict import parse_and_validate_verdict

HEAD = "a" * 40
BASE = "b" * 40
OTHER = "c" * 40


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


class TestVerdictParser(unittest.TestCase):
    def _parse(self, raw_text: str):
        return parse_and_validate_verdict(
            raw_text,
            expected_head_sha=HEAD,
            expected_base_sha=BASE,
            repository="acme/widget",
            pr_number=42,
            provider="mock",
            model="claude-sonnet-4-20250514",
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

    def test_blocking_finding_forces_fail_even_if_model_claims_pass(self) -> None:
        finding = {
            "severity": "high",
            "category": "security",
            "file": "src/auth.py",
            "line": 18,
            "title": "Unchecked token signature",
            "description": "Signature verification is skipped.",
            "recommendation": "Verify HMAC signature before trusting claims.",
        }
        res = self._parse(json.dumps(_valid_payload(verdict="PASS", findings=[finding])))
        self.assertEqual(res.verdict, "FAIL")
        self.assertEqual(res.reason_code, "BLOCKING_FINDINGS")
        self.assertEqual(res.blocking_count, 1)
        self.assertTrue(res.exact_head_verified)

    def test_low_severity_finding_allows_pass(self) -> None:
        finding = {
            "severity": "low",
            "category": "maintainability",
            "file": "src/auth.py",
            "line": 5,
            "title": "Clarify docstring",
            "description": "Docstring could mention timeout units.",
            "recommendation": "Specify seconds in docstring.",
        }
        res = self._parse(json.dumps(_valid_payload(verdict="PASS", findings=[finding])))
        self.assertEqual(res.verdict, "PASS")
        self.assertEqual(res.blocking_count, 0)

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
