"""Offline checks of the corpus, the scorer and the two delivery rules on identical replies.

Run from the repo root: python3 -m unittest discover -s evaluation
"""

from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

sys.path.append(str(Path(__file__).resolve().parents[1] / ".github/approvabot"))

from test_review import load_engine

load_engine()

from claude_review_gate.models import Finding
from claude_review_gate.sanitize import redact_secrets
from cases import CASES
import score

RUN = json.loads(Path(__file__).with_name("hand_authored.json").read_text(encoding="utf-8"))


def finding(text, line, severity="high", side="RIGHT", file="billing/charge.py", category="correctness"):
    return Finding(severity, category, file, line, text, text, text, "evidence", side)


class TestCorpus(unittest.TestCase):
    def test_patches_parse_and_every_anchor_is_a_changed_line(self):
        for name, case in CASES.items():
            with self.subTest(name):
                hunks = score._hunks(score.bundle(case))
                for rule in case["want"]:
                    for spot in rule["at"]:
                        self.assertIn((rule["file"], spot), hunks)

    def test_every_case_fits_the_production_request(self):
        for name in CASES:
            with self.subTest(name):
                system, user = score.request(name)
                self.assertEqual(redact_secrets(user), user)
                self.assertLessEqual(len(json.dumps([system, user]).encode()), 24000)


class TestRules(unittest.TestCase):
    def count(self, name, *findings):
        case = CASES[name]
        return score.score_case(case, score.Delivered(list(findings), 0, True), score.bundle(case))

    def test_match_needs_the_defect_and_the_right_hunk(self):
        refund = "Repeated refund can exceed the amount"
        for item, expected in ((finding(refund, 20), (1, 0, 1)), (finding(refund, 20, side="LEFT"), (1, 0, 0)),
                               (finding(refund, 0), (1, 0, 0)), (finding(refund, 5), (0, 1, 0)),
                               (finding("Bad code", 20), (0, 1, 0))):
            got = self.count("C16", item)
            self.assertEqual((got["tp"], got["fp"], got["exact"]), expected)
        self.assertEqual(self.count("C16", finding(refund, 5))["misanchored"], 1)

    def test_exact_anchor_wins_and_the_rest_are_duplicates(self):
        got = self.count("C13", *(finding("Stream leak", 18, side=side, file="src/Files2.java", category=category)
                                  for side, category in (("RIGHT", "correctness"), ("LEFT", "security"))))
        self.assertEqual((got["tp"], got["exact"], got["duplicates"], got["fp"]), (1, 1, 1, 0))

    def test_repeated_false_claims_collapse_only_on_a_real_line(self):
        for line, wrong, repeats in ((4, 1, 1), (0, 2, 0)):
            got = self.count("C06", *(finding(text, line, file="src/token.ts") for text in ("Bad name", "Bad type")))
            self.assertEqual((got["fp"], got["duplicates"]), (wrong, repeats))

    def test_notes_are_free_until_they_block(self):
        for severity, notes, wrong in (("info", 1, 0), ("low", 1, 0), ("high", 0, 1)):
            got = self.count("C14", finding("Spelling typo", 9, severity, file="docs/retries.md"))
            self.assertEqual((got["notes"], got["fp"], got["severity_errors"]), (notes, wrong, wrong))

    def test_understated_blocker_is_found_but_not_counted_as_blocking(self):
        got = self.count("C16", finding("Repeated refund", 20, "low"))
        self.assertEqual((got["tp"], got["severity_errors"], got["blockers_found"]), (1, 1, 0))


class TestRuns(unittest.TestCase):
    def test_silence_and_lost_reviews_do_not_look_good(self):
        quiet = dict(verdict="PASS", summary="Fine.", findings=[])
        silent = score.score_run(dict(RUN, replies={name: quiet for name in CASES}))
        self.assertEqual((silent["precision"], silent["recall"], silent["clean_pass_rate"]), (None, 0.0, 1.0))
        refusing = score.score_run(dict(RUN, replies={name: dict(quiet, verdict="FAIL") for name in CASES}))
        self.assertEqual(refusing["clean_pass_rate"], 0.0)
        lost = score.score_run(dict(RUN, replies={name: None for name in CASES}))
        self.assertEqual((lost["precision"], lost["recall"], lost["clean_pass_rate"], lost["lost_rate"]),
                         (None, 0.0, 0.0, 1.0))

    def test_refuses_other_corpora_partial_runs_and_unlabelled_recordings(self):
        partial = deepcopy(RUN)
        del partial["replies"]["C01"]
        for bad in (dict(RUN, corpus="0" * 64), partial, dict(RUN, provenance="recorded"), dict(RUN, provenance="x")):
            self.assertRaises(ValueError, score.score_run, bad)

    def test_delivery_before_and_after_on_identical_replies(self):
        self.assertEqual(RUN["corpus"], score.corpus_digest())
        before = score.score_run(RUN, score.deliver_all_or_nothing)
        after = score.score_run(RUN)
        # Counted by hand from hand_authored.json: 11 expected defects (6 blocking), 6 clean cases.
        for name, old, new in (
            ("precision", 6 / 8, 9 / 11),
            ("recall", 6 / 11, 9 / 11),
            # One more finding is delivered without a line (C16), so this ratio goes down.
            ("exact_anchoring", 6 / 7, 8 / 10),
            ("blocking_recall", 5 / 6, 6 / 6),
            ("duplicate_rate", 2 / 13, 1 / 15),
            # C06 was lost and is now shown as incomplete, so neither counts as clean.
            ("clean_pass_rate", 4 / 6, 4 / 6),
            ("lost_rate", 3 / 16, 0 / 16),
        ):
            with self.subTest(name):
                self.assertEqual((before[name], after[name]), (round(old, 3), round(new, 3)))
        self.assertEqual(score.compare(before, after), ["C02", "C06", "C13", "C16"])


if __name__ == "__main__":
    unittest.main()
