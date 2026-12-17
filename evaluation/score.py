"""Compare review outputs on the fixed cases. Offline: it scores saved replies and calls no model.

A run is {"provenance": "hand_authored" | "recorded", "corpus": digest, "replies": {case id: reply}}.
A reply is the model's verdict object without the SHA envelope, or null if the review was lost.
"""

from collections import Counter, namedtuple
import hashlib
import json

from claude_review_gate.diff import parse_and_verify_file_patch
from claude_review_gate.models import SEVERITY_RANK, DiffBundle
from claude_review_gate.verdict import parse_and_validate_verdict
from cases import CASES, VERSION
from present import place

BASE, HEAD = "b" * 40, "a" * 40
Delivered = namedtuple("Delivered", "findings withheld passed")
NOTICE = f"Scores describe the supplied outputs on {len(CASES)} authored cases. They are not model quality evidence."


def corpus_digest():
    return hashlib.sha256(json.dumps([VERSION, CASES], sort_keys=True).encode()).hexdigest()


def bundle(case):
    files = []
    for name, patch in case["patches"].items():
        rows = patch.split("\n")
        adds, dels = (sum(row.startswith(sign) for row in rows) for sign in "+-")
        item, reason, detail = parse_and_verify_file_patch(
            filename=name, status="modified", additions=adds, deletions=dels, changes=adds + dels, patch_raw=patch)
        if item is None:
            raise ValueError(f"{name}: {reason} {detail}")
        files.append(item)
    return DiffBundle("owner/repo", BASE, HEAD, tuple(files), sum(len(p.encode()) for p in case["patches"].values()),
                      sum(f.additions for f in files), sum(f.deletions for f in files))


def _parse(reply, diff):
    envelope = dict(reply, schema_version="1.0", defensive_review_only=True, reviewed_head_sha=HEAD,
                    reviewed_base_sha=BASE)
    return parse_and_validate_verdict(
        json.dumps(envelope), expected_head_sha=HEAD, expected_base_sha=BASE, repository="owner/repo",
        pr_number=1, provider="anthropic", model="offline", diff_bundle=diff)


def deliver_all_or_nothing(reply, diff):
    """The delivery rule before present.py: one unverified quote lost the review."""
    result = _parse(reply, diff)
    if result.reason_code not in ("APPROVED", "BLOCKING_FINDINGS", "CHANGES_REQUESTED"):
        return None
    return Delivered(list(result.findings), 0, result.verdict == "PASS")


def deliver_placed(reply, diff):
    """The current delivery rule: anchor, keep in the overview, or withhold each finding."""
    result = _parse(reply, None)
    if result.reason_code not in ("APPROVED", "BLOCKING_FINDINGS", "CHANGES_REQUESTED"):
        return None
    placement = place(result.findings, diff)
    return Delivered([item.finding for item in placement.items], len(placement.withheld), result.verdict == "PASS")


def _hunks(diff):
    """{(file, side + line): hunk number} for every changed line."""
    found = {}
    for item in diff.files:
        hunk, old, new = 0, 0, 0
        for row in item.patch.split("\n"):
            if row.startswith("@@ "):
                hunk += 1
                spans = row.split(" ")
                old, new = (int(span[1:].split(",")[0]) for span in spans[1:3])
                continue
            if row[0] == "-":
                found[item.filename, f"L{old}"] = hunk
            if row[0] == "+":
                found[item.filename, f"R{new}"] = hunk
            old += row[0] in " -"
            new += row[0] in " +"
    return found


def _mentions(finding, rule):
    text = f"{finding.title} {finding.description} {finding.recommendation}".lower()
    return finding.file == rule["file"] and all(any(k in text for k in g.split("|")) for g in rule["keywords"])


def score_case(case, delivered, diff):
    """Count outcomes for one case. delivered is None when the review was lost."""
    wants, total = case["want"], Counter(cases=1, wanted=len(case["want"]))
    total["clean_cases"] = int(not wants)
    total["blockers_wanted"] = sum(SEVERITY_RANK[w["low"]] <= SEVERITY_RANK["high"] for w in wants)
    if delivered is None:
        total.update(lost=1, fn=len(wants))
        return total
    total["withheld"] = delivered.withheld
    hunks, taken, wrong = _hunks(diff), set(), set()

    def spot(finding):
        return ("L" if finding.side == "LEFT" else "R") + str(finding.line)

    def options(finding):
        near = []
        for index, rule in enumerate(wants):
            if _mentions(finding, rule):
                homes = {hunks[rule["file"], at] for at in rule["at"]}
                if not finding.line or hunks.get((finding.file, spot(finding))) in homes:
                    near.append((spot(finding) not in rule["at"], index))
        return sorted(near)

    def order(finding):
        near = options(finding)
        return (near[0][0] if near else True, SEVERITY_RANK[finding.severity])

    for finding in sorted(delivered.findings, key=order):
        total["candidates"] += 1
        near = options(finding)
        free = [pair for pair in near if pair[1] not in taken]
        if free:
            inexact, index = free[0]
            rule = wants[index]
            taken.add(index)
            rank = SEVERITY_RANK[finding.severity]
            total.update(tp=1, exact=int(not inexact))
            total["severity_errors"] += not SEVERITY_RANK[rule["high"]] <= rank <= SEVERITY_RANK[rule["low"]]
            if SEVERITY_RANK[rule["low"]] <= SEVERITY_RANK["high"]:
                total["blockers_found"] += rank <= SEVERITY_RANK["high"]
            continue
        if near:
            total["duplicates"] += 1
            continue
        remarks = [rule for rule in case["note"] if _mentions(finding, rule)]
        if finding.severity == "info" or any(
                SEVERITY_RANK[finding.severity] >= SEVERITY_RANK[rule["cap"]] for rule in remarks):
            total["notes"] += 1
            continue
        where = (finding.file, spot(finding), finding.category)
        if finding.line and where in wrong:
            total["duplicates"] += 1
            continue
        wrong.add(where)
        total["fp"] += 1
        total["severity_errors"] += bool(remarks)
        total["misanchored"] += any(_mentions(finding, rule) for rule in wants)
    total["fn"] += len(wants) - len(taken)
    # As in production: withheld findings or a FAIL verdict never read as clean.
    total["clean_passed"] = int(not wants and not total["fp"] and delivered.passed and not delivered.withheld)
    return total


def _ratio(part, whole):
    return round(part / whole, 3) if whole else None


def score_run(run, deliver=deliver_placed):
    """Score one run. Refuses runs made from another corpus or with missing cases."""
    if run["provenance"] not in ("hand_authored", "recorded"):
        raise ValueError("Unknown provenance")
    if run["provenance"] == "recorded" and not all(run.get(k) for k in ("model", "prompt_sha256", "date")):
        raise ValueError("A recorded run needs model, prompt_sha256 and date")
    if run["corpus"] != corpus_digest() or set(run["replies"]) != set(CASES):
        raise ValueError("The run does not cover this exact corpus")
    cases = {}
    for name, case in CASES.items():
        diff, reply = bundle(case), run["replies"][name]
        cases[name] = score_case(case, None if reply is None else deliver(reply, diff), diff)
    t = sum(cases.values(), Counter())
    return {"notice": NOTICE, "provenance": run["provenance"], "counts": dict(t), "cases": cases,
            "precision": _ratio(t["tp"], t["tp"] + t["fp"]), "recall": _ratio(t["tp"], t["tp"] + t["fn"]),
            "exact_anchoring": _ratio(t["exact"], t["tp"] + t["misanchored"]),
            "blocking_recall": _ratio(t["blockers_found"], t["blockers_wanted"]),
            "duplicate_rate": _ratio(t["duplicates"], t["candidates"]),
            "clean_pass_rate": _ratio(t["clean_passed"], t["clean_cases"]),
            "lost_rate": _ratio(t["lost"], t["cases"])}


def compare(left, right):
    """Return the case ids whose counts differ between two scores of the same corpus."""
    return [name for name in CASES if left["cases"][name] != right["cases"][name]]


def request(name):
    """The exact system and user prompt for one case, for a runner that may call the model."""
    from claude_review_gate.policy import context_from_github_event
    from claude_review_gate.prompts import build_system_prompt, build_user_prompt
    from review import CONTRACT

    repo = {"full_name": "owner/repo", "id": 1, "fork": False}
    pull = {"number": 1, "state": "open", "draft": False, "title": "", "body": "", "labels": [],
            "head": {"sha": HEAD, "repo": repo}, "base": {"sha": BASE, "repo": repo}}
    ctx = context_from_github_event("workflow_run", "owner/repo", {"pull_request": pull})
    return build_system_prompt() + CONTRACT, build_user_prompt(ctx, bundle(CASES[name]))
