"""Turn a schema-checked verdict into one native GitHub review.

Pure functions: no I/O, no provider or GitHub calls. Import only after the pinned
engine has been verified. The publisher rechecks everything returned by render().
"""

from collections import Counter, namedtuple
from dataclasses import replace
import hashlib
import re
import urllib.parse

from claude_review_gate.diff import normalize_ws, validate_finding_against_diff
from claude_review_gate.models import BLOCKING_SEVERITIES
from claude_review_gate.sanitize import deduplicate_findings, redact_secrets, sanitize_markdown_text

MAX_INLINE = 10
MIN_QUOTE = 6
HARD_SENTENCE = 600
GROUPS = (("Blocking", ("critical", "high")), ("Should fix", ("medium", "low")), ("Notes", ("info",)))

# finding.line == 0 means the quoted code is in this file's diff but has no unique changed line.
Item = namedtuple("Item", "finding key replacement")
Placement = namedtuple("Placement", "items withheld")
# head: last head this bot reviewed. Its line comments that are still attached to a line, as
# keys {finding key: comment id} and spots {(path, side, line): comment id}. known is False when
# they could not be read: new line comments might then repeat old ones, so none are sent.
History = namedtuple("History", "head keys spots known")
Scope = namedtuple("Scope", "repo pr head base ci_name ci_run model inputs outputs context_files")

# Control, soft hyphen, zero-width, line separator and bidi ranges, as code points on purpose.
_HIDDEN = ((0x00, 0x08), (0x0B, 0x0C), (0x0E, 0x1F), (0x7F, 0x9F), (0xAD, 0xAD),
           (0x200B, 0x200F), (0x2028, 0x202E), (0x2060, 0x206F), (0xFEFF, 0xFEFF))
_INVISIBLE = re.compile("[" + "".join(f"{chr(a)}-{chr(b)}" for a, b in _HIDDEN) + "]")
_GAP = chr(0x200B)  # Zero-width space: breaks a mention, link or reference without changing how it reads.
_URL = re.compile(r"(?i)(?:[a-z][a-z0-9+.-]*://|www\.)[^\s`]+")
_SENTENCE = re.compile(r"(?<=[.!?])([\"')]*)\s+(?=[\"'(`]*[A-Z0-9`])")
_ABBREVIATION = re.compile(r"(?i)\b(?:e\.g|i\.e|etc|vs|cf|approx|no)\.$")
_TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|__tests__|specs?)/|(?:^|/)test_[^/]*$|[._-](?:test|spec)\.[^/]+$")


def specific(quote, text):
    """A quote grounds a line only if it is the whole line or long enough to mean something."""
    text = normalize_ws(text)
    return bool(quote) and quote in text and (quote == text or len(quote) >= MIN_QUOTE)


def _lines(source, side):
    return dict(source.old_line_texts if side == "LEFT" else source.new_line_texts)


def _locate(finding, diff, source):
    """Return the verified line, 0 for a quote without a unique line, or None if unverified."""
    lines = _lines(source, finding.side)
    evidence = normalize_ws(finding.evidence)
    if validate_finding_against_diff(finding, diff)[0]:
        if len(evidence) >= MIN_QUOTE or specific(evidence, lines[finding.line]):
            return finding.line
    quotes = [normalize_ws(row) for row in finding.evidence.splitlines() if row.strip()]
    rows = [(row[0], row[1:]) for row in source.patch.splitlines() if row[:1] in ("+", "-", " ")]
    if not all(any(specific(quote, text) for _, text in rows) for quote in quotes):
        return None
    # Correct a wrong number only if the quote has one home on this side, context lines included.
    other = "+" if finding.side == "LEFT" else "-"
    homes = sum(sign != other and specific(quotes[0], text) for sign, text in rows)
    hits = [number for number, text in lines.items() if specific(quotes[0], text)]
    return hits[0] if homes == 1 and hits else 0


def _collapse(findings):
    """Engine dedup, then drop overlapping quotes of one line. Most severe first."""
    kept = []
    for finding in deduplicate_findings(findings)[0]:
        quote = normalize_ws(finding.evidence)
        where = (finding.file, finding.side, finding.line, finding.category)
        if not any(where == (other.file, other.side, other.line, other.category)
                   and (quote in normalize_ws(other.evidence) or normalize_ws(other.evidence) in quote)
                   for other in kept):
            kept.append(finding)
    return kept


def _key(finding, source, used):
    """Stable across pushes: ignores the title, the line number and the length of the quote."""
    lines = _lines(source, finding.side)
    text = normalize_ws(lines.get(finding.line, finding.evidence))
    twins = [number for number in sorted(lines) if normalize_ws(lines[number]) == text]
    ordinal = twins.index(finding.line) if finding.line in twins else 0
    parts = [finding.file, finding.side, finding.category, text, str(ordinal)]
    base = "\0".join(parts)
    used[base] += 1
    if used[base] > 1:
        base += f"\0#{used[base]}"
    return hashlib.sha256(base.encode()).hexdigest()[:16]


def _shape(text):
    """Net brackets, quote parity and indentation. A one-line swap must not change these."""
    return ([text.count(a) - text.count(b) for a, b in ("()", "[]", "{}")],
            text.count('"') % 2, text.count("'") % 2, text[:len(text) - len(text.lstrip())])


def exact_replacement(offer, finding, text):
    """Return a one-line replacement only when it provably swaps the anchored line."""
    if not isinstance(offer, dict) or set(offer) != {"original", "replacement"}:
        return None
    old, new = offer["original"], offer["replacement"]
    if not isinstance(new, str) or old != text or new == old or not new.strip() or len(new) > 200:
        return None
    # One click must never edit the reviewer, its workflows or other privileged config.
    if finding.side != "RIGHT" or finding.file.startswith(".github/"):
        return None
    if _INVISIBLE.search(new) or any(bad in new for bad in ("\n", "\r", "```", "<!--")):
        return None
    if _shape(new) != _shape(old) or redact_secrets(new) != new:
        return None
    return new


def place(findings, diff, offers=None):
    """Anchor each finding to a verified line, keep it unanchored, or withhold it."""
    files = {item.filename: item for item in diff.files}
    kept, withheld, loose, replacements = [], [], set(), {}
    for finding in findings:
        source = files.get(finding.file)
        line = _locate(finding, diff, source) if source else None
        if line is None:
            withheld.append(finding)
            continue
        # Deduplicate unanchored findings by the line they cited, then drop that line.
        placed = replace(finding, line=line or finding.line)
        kept.append(placed)
        if not line:
            loose.add(placed)
        offer = (offers or {}).get((finding.file, finding.line, finding.side, finding.title))
        if line and offer is not None:
            replacements[placed] = exact_replacement(offer, placed, _lines(source, placed.side)[line])
    used, items = Counter(), []
    for finding in _collapse(kept):
        final = replace(finding, line=0) if finding in loose else finding
        items.append(Item(final, _key(final, files[final.file], used), replacements.get(finding)))
    return Placement(items, withheld)


def whole_sentences(text, limit):
    """Keep complete sentences up to the limit, and always the first one."""
    if len(text) <= limit:
        return text
    cuts = [m.end(1) for m in _SENTENCE.finditer(text)
            if text[:m.start()].count("`") % 2 == 0 and not _ABBREVIATION.search(text[:m.start()])]
    fitting = [cut for cut in cuts if cut <= limit]
    kept = text[:fitting[-1]] if fitting else text[:cuts[0]] if cuts else text
    if len(kept) > HARD_SENTENCE:
        kept = kept[:HARD_SENTENCE].rsplit(" ", 1)[0].rstrip(" ,;:") + " …"
    return kept


def code(text):
    """Inline code. GitHub does not decode entities, mentions or links inside it."""
    cleaned = redact_secrets(_INVISIBLE.sub("", text)).replace("`", "'").replace("<!--", "<! --")
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return f"`{cleaned}`" if cleaned else ""


def _plain(text):
    # Break links, entities and mentions first: the engine sanitizer alone misses nested
    # links and "-@name", and it rewrites code such as handlers[name](event).
    body = _URL.sub("(link removed)", text).replace("&", "&amp;").replace("](", f"]{_GAP}(")
    body = re.sub(r"@(?=\w)", "@" + _GAP, body)
    body = sanitize_markdown_text(body, max_chars=8000, single_line=True)
    body = re.sub(r"([\\*_~|\[\]])", r"\\\1", body)
    body = re.sub(r"#(?=\d)|(?<=\bGH)-(?=\d)", lambda m: m.group() + _GAP, body)
    pad = [" " if text[:1].isspace() else "", " " if text[-1:].isspace() else ""]
    return pad[0] + body + pad[1] if body else text[:1] if text.isspace() else ""


def prose(text, limit=320):
    """Model text as one readable Markdown paragraph that cannot link, ping or restructure."""
    text = re.sub(r"\s+", " ", redact_secrets(_INVISIBLE.sub("", re.sub(r"\s+", " ", text)))).strip()
    parts = whole_sentences(text, limit).split("`")
    if len(parts) % 2 == 0:
        parts = ["'".join(parts)]
    joined = "".join(code(part) if index % 2 else _plain(part) for index, part in enumerate(parts)).strip()
    joined = re.sub(r"^([#+=-])", r"\\\1", joined)
    return re.sub(r"^(\d+)([.)])", r"\1\\\2", joined)


def _title(finding):
    return prose(finding.title).rstrip(".")


def _where(finding, scope):
    if finding.side == "LEFT" and finding.line:
        # Old line numbers belong to the merge base, so a base-tip link could be wrong.
        return f"{code(finding.file)} (removed line {finding.line})"
    if not finding.line:
        return code(finding.file)
    path = urllib.parse.quote(finding.file)
    return (f"[{code(f'{finding.file}:{finding.line}')}]"
            f"(https://github.com/{scope.repo}/blob/{scope.head}/{path}#L{finding.line})")


def _detail(finding):
    return [prose(finding.description), f"**Fix:** {prose(finding.recommendation)}"]


def _group(finding):
    return next(name for name, severities in GROUPS if finding.severity in severities)


def line_comment(item):
    finding = item.finding
    blocks = [f"**{_group(finding)} ({finding.severity} {finding.category}): {_title(finding)}**"]
    blocks += _detail(finding)
    if item.replacement is not None:
        blocks.append(f"```suggestion\n{item.replacement}\n```")
    return "\n\n".join(blocks)


def _count(number, noun):
    return f"{number} {noun}" + ("" if number == 1 else "s")


def headline(result, placement):
    blocking = sum(item.finding.severity in BLOCKING_SEVERITIES for item in placement.items)
    if blocking:
        return "🔴 " + _count(blocking, "blocking finding")
    if any(f.severity in BLOCKING_SEVERITIES for f in placement.withheld):
        return "⚪ Incomplete: a possible blocker could not be verified"
    if result.verdict != "PASS":
        return "⚪ Inconclusive: the reviewer did not pass this, but named no verified blocker"
    fixes = sum(_group(item.finding) == "Should fix" for item in placement.items)
    if fixes:
        return "🟡 " + _count(fixes, "non-blocking finding")
    if placement.withheld:
        return "⚪ Incomplete: some findings could not be verified"
    return "🟢 No blockers, notes only" if placement.items else "🟢 No issues found"


def _earlier(items, history):
    """Reserve exact matches first so two defects on one line retain distinct threads."""
    found = {item.key: history.keys[item.key] for item in items
             if item.finding.line and item.key in history.keys}
    for item in items:
        spot = (item.finding.file, item.finding.side, item.finding.line)
        comment = history.spots.get(spot)
        if item.key not in found and comment and comment not in found.values():
            found[item.key] = comment
    return found


def _scope_lines(scope, diff, history, earlier):
    tests = sum(bool(_TEST_PATH.search(item.filename)) for item in diff.files)
    changed = f"{_count(len(diff.files), 'file')} (+{diff.total_additions}/-{diff.total_deletions})"
    tested = f"{_count(tests, 'test file')} changed" if tests else "no test files changed"
    context = f" and nearby unchanged code from {_count(scope.context_files, 'file')}" if scope.context_files else ""
    lines = [f"- **Head:** [`{scope.head}`](https://github.com/{scope.repo}/commit/{scope.head})",
             f"- **Reviewed:** the full diff, {changed}{context}; {tested}. No code was run.",
             f"- **CI:** [{scope.ci_name}](https://github.com/{scope.repo}/actions/runs/{scope.ci_run}) "
             "passed on this head. Other checks were not read."]
    if history.head:
        gone = len((set(history.keys.values()) | set(history.spots.values())) - set(earlier.values()))
        note = f"; {_count(gone, 'earlier line comment')} unmatched in this review" if gone else ""
        lines.append(f"- **Follows:** the review of `{history.head[:7]}`{note}.")
    return lines


def render(result, placement, diff, history, scope):
    """Return the review body, its line comments, and a body that stands alone without them."""
    earlier = _earlier(placement.items, history)
    actionable = [i for i in placement.items if i.finding.line and i.finding.severity != "info"]
    inline = [i for i in actionable if i.key not in earlier][:MAX_INLINE] if history.known else []
    inline_keys = {i.key for i in inline}

    def body(attached):
        lines = [f"## ApprovaBot: {headline(result, placement)}"]
        if not placement.withheld:  # The summary could repeat a claim that was just withheld.
            lines.append(prose(result.summary, 400))
        lines.append("\n".join(_scope_lines(scope, diff, history, earlier)))
        for name, _ in GROUPS:
            rows = []
            for item in (i for i in placement.items if _group(i.finding) == name):
                row = f"- **{_title(item.finding)}** · {_where(item.finding, scope)}"
                if item.key in earlier:
                    row += (f" · [earlier comment](https://github.com/{scope.repo}/pull/{scope.pr}"
                            f"#discussion_r{earlier[item.key]})")
                # The earlier comment may describe another defect on that line, so keep the detail.
                if not (attached and item.key in inline_keys):
                    detail = _detail(item.finding)
                    row += "\n  " + " ".join(detail[:1] if name == "Notes" else detail)
                rows.append(row)
            if rows:
                lines.append(f"### {name}\n" + "\n".join(rows))
        if placement.withheld:
            lines.append(f"{_count(len(placement.withheld), 'reported finding')} withheld: "
                         "the quoted code is not in this diff.")
        if not history.known:
            lines.append("Earlier line comments could not be read, so every finding is listed here instead.")
        lines.append(f"<sub>Advisory from {scope.model} ({scope.inputs} tokens in, {scope.outputs} out). "
                     "It cannot approve or merge; human review rules still apply.</sub>")
        return "\n\n".join(lines) + "\n"

    return {"v": 1, "pr": scope.pr, "head": scope.head, "base": scope.base,
            "body": body(True), "fallback": body(False),
            "comments": [{"id": i.key, "path": i.finding.file, "line": i.finding.line,
                          "side": i.finding.side, "body": line_comment(i)} for i in inline]}
