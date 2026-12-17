"""Turn a schema-checked verdict into one native GitHub review.

Pure functions: no I/O, no provider or GitHub calls. Import only after the pinned
engine has been verified. The publisher rechecks everything returned by render().
"""

from collections import Counter, namedtuple
from dataclasses import replace
import hashlib
import re
from urllib.parse import quote

from claude_review_gate.diff import normalize_ws, validate_finding_against_diff
from claude_review_gate.models import REPO_RE
from claude_review_gate.sanitize import deduplicate_findings, redact_secrets, sanitize_markdown_text

MAX_INLINE = 10
MIN_QUOTE = 6
HARD_SENTENCE = 600

# finding.line == 0 means the quoted code is in this file's diff but has no unique changed line.
Item = namedtuple("Item", "finding key replacement related", defaults=(None,))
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


def place(findings, diff, offers=None, links=None):
    """Anchor each finding to a verified line, keep it unanchored, or withhold it."""
    files = {item.filename: item for item in diff.files}
    kept, withheld, loose, replacements, related = [], [], set(), {}, {}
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
        key = (finding.file, finding.line, finding.side, finding.title)
        offer = (offers or {}).get(key)
        evidence = (finding.evidence, finding.description, finding.recommendation)
        if ref := (links or {}).get(key + evidence):
            related[placed] = ref
        if line and offer is not None:
            replacements[placed] = exact_replacement(offer, placed, _lines(source, placed.side)[line])
    used, items = Counter(), []
    for finding in _collapse(kept):
        final = replace(finding, line=0) if finding in loose else finding
        items.append(Item(final, _key(final, files[final.file], used), replacements.get(finding), related.get(finding)))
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


def _detail(item):
    finding = item.finding
    detail = [prose(finding.description), f"**Fix:** {prose(finding.recommendation)}"]
    if item.related is not None:
        detail.append(item.related.markdown())
    return detail


def line_comment(item):
    finding = item.finding
    blocks = [f"**{_title(finding)}**"]
    blocks += _detail(item)
    if item.replacement is not None:
        blocks.append(f"```suggestion\n{item.replacement}\n```")
    return "\n\n".join(blocks)


def _location(finding, source, scope, merge_base, paths):
    line = f":{finding.line}" if finding.line else ""
    removed = " (removed)" if line and finding.side == "LEFT" else ""
    plain = code(finding.file + line + removed)
    if not line or not source or source.filename not in paths or not REPO_RE.fullmatch(scope.repo):
        return plain

    revision = scope.head
    path = source.filename
    if finding.side == "LEFT":
        if source.status not in ("modified", "removed", "renamed"):
            return plain
        revision = merge_base
        if source.status == "renamed":
            path = source.previous_filename
            if not path or paths[source.filename] != path:
                return plain
    elif finding.side != "RIGHT":
        return plain

    if (not re.fullmatch(r"[0-9a-f]{40}", revision or "") or finding.line not in _lines(source, finding.side)
            or any(part in ("", ".", "..") for part in path.split("/")) or "\\" in path
            or _INVISIBLE.search(path) or redact_secrets(path) != path):
        return plain
    # Markdown defaults to rendered view on GitHub, which cannot highlight a source line.
    plain_view = "?plain=1" if path.lower().endswith((".md", ".markdown")) else ""
    url = f"https://github.com/{scope.repo}/blob/{revision}/{quote(path)}{plain_view}#L{finding.line}"
    return f"[{code(path + line + removed)}]({url})"


def render(result, placement, diff, history, scope, *, merge_base, paths):
    """Expose only new actionable findings. Keep revision metadata in the envelope."""
    comments, loose, fallback = [], [], []
    sources = {item.filename: item for item in diff.files}
    for item in placement.items:
        f = item.finding
        if f.severity == "info" or item.key in history.keys:
            continue
        location = _location(f, sources.get(f.file), scope, merge_base, paths)
        text = f"**{_title(f)}** · {location}\n\n" + "\n\n".join(_detail(item))
        fallback.append(text)
        if not f.line or not history.known or len(comments) >= MAX_INLINE:
            loose.append(text)
            continue
        comments.append({"id": item.key, "path": f.file, "line": f.line,
                         "side": f.side, "body": line_comment(item)})
    return {"v": 1, "pr": scope.pr, "head": scope.head, "base": scope.base,
            "body": "\n\n".join(loose), "fallback": "\n\n".join(fallback), "comments": comments}
