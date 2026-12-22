"""Check 3: do public discussions or documents already describe this behaviour, or call it intended?

Advisories and commits are not the only public record. A fix is often discussed with a sentence such
as "this does not cover X", a draft pull request can write the behaviour down as a rule, and a
security document can say who is trusted. Each of these turns a report into a duplicate or a
"works as intended". This check reads those texts and matches them locally.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass

from predisclose.checks.fixes import SECURITY_TERMS, resolve_paths
from predisclose.checks.similarity import mentions_file, token
from predisclose.http import Http, NetworkError, RateLimited
from predisclose.models import LEVELS, CheckResult, Evidence, Finding, max_level, plural
from predisclose.sources import github, pulls
from predisclose.sources.pulls import Pull, Text
from predisclose.text import one_line

NAME = "public_discussion"

MAX_OPEN = 1500  # open pull requests listed (description and changed paths)
MAX_DEEP = 75  # of those, how many related ones are read in full, with comments and reviews
MAX_CLOSED = 400  # newest merged or closed pull requests listed the same way
MAX_PAST = 60  # merged or closed pull requests read in full
MAX_PATCHES = 30
COMMON = 0.15  # a keyword found in more than this share of the listed pull requests is ignored
MAX_DOCS = 15
EXCERPT = 260

INTENDED = re.compile(
    r"\bby design\b|(?<!as )(?<!change is )(?<!changes are )(?<!than )\bintended\b|"
    r"\bintentional(?:ly)?\b|\bon purpose\b|\bexpected behaviou?r\b|"
    r"\bout of scope\b|\bnot (?:considered )?a (?:security )?(?:vulnerability|bug|issue)\b|"
    r"\baccepted risk\b|\b(?:is|are|be|as|fully) trusted\b|\bno such restriction\b|"
    r"\b(?:no|without) (?:\w+[ -]){0,4}(?:gate|check|restriction|role|permission|sandbox|isolation)s?\b|"
    r"\ballow(?:s|ed|ing)?\b.{0,90}\b(?:when|if|unless|even|regardless|disabled)\b|"
    r"\b(?:SHALL|MUST)(?: NOT)?\b",
)
LIMITED = re.compile(
    r"\b(?:does|do|did|is|are|was)(?:n't| not) (?:yet |fully |currently )?(?:cover|prevent|protect|block|stop|handle|"
    r"check|validat|fix|address|restrict|enforc|sanitiz|escap|filter)\w*|"
    r"\bnot (?:yet )?(?:covered|handled|fixed|addressed|blocked|enforced|validated|protected|sanitized)\b|"
    r"\b(?:can|could|may|would) still\b|\bstill (?:possible|vulnerable|allows?|exploitable|accepts?|works?|open)\b|"
    r"\bbypass\w*|\bknown limitation\b|\bincomplete\b|\bfollow[- ]?up\b|\bremaining (?:gap|issue|risk|case)s?\b|"
    r"\bonly (?:fixes|covers|blocks|checks|protects|handles)\b|"
    r"\b(?:any|every) (?:\w+ ){0,3}(?:user|member)s? .{0,40}\bcan\b",
    re.IGNORECASE,
)
ADVISORY_ID = re.compile(r"\bGHSA(?:-[0-9a-z]{4}){3}\b|\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_CASE = re.compile(r"\b(?:SHALL|MUST)\b")
DOC_FILE = re.compile(r"\.(?:md|mdx|rst|adoc|txt)$", re.IGNORECASE)
DOC_TOPIC = re.compile(
    r"secur|permission|rbac|(?:^|[/_-])roles?|access|auth|threat|trust|sandbox|isolat|harden|spec|adr", re.IGNORECASE
)
COMMENT = re.compile(r"(?:^\s*(?:#|//|/\*|\*|--|<!--|;|\"\"\"|''')|\s(?://|#)\s)(.*)$")


def _cue(text: str) -> tuple[str, str] | None:
    """("intended" | "limit" | "security", matched words) for the most telling phrase in a passage."""
    for m in INTENDED.finditer(text):
        return "intended", m.group(0)
    m = re.search(INTENDED.pattern, text, re.IGNORECASE)
    if m and not _CASE.fullmatch(m.group(0).upper().split(" ")[0]):
        return "intended", m.group(0)
    m = LIMITED.search(text)
    if m:
        return "limit", m.group(0)
    m = SECURITY_TERMS.search(text)
    return ("security", m.group(0)) if m else None


_NOISE = re.compile(r"^[ \t]*[-*] \[[ xX]\].*$|<[a-zA-Z/][^<>]{0,300}>", re.MULTILINE)
MAX_TEXT = 200_000  # characters read of one document or comment


def _without(text: str, start: str, end: str) -> str:
    """Drop every start...end block in one pass (a regular expression is quadratic on hostile text)."""
    kept, at = [], 0
    while (opened := text.find(start, at)) >= 0 and (closed := text.find(end, opened)) >= 0:
        kept.append(text[at:opened])
        at = closed + len(end)
    return " ".join([*kept, text[at:]])


def passages(text: str) -> list[str]:
    """
    Sentences and list items. Code fences and quotes stay, since reviewers quote code. Checklists,
    HTML comments and folded sections (templates, bot output, copied release notes) are dropped.
    """
    out: list[str] = []
    text = _without(_without((text or "")[:MAX_TEXT], "<!--", "-->"), "<details>", "</details>")
    text = _NOISE.sub(" ", text)
    for block in re.split(r"\n\s*\n|\n(?=\s*(?:[-*+]|\d+\.|#{1,6}|\|)\s)", text or ""):
        flat = " ".join(block.split())
        out += [s for s in re.split(r"(?<=[.!?])\s+(?=[A-Z`\"'(\[])", flat) if len(s) > 12]
    return out


@dataclass
class Hints:
    files: list[str]
    functions: list[str]
    keywords: list[str]

    def places(self, text: str) -> list[str]:
        low = text.lower()
        return [posixpath.basename(f) for f in self.files if mentions_file(low, f)] + [
            f for f in self.functions if len(f.strip()) >= 3 and token(low, f.strip().lower())
        ]

    def words(self, text: str) -> list[str]:
        low = text.lower()
        return [k for k in self.keywords if len(k.strip()) >= 3 and token(low, k.strip().lower())]


@dataclass
class Hit:
    level: str
    kind: str
    words: list[str]
    cue: str
    excerpt: str


def _excerpt(passage: str, needle: str) -> str:
    flat = one_line(passage)
    if len(flat) <= EXCERPT:
        return flat
    at = max(flat.lower().find(needle.lower()), 0)
    start = max(0, min(at - EXCERPT // 2, len(flat) - EXCERPT))
    return ("..." if start else "") + flat[start : start + EXCERPT] + ("..." if start + EXCERPT < len(flat) else "")


def read_text(text: str, hints: Hints, *, here: bool) -> Hit | None:
    """
    The most telling passage of one text. `here` means the text is attached to the affected file
    (a review comment on it, a comment inside it), so the place does not have to be named again.
    """
    best: Hit | None = None
    parts = passages(text)
    for i, part in enumerate(parts):
        cue = _cue(part)
        if cue is None:
            continue
        around = " ".join(parts[max(0, i - 1) : i + 2])
        places, words = hints.places(around), hints.words(part)
        near = sorted(set(words) | set(hints.words(around)))
        kind, phrase = cue
        located = bool(places) or here
        if kind == "security":
            level = "medium" if words and (located or len(near) >= 2) else "info"
        elif (located and words) or (words and len(near) >= 2) or (places and not hints.keywords):
            level = "strong"
        elif places or words or (located and near):
            level = "medium"
        else:
            level = "info" if located else None
        if level is None:
            continue
        hit = Hit(level, kind, list(dict.fromkeys(places + near)), phrase, _excerpt(part, phrase))
        rank = (LEVELS.index(level), kind != "security", len(hit.words))
        if best is None or rank > (LEVELS.index(best.level), best.kind != "security", len(best.words)):
            best = hit
    return best


SAYS = {
    "intended": "may describe this as intended",
    "limit": "may already describe this gap",
    "security": "discusses security here",
}


def _evidence(source: str, ident: str, title: str, url: str, date: str | None, where: str, hit: Hit) -> Evidence:
    reasons = [f"{where} {SAYS[hit.kind]} ('{one_line(hit.cue)[:60]}')", f'"{hit.excerpt}"']
    if hit.words:
        reasons.insert(1, "matches: " + ", ".join(hit.words[:6]))
    return Evidence(source=source, id=ident, title=title, url=url, date=date, level=hit.level, reasons=reasons)


def _policy_doc(path: str) -> bool:
    return bool(DOC_FILE.search(path) and DOC_TOPIC.search(path))


def _related(pull: Pull, hints: Hints, affected: set[str]) -> bool:
    """Worth reading in full: it changes the affected file, or names the finding's words."""
    if affected & set(pull.paths):
        return True
    text = " ".join([pull.title, *pull.paths, *(t.body for t in pull.texts)])
    return bool(hints.places(text)) or len(hints.words(text)) >= min(2, len(hints.keywords) or 9)


def _order(e: Evidence, hints: Hints) -> tuple[int, bool, int, str]:
    """Level first, then whether the affected file is changed, how many hints it names, and date."""
    text = " ".join([e.title, *e.reasons])
    return LEVELS.index(e.level), "changes the affected file" in text, len(hints.words(text)), e.date or ""


def _pull_evidence(pull: Pull, texts: list[Text], hints: Hints, affected: set[str]) -> Evidence | None:
    touches = bool(affected & set(pull.paths))
    best: tuple[Hit, Text] | None = None
    title = Text("title", pull.title, pull.url)
    cue = _cue(pull.title)
    if touches and cue and cue[0] != "intended":  # e.g. "fix: prevent allowlist bypass"
        best = (Hit("medium", "security", hints.words(pull.title), cue[1], one_line(pull.title)), title)
    for t in texts:
        named = ADVISORY_ID.search(t.body) if touches and t.kind != "added line" else None
        if named and best is None:  # it changes the affected file and names a published advisory
            best = (Hit("medium", "security", hints.words(t.body), named.group(0), _excerpt(t.body, named.group(0))), t)
        here = t.path in affected if t.path else touches
        hit = read_text(t.body, hints, here=here)
        if hit and (best is None or LEVELS.index(hit.level) > LEVELS.index(best[0].level)):
            best = (hit, t)
    if touches and (best is None or best[0].level == "info"):
        # A quiet fix: it changes the affected file and names the finding's words, but nothing in
        # it says "security". Only the reader can tell whether it is the same problem.
        for t in [title, *texts]:
            words = hints.words(t.body) + [f for f in hints.functions if f in hints.places(t.body)]
            if words:
                return Evidence(
                    source="github", id=f"#{pull.number}", title=pull.title, url=t.url or pull.url,
                    date=pull.date or None, level="medium",
                    reasons=[
                        f"{pull.label()}, changes the affected file",
                        f"its {t.kind} names: {', '.join(words[:6])}",
                    ],
                )  # fmt: skip
    if best is None:
        return None
    hit, text = best
    where = {"added line": f"text it adds to {posixpath.basename(text.path or '')}"}.get(text.kind, f"a {text.kind}")
    ev = _evidence("github", f"#{pull.number}", pull.title, text.url or pull.url, pull.date or None, where, hit)
    ev.reasons.insert(0, pull.label() + (", changes the affected file" if touches else ""))
    return ev


def _distinctive(keywords: list[str], listed: list[Pull]) -> list[str]:
    """Keywords that do not appear in a large part of all pull requests (product and vendor names do)."""
    if len(listed) < 30:
        return keywords
    texts = [" ".join([p.title, *(t.body for t in p.texts)]).lower() for p in listed]
    limit = max(5, COMMON * len(texts))
    return [k for k in keywords if sum(token(t, k.strip().lower()) for t in texts) <= limit]


def _read_pulls(
    http: Http, repo: str, hints: Hints, affected: set[str], notes: list[str]
) -> tuple[list[Evidence], list[str]]:
    """List open and recent closed pull requests, pick the related ones here, and read those in full."""
    listed, total = pulls.index(http, repo, "OPEN", MAX_OPEN)
    if total > MAX_OPEN:
        notes.append(f"Listed the {len(listed)} newest of {total} open pull requests.")
    closed, _ = pulls.index(http, repo, "MERGED, CLOSED", MAX_CLOSED)
    kept = _distinctive(hints.keywords, [*listed, *closed])
    if kept != hints.keywords:
        common = ", ".join(k for k in hints.keywords if k not in kept)
        notes.append(f"Too common in this project to tell anything apart, so not used: {common}")
        hints.keywords[:] = kept

    def pick(candidates: list[Pull], linked: list[int], limit: int, what: str) -> list[Pull]:
        """The affected file first, then what GitHub links to its commits, then matching words."""
        related = [p for p in candidates if _related(p, hints, affected)]
        numbers = [p.number for p in related if affected & set(p.paths)]
        for n in [*linked, *(p.number for p in related)]:
            if n not in numbers:
                numbers.append(n)
        if len(numbers) > limit:
            notes.append(f"Read {limit} of {len(numbers)} related {what} pull requests in full.")
        return list(pulls.pulls_by_number(http, repo, numbers[:limit]))

    evidence: list[Evidence] = []
    opened = pick(listed, [], MAX_DEEP, "open")
    patches = 0
    for pull in opened:
        texts = list(pull.texts)
        spec = {p for p in pull.paths if _policy_doc(p)} | (affected & set(pull.paths))
        if spec and patches < MAX_PATCHES:
            patches += 1
            texts += pulls.added_lines(http, repo, pull, spec)
        ev = _pull_evidence(pull, texts, hints, affected)
        if ev:
            evidence.append(ev)
    now_open = {p.number for p in listed}
    linked = [n for n in pulls.numbers_for_paths(http, repo, sorted(affected)) if n not in now_open]
    past = pick(closed, linked, MAX_PAST, "merged or closed")
    evidence += [ev for pull in past if (ev := _pull_evidence(pull, pull.texts, hints, affected))]
    return evidence, [
        f"{len(opened)} related of {plural(len(listed), 'open pull request')}",
        plural(len(past), "merged or closed pull request"),
    ]


def _documents(http: Http, repo: str, hints: Hints, own: bool) -> tuple[list[Evidence], int, str | None]:
    listing = github.tree_paths(http, repo, "HEAD")
    if listing is None:
        return [], 0, f"Could not list the files of {repo}."
    docs = [p for p in listing[0] if _policy_doc(p) or (not own and DOC_FILE.search(p))]
    # Prefer documents about security and permissions, then short paths (top-level documents).
    docs.sort(key=lambda p: (not re.search(r"secur|threat|trust|permission|rbac", p, re.I), p.count("/"), p))
    words = [w.lower() for w in hints.keywords]
    if not own and len(docs) > MAX_DOCS:
        docs.sort(key=lambda p: not (DOC_TOPIC.search(p) or any(w in p.lower() for w in words)))
    evidence, read = [], 0
    for path in docs[:MAX_DOCS]:
        text = github.raw_file(http, repo, path)
        if text is None:
            continue
        read += 1
        hit = read_text(text, hints, here=False)
        if hit and hit.kind != "security":
            url = f"https://github.com/{repo}/blob/HEAD/{path}"
            evidence.append(_evidence("docs", posixpath.basename(path), path, url, None, "a document", hit))
    note = None
    if len(docs) > read:
        note = f"{repo}: read {read} of {len(docs)} documents about security, access or specs."
    return evidence, read, note


def _code_comments(http: Http, repo: str, paths: list[str], hints: Hints) -> tuple[list[Evidence], int]:
    evidence, read = [], 0
    for path in paths[:10]:
        text = github.raw_file(http, repo, path)
        if text is None:
            continue
        read += 1
        block: list[str] = []
        blocks: list[tuple[int, str]] = []
        for number, line in enumerate([*text.splitlines(), ""], 1):
            m = COMMENT.search(line[:2000])
            if m:
                block.append(m.group(1))
            elif block:
                blocks.append((number - len(block), " ".join(block)))
                block = []
        for number, comment in blocks:
            hit = read_text(comment, hints, here=True)
            if hit and hit.kind != "security" and hit.words and hit.level != "info":
                url = f"https://github.com/{repo}/blob/HEAD/{path}#L{number}"
                ident = f"{posixpath.basename(path)}:{number}"
                evidence.append(_evidence("code", ident, path, url, None, "a code comment", hit))
    return evidence, read


def check(http: Http, finding: Finding, docs_repo: str | None = None) -> CheckResult:
    if http.dry_run:
        return CheckResult(NAME, "skipped", "none", "Dry run: nothing was sent.")
    if not finding.repo:
        return CheckResult(NAME, "skipped", "none", "Need a repository (--repo, or a package we can map to one).")
    if not (finding.files or finding.functions or finding.keywords):
        return CheckResult(NAME, "skipped", "none", "Need --file, --function or --keyword to know what to look for.")

    repo, notes = finding.repo, []
    affected: list[str] = []
    for typed in finding.files:
        paths, path_notes = resolve_paths(http, repo, ["HEAD"], typed)
        affected += [p for p in paths if p not in affected]
        notes += path_notes
    own_names = {*repo.lower().split("/"), (finding.package or "").lower()}
    keywords = [k for k in finding.keywords if k.strip().lower() not in own_names]
    if len(keywords) < len(finding.keywords):
        notes.append("The project's own name is not used as a keyword: it matches almost everything.")
    hints = Hints([*finding.files, *affected], finding.functions, keywords)
    if not keywords:
        notes.append("Add --keyword (feature, role or option names; matched locally) to find more.")

    evidence: list[Evidence] = []
    read: list[str] = []
    unread = ""
    if http.token:
        try:
            found, lines = _read_pulls(http, repo, hints, set(affected), notes)
            evidence += found
            read += lines
        except (RateLimited, NetworkError) as exc:
            unread = f"Pull request discussions were not fully read: {exc}"
    else:
        opened = pulls.open_pull_bodies(http, repo)
        for pull in opened:
            ev = _pull_evidence(pull, pull.texts, hints, set(affected))
            if ev:
                evidence.append(ev)
        read.append(f"the descriptions of {plural(len(opened), 'open pull request')}")
        notes.append("Set GITHUB_TOKEN to also read comments, reviews and earlier pull requests.")

    for target, own in ((repo, True), (docs_repo, False)):
        if not target:
            continue
        found, count, note = _documents(http, target, hints, own)
        evidence += found
        read.append(plural(count, "document") + ("" if own else f" in {target}"))
        if note:
            notes.append(note)
    found, count = _code_comments(http, repo, affected, hints)
    evidence += found
    if count:
        read.append(plural(count, "source file"))

    notes.append("Open every match and read it in context: the wording is matched, not understood.")
    coverage = "Read " + ", ".join(read) + "."
    if unread:
        coverage = f"{unread} {coverage}"
    if not evidence and unread:  # an unread discussion is not an absence of discussion
        return CheckResult(NAME, "error", "none", f"{coverage} Run it again; answers so far are cached.", notes=notes)
    if not evidence:
        return CheckResult(NAME, "none", "none", f"{coverage} No passage matches your hints.", notes=notes)
    evidence.sort(key=lambda e: _order(e, hints), reverse=True)
    strong = sum(e.level == "strong" for e in evidence)
    medium = sum(e.level == "medium" for e in evidence)
    summary = (
        f"{coverage} {strong} strong and {plural(medium, 'medium match', 'medium matches')}: "
        "read them before reporting."
    )
    return CheckResult(NAME, "found", max_level([e.level for e in evidence]), summary, evidence, notes)
