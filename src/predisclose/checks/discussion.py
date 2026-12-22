"""Check 3: do public discussions or documents already describe this behaviour, or call it intended?

Advisories and commits are not the only public record. A fix is often discussed with a sentence such
as "this does not cover X", a draft pull request can write the behaviour down as a rule, and a
security document can say who is trusted. Each of these turns a report into a duplicate or a
"works as intended". This check reads those texts and matches them locally.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import quote

from predisclose.checks.fixes import SECURITY_TERMS, resolve_paths
from predisclose.checks.similarity import mentions_file, token
from predisclose.http import Http, NetworkError, RateLimited
from predisclose.models import LEVELS, CheckResult, Evidence, Finding, max_level, plural
from predisclose.sources import github, pulls
from predisclose.sources.pulls import Pull, Text
from predisclose.text import one_line

NAME = "public_discussion"

MAX_OPEN = 1500  # open pull requests listed (description and changed paths)
MAX_CLOSED = 400  # newest merged or closed pull requests listed the same way
MAX_DEEP = 75  # related open pull requests read in full, with comments and reviews
MAX_PAST = 60  # related merged or closed ones read in full
MAX_PATCHES = 40  # pull requests whose added lines are read
MAX_DOCS, MAX_OTHER_DOCS = 15, 40  # documents read in the repository / in --docs-repo
MAX_FILES = 10  # affected files whose comments are read
MAX_LOOSE = 20  # "info" matches kept
MAX_TEXT, MAX_LINE = 200_000, 2_000  # characters read of one text / of one source line
COMMON, COMMON_MIN = 0.15, 30  # keywords in more than this share of at least so many pull requests are ignored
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
_INTENDED_ANY_CASE = re.compile(INTENDED.pattern, re.IGNORECASE)
# Phrases that describe what code does, not what its authors want. A sentence that also admits a gap
# ("there is no permission check, so a guest can still ...") is about the gap.
_DESCRIPTIVE = re.compile(r"(?:no|without)\b|allow", re.IGNORECASE)
_ON_PURPOSE = re.compile(r"by design|intend|intentional|on purpose|expected", re.IGNORECASE)
_NEGATED = re.compile(r"(?:\bnot|n't|\bnever) (?:an? |the |really |actually |being )?$", re.IGNORECASE)
DOC_FILE = re.compile(r"\.(?:md|mdx|rst|adoc|txt)$", re.IGNORECASE)
DOC_TOPIC = re.compile(
    r"secur|permission|rbac|(?:^|[/_-])roles?|access|auth|threat|trust|sandbox|isolat|harden|spec|adr", re.IGNORECASE
)
DOC_FIRST = re.compile(r"secur|threat|trust|permission|rbac", re.IGNORECASE)
COMMENT = re.compile(r"(?:^\s*(?:#|//|/\*|\*|--|<!--|;|\"\"\"|''')|\s(?://|#)\s)(.*)$")


def _cue(text: str) -> tuple[str, str] | None:
    """("intended" | "limit" | "security", matched words) for the most telling phrase in a passage."""
    gap = LIMITED.search(text)
    described = False
    for m in _INTENDED_ANY_CASE.finditer(text):
        words = m.group(0)
        if words[:4].lower() in ("shal", "must") and not words[:4].isupper():
            continue  # "must" is an ordinary word; MUST and SHALL are requirement language
        if _NEGATED.search(text[max(0, m.start() - 24) : m.start()]):
            return "limit", f"not {words}"  # "this is not intended": a known problem, not a feature
        if gap and _DESCRIPTIVE.match(words) and not _ON_PURPOSE.search(words):
            described = True  # a later "by design" in the same sentence still wins
            continue
        return "intended", words
    if gap or described:
        return "limit", gap.group(0) if gap else ""
    m = SECURITY_TERMS.search(text)
    return ("security", m.group(0)) if m else None


_NOISE = re.compile(r"^[ \t]*[-*] \[[ xX]\].*$|<[a-zA-Z/][^<>]{0,300}>", re.MULTILINE)


_EMPHASIS = re.compile(r"(?<!\w)_{1,2}([^_\s][^_]{0,80})_{1,2}(?!\w)")


def _without(text: str, start: str, end: str) -> str:
    """Drop every start...end block in one pass (a regular expression is quadratic on hostile text)."""
    kept, at = [], 0
    while (opened := text.find(start, at)) >= 0 and (closed := text.find(end, opened)) >= 0:
        kept.append(text[at:opened])
        at = closed + len(end)
    return " ".join([*kept, text[at:]])


def passages(text: str, *, document: bool = False) -> list[str]:
    """
    Sentences and list items. Code fences and quotes stay, since reviewers quote code. Checklists and
    HTML comments are dropped, and in discussions also folded sections (bot output, copied release
    notes); in a document those are part of the text.
    """
    out: list[str] = []
    text = _without(text[:MAX_TEXT], "<!--", "-->")
    if not document:
        text = _without(text, "<details>", "</details>")
    text = _NOISE.sub(" ", text)
    for block in re.split(r"\n\s*\n|\n(?=\s*(?:[-*+]|\d+\.|#{1,6}|\|)\s)", text):
        flat = _EMPHASIS.sub(r"\1", " ".join(block.split()).replace("\u2019", "'").replace("*", ""))
        out += [s for s in re.split(r"(?<=[.!?])\s+(?=[A-Z`\"'(\[])", flat) if len(s) > 12]
    return out


@dataclass
class Hints:
    files: list[str]
    functions: list[str]
    keywords: list[str]

    def __post_init__(self) -> None:
        self.functions = _unique(self.functions)
        self.keywords = _unique(self.keywords)

    def files_in(self, text: str) -> list[str]:
        low = text.lower()
        return _unique(posixpath.basename(f) for f in self.files if mentions_file(low, f))

    def words(self, text: str) -> list[str]:
        """Keywords and function names in the text."""
        low = text.lower()
        called = {f for f in self.functions if _called(low, f.lower())}
        return [w for w in _unique([*self.keywords, *self.functions]) if token(low, w.lower()) or w in called]

    def names(self, text: str) -> list[str]:
        return [*self.files_in(text), *self.words(text)]


def _called(text: str, function: str) -> bool:
    """
    `self.name` and `module.name` are the function too, which `token` leaves out for file names. A short
    name must look like a call: "poetry.lock" is a file, not lock().
    """
    end = r"(?![A-Za-z0-9_])" if len(function) >= 6 else r"\s*\("
    return re.search(rf"(?<=\.){re.escape(function)}{end}", text) is not None


def _too_short(word: str) -> bool:
    """Under three letters means little in English; two syllables or characters are a word elsewhere."""
    word = word.strip()
    return len(word) < (3 if word.isascii() else 2)


def _unique(values: Iterable[str]) -> list[str]:
    """Trimmed, without repeats that differ only in case, and without words too short to mean much."""
    seen: dict[str, str] = {}
    for v in values:
        if not _too_short(v):
            seen.setdefault(v.strip().lower(), v.strip())
    return list(seen.values())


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


def read_text(text: str, hints: Hints, *, here: bool, document: bool = False) -> Hit | None:
    """
    The most telling passage of one text. `here` means the text is attached to the affected file
    (a review comment on it, a comment inside it), which counts as naming the place.

    strong: a telling phrase, a hint in the same passage, and a second hint in it or next to it
    medium: a telling phrase and one hint; or security words, a hint, and a second hint. The place
            alone is enough only when the user gave no keyword or function to look for.
    info:   a telling phrase or security words with less than that
    """
    best: Hit | None = None
    best_rank: tuple[int, bool, int] = (-1, False, 0)
    place_only = not (hints.keywords or hints.functions)
    parts = passages(text, document=document)
    for i, part in enumerate(parts):
        cue = _cue(part)
        if cue is None:
            continue
        kind, phrase = cue
        inside = hints.names(part)
        context = " ".join(parts[max(0, i - 1) : i + 2])
        near = hints.names(context)
        # File names count once: they all say "this is the place", as `here` does.
        count = len(hints.words(context)) + (here or bool(hints.files_in(context)))
        if kind == "security":
            level = "medium" if inside and count >= 2 else "info"
        elif inside and count >= 2:
            level = "strong"
        elif inside or (here and (near or place_only)):
            level = "medium"
        else:
            level = "info"
        if level == "info" and not near and not here:
            continue
        rank = (LEVELS.index(level), kind != "security", len(near))
        if rank > best_rank:
            best, best_rank = Hit(level, kind, near, phrase, _excerpt(part, phrase)), rank
    return best


NO_MATCH = "None of them names your hints together with a telling phrase."
SAYS = {
    "intended": "may describe this as intended",
    "limit": "may already describe this gap",
    "security": "discusses security here",
}


def _reasons(where: str, hit: Hit) -> list[str]:
    reasons = [f"{where} {SAYS[hit.kind]} ('{one_line(hit.cue)[:60]}')", f'"{hit.excerpt}"']
    if hit.words:
        reasons.insert(1, "matches: " + ", ".join(hit.words[:6]))
    return reasons


def _policy_doc(path: str) -> bool:
    return bool(DOC_FILE.search(path) and DOC_TOPIC.search(path))


def _related(pull: Pull, hints: Hints, affected: set[str]) -> bool:
    """
    Worth reading in full: it changes the affected file or names it, or it names two of the hints
    (one, if there is only one). Everything else is judged by its description alone.
    """
    if affected & set(pull.paths):
        return True
    text = " ".join([pull.title, *pull.paths, *(t.body for t in pull.texts)])
    needed = min(2, len(hints.keywords) + len(hints.functions))
    return bool(hints.files_in(text)) or (needed > 0 and len(hints.words(text)) >= needed)


def _order(e: Evidence, hints: Hints) -> tuple[int, bool, bool, int, str]:
    """Level, a telling phrase, whether the affected file is changed, how many hints it names, and date."""
    text = " ".join([e.title, *e.reasons])
    return LEVELS.index(e.level), NAMED_ONLY not in text, CHANGES in text, len(hints.words(text)), e.date or ""


CHANGES = "changes the affected file"
NAMED_ONLY = "without a telling phrase near them"


def _pull_evidence(pull: Pull, texts: list[Text], hints: Hints, affected: set[str]) -> Evidence | None:
    touches = bool(affected & set(pull.paths))
    title = Text("title", pull.title, pull.url)
    best: tuple[Hit, Text] | None = None

    def offer(hit: Hit | None, text: Text) -> None:
        nonlocal best
        if hit and (best is None or LEVELS.index(hit.level) > LEVELS.index(best[0].level)):
            best = (hit, text)

    for t in [title, *texts]:
        offer(read_text(t.body, hints, here=t.path in affected if t.path else touches), t)
    if touches:
        cue = _cue(pull.title)
        if cue and cue[0] != "intended":  # e.g. "fix: prevent allowlist bypass"
            offer(Hit("medium", "security", hints.names(pull.title), cue[1], _excerpt(pull.title, cue[1])), title)
        for t in texts:
            named = ADVISORY_ID.search(t.body) if t.kind != "added line" else None
            if named:  # it changes the affected file and names a published advisory
                offer(Hit("medium", "security", hints.names(t.body), named[0], _excerpt(t.body, named[0])), t)
        if best is None or best[0].level == "info":
            # A quiet fix: it changes the affected file and names the finding's words, but nothing in
            # it says "security". Only the reader can tell whether it is the same problem.
            for t in [title, *texts]:
                words = hints.words(t.body)
                if words:
                    reasons = [f"{pull.label()}, {CHANGES}", f"its {t.kind} names: {', '.join(words[:6])}"]
                    return _item("github", f"#{pull.number}", pull.title, t.url, pull.date, "medium", reasons)
    if best is None:
        return None
    hit, text = best
    where = f"text it adds to {posixpath.basename(text.path or '')}" if text.kind == "added line" else f"a {text.kind}"
    reasons = [pull.label() + (f", {CHANGES}" if touches else ""), *_reasons(where, hit)]
    return _item("github", f"#{pull.number}", pull.title, text.url or pull.url, pull.date, hit.level, reasons)


def _named_only(pull: Pull, texts: list[Text], hints: Hints) -> Evidence | None:
    """It names two hints but nothing telling near them: listed last, not left out."""
    words = _unique(w for t in [Text("title", pull.title, pull.url), *texts] for w in hints.words(t.body))
    if len(words) < 2:
        return None
    reasons = [pull.label(), f"names {', '.join(words[:6])}, {NAMED_ONLY}"]
    return _item("github", f"#{pull.number}", pull.title, pull.url, pull.date, "info", reasons)


def _item(source: str, ident: str, title: str, url: str, date: str | None, level: str, reasons: list[str]) -> Evidence:
    return Evidence(source=source, id=ident, title=title, url=url, date=date or None, level=level, reasons=reasons)


@dataclass
class Reading:
    """What was read, what was found, and what could not be read. A failure never discards a match."""

    http: Http
    repo: str
    hints: Hints
    affected: list[str]
    evidence: list[Evidence] = field(default_factory=list)
    read: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)  # failures: with no match, the result is an error
    clipped: int = 0
    listed: set[str] = field(default_factory=set)  # affected paths that are in the repository's file list
    broken: int = 0  # changes of pull requests that failed in a row

    def gap(self, text: str) -> None:
        if text not in self.gaps:
            self.gaps.append(text)

    def text(self, value: str) -> str:
        self.clipped += len(value) > MAX_TEXT
        return value[:MAX_TEXT]

    # -- pull requests ----------------------------------------------------------------
    def drop_common_words(self, listed: list[Pull]) -> None:
        """Product and vendor names appear in a large part of all pull requests and tell nothing apart."""
        if len(listed) < COMMON_MIN:
            return
        texts = [" ".join([p.title, *(t.body for t in p.texts)]).lower() for p in listed]
        kept = [k for k in self.hints.keywords if sum(token(t, k.lower()) for t in texts) <= COMMON * len(texts)]
        dropped = [k for k in self.hints.keywords if k not in kept]
        if dropped and (kept or self.hints.functions or self.hints.files):
            self.hints.keywords = kept
            self.notes.append(f"Too common in this project to tell anything apart, so not used: {', '.join(dropped)}")

    def pull_requests(self) -> None:
        affected = set(self.affected)
        opened = pulls.index(self.http, self.repo, "OPEN", MAX_OPEN)
        closed = pulls.index(self.http, self.repo, "MERGED, CLOSED", MAX_CLOSED)
        for listing, what in ((opened, "open"), (closed, "merged or closed")):
            if listing.gap:
                self.gap(f"only {len(listing.pulls)} {what} pull requests could be listed ({listing.gap})")
        if opened.total > MAX_OPEN:
            self.notes.append(f"Listed the {MAX_OPEN} newest of {opened.total} open pull requests.")
        if closed.total > MAX_CLOSED:
            self.notes.append(f"Listed the {MAX_CLOSED} newest of {closed.total} merged or closed pull requests.")
        self.drop_common_words([*opened.pulls, *closed.pulls])

        linked: list[int] = []
        try:
            for n in pulls.numbers_for_paths(self.http, self.repo, self.affected):
                if n not in linked:
                    linked.append(n)
        except (RateLimited, NetworkError) as exc:
            self.gap(f"pull requests linked to the affected file could not be listed ({exc})")

        patches = [MAX_PATCHES, 0]  # left, skipped
        partial = 0
        now_open = {p.number for p in opened.pulls}
        now, past = [n for n in linked if n in now_open], [n for n in linked if n not in now_open]
        count_open, cut = self._read_related(opened.pulls, now, MAX_DEEP, "open", affected, patches)
        partial += cut
        if hidden := sum(p.more_files and not affected & set(p.paths) for p in [*opened.pulls, *closed.pulls]):
            what = plural(hidden, "listed pull request")
            self.notes.append(f"{what} changed more than 100 files; only the first 100 names were compared.")
        count_past, cut = self._read_related(closed.pulls, past, MAX_PAST, "merged or closed", affected, patches)
        partial += cut
        if patches[1]:
            skipped = plural(patches[1], "related pull request")
            self.notes.append(f"The added lines of {skipped} were not read (limit {MAX_PATCHES}).")
        if partial:
            what = plural(partial, "long pull request")
            self.notes.append(f"{what} read in part (100 files, the newest {pulls.COMMENTS} comments).")
        self.read += [
            f"{count_open} related of {plural(len(opened.pulls), 'open pull request')}",
            f"{count_past} related merged or closed ones",
        ]

    def _read_related(
        self, listed: list[Pull], linked: list[int], limit: int, what: str, affected: set[str], patches: list[int]
    ) -> tuple[int, int]:
        """The affected file first, then what GitHub links to its commits, then matching words."""
        related = [p for p in listed if _related(p, self.hints, affected)]
        numbers = [p.number for p in related if affected & set(p.paths)]
        for n in [*linked, *(p.number for p in related)]:
            if n not in numbers:
                numbers.append(n)
        if len(numbers) > limit:
            self.notes.append(f"Read {limit} of {len(numbers)} related {what} pull requests in full.")
        failed: list[int] = []
        done: set[int] = set()
        partial = 0
        try:
            for pull in pulls.pulls_by_number(self.http, self.repo, numbers[:limit], failed):
                done.add(pull.number)
                self._judge(pull, affected, patches)
                partial += pull.partial
        except (RateLimited, NetworkError) as exc:
            self.gap(f"{plural(len(failed), f'related {what} pull request')} could not be read ({exc})")
        else:
            if failed:
                self.gap(f"{plural(len(failed), f'related {what} pull request')} could not be read")
        # The rest is judged by the description that came with the listing.
        chosen = {p.number for p in related}
        for pull in listed:
            if pull.number in done:
                continue
            ev = _pull_evidence(pull, pull.texts, self.hints, affected)
            if ev and pull.number not in chosen:
                ev.level = "info"
                ev.reasons.append("names only one of your hints")
            if ev:
                self.evidence.append(ev)
        return len(done), partial

    def _judge(self, pull: Pull, affected: set[str], patches: list[int]) -> None:
        texts = list(pull.texts)
        spec = {p for p in pull.paths if _policy_doc(p)} | (affected & set(pull.paths))
        if spec and self.broken >= pulls.MAX_FAILURES:
            self.gap("the added lines of further pull requests were not read, because GitHub kept failing")
        elif spec and patches[0] <= 0:
            patches[1] += 1
        elif spec:
            patches[0] -= 1
            hidden: list[str] = []
            try:
                texts += pulls.added_lines(self.http, self.repo, pull, spec, hidden)
                self.broken = 0
                if hidden:
                    self.gap(f"GitHub does not show the change of #{pull.number} to {', '.join(hidden[:3])}")
            except (RateLimited, NetworkError) as exc:
                self.broken = pulls.MAX_FAILURES if isinstance(exc, RateLimited) else self.broken + 1
                self.gap(str(exc))
        ev = _pull_evidence(pull, texts, self.hints, affected) or _named_only(pull, texts, self.hints)
        if ev:
            self.evidence.append(ev)

    def open_descriptions(self) -> None:
        """Without a token."""
        try:
            opened = pulls.open_pull_bodies(self.http, self.repo)
        except (RateLimited, NetworkError) as exc:
            self.gap(str(exc))
            return
        for pull in opened:
            ev = _pull_evidence(pull, pull.texts, self.hints, set(self.affected))
            if ev:
                self.evidence.append(ev)
        self.read.append(f"the descriptions of {plural(len(opened), 'open pull request')}")
        if len(opened) >= 100:
            self.notes.append("Only the 100 most recently updated open pull requests are read without a token.")
        self.notes.append("Set GITHUB_TOKEN to also read comments, reviews and earlier pull requests.")

    # -- files ------------------------------------------------------------------------
    def documents(self, repo: str, *, own: bool) -> None:
        """Which documents are read depends only on their names, never on the finding (docs/privacy.md)."""
        listing = github.tree_paths(self.http, repo, "HEAD")
        if listing is None:
            self.gap(f"the files of {repo} could not be listed")
            return
        docs = [p for p in listing[0] if _policy_doc(p) or (not own and DOC_FILE.search(p))]
        # Documents about security and permissions first, then other topics, then top-level ones.
        docs.sort(key=lambda p: (not DOC_FIRST.search(p), not DOC_TOPIC.search(p), p.count("/"), p))
        limit = MAX_DOCS if own else MAX_OTHER_DOCS
        count = failed = 0
        for path in docs[:limit]:
            text, _ = github.read_file(self.http, repo, path)
            if text is None:  # it is in the file list, so "missing" is a failure too
                failed += 1
                continue
            count += 1
            hit = read_text(self.text(text), self.hints, here=False, document=True)
            if hit:
                url = f"https://github.com/{repo}/blob/HEAD/{quote(path)}"
                reasons = _reasons("a document", hit)
                self.evidence.append(_item("docs", posixpath.basename(path), path, url, None, hit.level, reasons))
        self.read.append(plural(count, "document") + ("" if own else f" in {repo}"))
        if failed:
            self.gap(f"{plural(failed, 'document')} of {repo} could not be read")
        if len(docs) > limit:
            self.notes.append(f"{repo}: read {limit} of {len(docs)} documents.")
        if listing[1]:
            self.notes.append(f"{repo}: GitHub cut the file list short, so some documents may be missing.")

    def code_comments(self) -> None:
        count = failed = 0
        for path in self.affected[:MAX_FILES]:
            text, answered = github.read_file(self.http, self.repo, path)
            if text is None:
                failed += not answered or path in self.listed  # listed but missing was not read either
                continue
            count += 1
            for number, comment in comment_blocks(text):
                hit = read_text(self.text(comment), self.hints, here=True)
                if hit and (hit.level != "info" or hit.words):
                    url = f"https://github.com/{self.repo}/blob/HEAD/{quote(path)}#L{number}"
                    ident = f"{posixpath.basename(path)}:{number}"
                    reasons = _reasons("a code comment", hit)
                    self.evidence.append(_item("code", ident, path, url, None, hit.level, reasons))
        if count:
            self.read.append(plural(count, "source file"))
        if failed:
            self.gap(f"{plural(failed, 'affected file')} could not be read")
        if len(self.affected) > MAX_FILES:
            self.notes.append(f"Read the comments of {MAX_FILES} of {len(self.affected)} affected files.")

    # -- result -----------------------------------------------------------------------
    def result(self) -> CheckResult:
        if self.clipped:
            self.notes.append(f"{plural(self.clipped, 'very long text')} read up to {MAX_TEXT:,} characters.")
        self.notes.append("Open every match and read it in context: the wording is matched, not understood.")
        coverage = "Read " + ", ".join(self.read or ["nothing"]) + "."
        if self.gaps:
            coverage = f"Not everything was read: {'; '.join(self.gaps)}. {coverage}"
        if not self.evidence:
            # An unread discussion is not an absence of discussion.
            status, closing = ("error", "Run it again; answers so far are cached.") if self.gaps else ("none", NO_MATCH)
            return CheckResult(NAME, status, "none", f"{coverage} {closing}", [], self.notes)
        self.evidence.sort(key=lambda e: _order(e, self.hints), reverse=True)
        loose = [e for e in self.evidence if e.level == "info"]
        if len(loose) > MAX_LOOSE:
            self.notes.append(f"{len(loose) - MAX_LOOSE} more loosely related pull requests are not listed.")
            self.evidence = [e for e in self.evidence if e.level != "info"] + loose[:MAX_LOOSE]
        strong = sum(e.level == "strong" for e in self.evidence)
        medium = sum(e.level == "medium" for e in self.evidence)
        summary = f"{coverage} {strong} strong and {plural(medium, 'medium match', 'medium matches')}"
        summary += ": read them before reporting." if strong + medium else ", only loosely related ones."
        level = max_level([e.level for e in self.evidence])
        # A loose match does not make up for what was not read.
        status = "error" if self.gaps and not strong + medium else "found"
        return CheckResult(NAME, status, level, summary, self.evidence, self.notes)


def comment_blocks(source: str) -> list[tuple[int, str]]:
    """(first line, text) of each run of comment lines."""
    blocks: list[tuple[int, str]] = []
    block: list[str] = []
    for number, line in enumerate([*source.splitlines(), ""], 1):
        m = COMMENT.search(line[:MAX_LINE])
        if m:
            block.append(m.group(1))
        elif block:
            blocks.append((number - len(block), " ".join(block)))
            block = []
    return blocks


def check(http: Http, finding: Finding, docs_repo: str | None = None) -> CheckResult:
    if http.dry_run:
        return CheckResult(NAME, "skipped", "none", "Dry run: this check decides what to read from earlier answers.")
    if not finding.repo:
        return CheckResult(NAME, "skipped", "none", "Need a repository (--repo, or a package we can map to one).")
    own_names = {*finding.repo.lower().split("/"), (finding.package or "").lower()}
    keywords = [k for k in finding.keywords if k.strip().lower() not in own_names]
    hints = Hints(list(finding.files), finding.functions, keywords)
    if not (hints.files or hints.functions or hints.keywords):
        return CheckResult(
            NAME, "skipped", "none", "Need --file, --function or --keyword (3 letters or more, not the project's name)."
        )

    reading = Reading(http, finding.repo, hints, [])
    for repo in filter(None, (finding.repo, docs_repo)):
        public = github.is_public(http, repo) if http.token else True  # a token may open private repositories
        if public is False:
            return CheckResult(NAME, "skipped", "none", f"{repo} is private; only public discussions are read.")
        if public is None and repo == finding.repo:
            return CheckResult(NAME, "error", "none", f"GitHub did not say whether {repo} is public.")
        if public is None:
            reading.gap(f"{repo} was not found, or GitHub did not say whether it is public")
            docs_repo = None

    for typed in finding.files:
        paths, notes = resolve_paths(http, finding.repo, ["HEAD"], typed)
        reading.affected += [p for p in paths if p not in reading.affected]
        reading.notes += notes
    try:
        listing = github.tree_paths(http, finding.repo, "HEAD") if finding.files else None
    except (RateLimited, NetworkError) as exc:
        reading.gap(f"the files of {finding.repo} could not be listed ({exc})")
    else:
        reading.listed = set(listing[0]) & set(reading.affected) if listing else set()
    hints.files += [p for p in reading.affected if p not in hints.files]
    if short := [w.strip() for w in [*keywords, *finding.functions] if w.strip() and _too_short(w)]:
        reading.notes.append(f"Too short to tell anything apart, so not used: {', '.join(short)}")
    if len(keywords) < len(finding.keywords):
        reading.notes.append("The project's own name is not used as a keyword: it matches almost everything.")
    if not hints.keywords:
        reading.notes.append("Add --keyword (feature, role or option names; matched locally) to find more.")

    for step in (
        reading.pull_requests if http.token else reading.open_descriptions,
        lambda: reading.documents(finding.repo, own=True),
        lambda: reading.documents(docs_repo, own=False) if docs_repo else None,
        reading.code_comments,
    ):
        try:
            step()
        except (RateLimited, NetworkError) as exc:
            reading.gap(str(exc))
        except Exception as exc:  # unexpected data must not discard what was already found
            reading.gap(f"unexpected data ({type(exc).__name__})")
    return reading.result()
