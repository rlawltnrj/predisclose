"""Public pull request discussions: descriptions, comments, review comments, changed paths, patches.

Only the repository name, file paths, pull request numbers and page cursors are sent. What the user
is looking for is matched afterwards, on this machine. Anything that could not be read is reported
to the caller: a discussion that was not read is not an absence of discussion.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from predisclose.http import Http, NetworkError, RateLimited, TimedOut
from predisclose.sources.github import API

GRAPHQL = f"{API}/graphql"
PAGE = 12  # pull requests read in full per request
INDEX_PAGE = 50  # pull requests listed per request (description and changed paths only)
MIN_INDEX_PAGE = 5
COMMENTS, REVIEWS, REVIEW_COMMENTS = 50, 30, 30
MAX_WAIT = 120  # seconds one run waits for rate limits, all requests together
MAX_FAILURES = 3  # pull requests in a row that fail on their own before the rest is given up

_INDEX = "number title url isDraft state createdAt body files(first: 100) { totalCount nodes { path } }"
_FIELDS = f"""{_INDEX}
comments(last: {COMMENTS}) {{ totalCount nodes {{ url body }} }}
reviews(last: {REVIEWS}) {{ totalCount nodes {{
  url body comments(first: {REVIEW_COMMENTS}) {{ totalCount nodes {{ url path body }} }}
}} }}
"""


class TooBig(NetworkError):
    """GitHub gave up on the query (502/504, a timeout, a cut-off answer); a smaller one usually works."""


@dataclass
class Text:
    kind: str  # title | description | comment | review | review comment | added line
    body: str
    url: str
    path: str | None = None  # the file a review comment or an added line belongs to


@dataclass
class Pull:
    number: int
    title: str
    url: str
    state: str  # open | closed | merged
    draft: bool
    date: str
    paths: list[str] = field(default_factory=list)
    texts: list[Text] = field(default_factory=list)
    partial: bool = False  # it has more files or comments than were read
    more_files: bool = False  # more changed files than the listing shows

    def label(self) -> str:
        return ("draft " if self.draft and self.state == "open" else "") + f"{self.state} pull request"


@dataclass
class Listing:
    pulls: list[Pull] = field(default_factory=list)
    total: int = 0
    gap: str = ""  # why the listing is incomplete, if it is


def _nodes(value: Any) -> list[dict[str, Any]]:
    nodes = value.get("nodes") if isinstance(value, dict) else None
    return [n for n in nodes if isinstance(n, dict)] if isinstance(nodes, list) else []


def _cut(value: Any) -> bool:
    total = value.get("totalCount") if isinstance(value, dict) else None
    return isinstance(total, int) and total > len(_nodes(value))


def _parse(node: dict[str, Any]) -> Pull:
    number = node.get("number")
    pull = Pull(
        number=number if isinstance(number, int) else 0,
        title=str(node.get("title") or ""),
        url=str(node.get("url") or ""),
        state=str(node.get("state") or "").lower() or "open",
        draft=bool(node.get("isDraft")),
        date=str(node.get("createdAt") or "")[:10],
        paths=[str(f.get("path")) for f in _nodes(node.get("files")) if f.get("path")],
        partial=any(_cut(node.get(k)) for k in ("files", "comments", "reviews")),
        more_files=_cut(node.get("files")),
    )
    pull.texts.append(Text("description", str(node.get("body") or ""), pull.url))
    for c in _nodes(node.get("comments")):
        pull.texts.append(Text("comment", str(c.get("body") or ""), str(c.get("url") or pull.url)))
    for r in _nodes(node.get("reviews")):
        pull.texts.append(Text("review", str(r.get("body") or ""), str(r.get("url") or pull.url)))
        pull.partial = pull.partial or _cut(r.get("comments"))
        for c in _nodes(r.get("comments")):
            path = str(c["path"]) if c.get("path") else None
            pull.texts.append(Text("review comment", str(c.get("body") or ""), str(c.get("url") or pull.url), path))
    return pull


def _graphql(http: Http, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    """
    The `repository` object of the answer. An answer with errors is never used in part, except that
    "no such pull request" is a normal answer for a number that is an issue or was deleted.
    """
    body = {"query": query, "variables": variables}
    try:
        try:
            status, data = http.post_json(GRAPHQL, body)
        except RateLimited as exc:
            if exc.wait is None or http.waited + exc.wait > MAX_WAIT:
                raise
            http.waited += exc.wait
            time.sleep(exc.wait)  # the per-minute limit; a second refusal is passed on
            status, data = http.post_json(GRAPHQL, body)
    except TimedOut as exc:
        raise TooBig(str(exc)) from exc
    if status in (502, 503, 504) or (status == 200 and not isinstance(data, dict)):
        raise TooBig(f"GitHub GraphQL gave no usable answer (HTTP {status})")
    if not isinstance(data, dict):
        raise NetworkError(f"GitHub GraphQL answered HTTP {status}")
    listed = data.get("errors")
    errors = [e for e in listed if isinstance(e, dict)] if isinstance(listed, list) else []
    if any(e.get("type") == "RATE_LIMITED" for e in errors):
        raise RateLimited("GitHub GraphQL rate limit reached; try again after it resets.")
    result = data.get("data")
    repo = result.get("repository") if isinstance(result, dict) else None
    serious = [e for e in errors if e.get("type") != "NOT_FOUND"]
    if serious:
        raise TooBig(f"GitHub GraphQL: {str(serious[0].get('message') or 'unknown error')[:200]}")
    if not isinstance(repo, dict):
        raise NetworkError(f"GitHub GraphQL: {str(errors[0].get('message')) if errors else f'HTTP {status}'}")
    return repo


def index(http: Http, repo: str, states: str, limit: int) -> Listing:
    """
    Pull requests in the given states ("OPEN", or "MERGED, CLOSED"), drafts included, newest first:
    description and changed paths, no comments. If a page fails, the pages before it are kept.
    """
    owner, name = repo.split("/", 1)
    query = (
        "query($owner: String!, $name: String!, $size: Int!, $after: String) {"
        " repository(owner: $owner, name: $name) { pullRequests("
        f"states: [{states}], first: $size, after: $after,"
        " orderBy: {field: CREATED_AT, direction: DESC}) {"
        f" totalCount pageInfo {{ hasNextPage endCursor }} nodes {{ {_INDEX} }} }} }} }}"
    )
    out = Listing()
    size = INDEX_PAGE
    after: str | None = None
    while len(out.pulls) < limit:
        try:
            data = _graphql(http, query, {"owner": owner, "name": name, "size": size, "after": after})
        except TooBig as exc:
            if size > MIN_INDEX_PAGE:
                size = max(MIN_INDEX_PAGE, size // 2)
                continue
            out.gap = str(exc)
            break
        except (NetworkError, RateLimited) as exc:
            out.gap = str(exc)
            break
        page = data.get("pullRequests")
        if not isinstance(page, dict):
            out.gap = "GitHub GraphQL left out the pull request list"
            break
        out.total = page["totalCount"] if isinstance(page.get("totalCount"), int) else out.total
        found = [p for p in map(_parse, _nodes(page)) if p.number]
        out.pulls += found
        sent = page.get("nodes")
        if not isinstance(sent, list) or len(sent) != len(found):
            out.gap = "GitHub GraphQL sent entries that could not be read"
        info = page.get("pageInfo") if isinstance(page.get("pageInfo"), dict) else {}
        if not info.get("hasNextPage"):
            break
        if not found or not info.get("endCursor") or info["endCursor"] == after:
            out.gap = "GitHub GraphQL paging did not advance"
            break
        after = info["endCursor"]
    del out.pulls[limit:]
    return out


def numbers_for_paths(http: Http, repo: str, paths: list[str], per_path: int = 50) -> Iterator[int]:
    """Pull requests of this repository that GitHub links to the latest commits of each path."""
    owner, name = repo.split("/", 1)
    query = (
        "query($owner: String!, $name: String!, $path: String!, $count: Int!) {"
        " repository(owner: $owner, name: $name) { nameWithOwner object(expression: \"HEAD\") { ... on Commit {"
        " history(first: $count, path: $path) { nodes { associatedPullRequests(first: 5) {"
        " nodes { number repository { nameWithOwner } } } } }"
        " } } } }"
    )
    for path in paths:
        data = _graphql(http, query, {"owner": owner, "name": name, "path": path, "count": per_path})
        target = data.get("object")
        for commit in _nodes(target.get("history") if isinstance(target, dict) else None):
            for n in _nodes(commit.get("associatedPullRequests")):
                home = n.get("repository")
                other = isinstance(home, dict) and home.get("nameWithOwner") != data.get("nameWithOwner")
                if isinstance(n.get("number"), int) and not other:  # a fork's commits link to its parent
                    yield n["number"]


def pulls_by_number(http: Http, repo: str, numbers: list[int], failed: list[int]) -> Iterator[Pull]:
    """
    Pull requests in full, by number, as they arrive. Numbers that are issues or were deleted are
    left out; numbers that could not be read are added to `failed`. When GitHub fails on several in a
    row it is GitHub, not the pull requests: the rest is given up instead of waiting for each.
    """
    owner, name = repo.split("/", 1)
    queue, size, in_a_row = list(numbers), PAGE, 0
    while queue:
        chunk = queue[:size]
        fields = " ".join(f"p{n}: pullRequest(number: {int(n)}) {{ {_FIELDS} }}" for n in chunk)
        query = f"query($owner: String!, $name: String!) {{ repository(owner: $owner, name: $name) {{ {fields} }} }}"
        try:
            repo_data = _graphql(http, query, {"owner": owner, "name": name})
        except TooBig:
            if len(chunk) > 1:
                size = max(1, len(chunk) // 3)
                continue
            in_a_row += 1
            if in_a_row >= MAX_FAILURES:
                failed += queue
                return
            failed += chunk
            queue = queue[1:]
            continue
        except (NetworkError, RateLimited):
            failed += queue
            raise
        queue, in_a_row = queue[len(chunk) :], 0
        for n in chunk:
            node = repo_data.get(f"p{n}")
            if isinstance(node, dict) and node.get("number") == n:
                yield _parse(node)
            elif node is not None or f"p{n}" not in repo_data:
                failed.append(n)


def open_pull_bodies(http: Http, repo: str) -> list[Pull]:
    """Without a token: descriptions of the latest 100 open pull requests, in a single request."""
    status, data = http.get_json(
        f"{API}/repos/{repo}/pulls", params={"state": "open", "per_page": 100, "sort": "updated", "direction": "desc"}
    )
    if status != 200 or not isinstance(data, list):
        raise NetworkError(f"GitHub did not list the open pull requests (HTTP {status})")
    out = []
    for p in data:
        if not isinstance(p, dict) or not isinstance(p.get("number"), int):
            continue
        url = str(p.get("html_url") or "")
        date = str(p.get("created_at") or "")[:10]
        pull = Pull(p["number"], str(p.get("title") or ""), url, "open", bool(p.get("draft")), date)
        pull.texts.append(Text("description", str(p.get("body") or ""), url))
        out.append(pull)
    return out


def added_lines(http: Http, repo: str, pull: Pull, wanted: set[str], hidden: list[str]) -> list[Text]:
    """
    Lines a pull request adds to the `wanted` paths. Only directly consecutive lines stay together.
    Paths whose change GitHub does not show (very large ones) are added to `hidden`.
    """
    status, data = http.get_json(f"{API}/repos/{repo}/pulls/{pull.number}/files", params={"per_page": 100})
    if status != 200 or not isinstance(data, list):
        raise NetworkError(f"GitHub did not show the changes of #{pull.number} (HTTP {status})")
    out: list[Text] = []
    for f in data:
        path = str(f.get("filename") or "") if isinstance(f, dict) else ""
        if path not in wanted:
            continue
        if not f.get("patch") and f.get("additions"):
            hidden.append(path)
        run: list[str] = []
        for line in [*str(f.get("patch") or "").splitlines(), ""]:
            if line.startswith("+"):
                run.append(line[1:])
            elif run:
                out.append(Text("added line", "\n".join(run), f"{pull.url}/files", path))
                run = []
    return out
