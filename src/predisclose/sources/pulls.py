"""Public pull request discussions: descriptions, comments, review comments, changed paths, patches.

Only the repository name, pull request numbers and page cursors are sent. What the user is looking
for is matched afterwards, on this machine.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from predisclose.http import Http, NetworkError, RateLimited
from predisclose.sources.github import API

GRAPHQL = f"{API}/graphql"
PAGE = 12  # pull requests read in full per request
INDEX_PAGE = 50  # pull requests listed per request (description and changed paths only)

_INDEX = "number title url isDraft state createdAt body files(first: 60) { nodes { path } }"

_FIELDS = """
number title url isDraft state createdAt body
files(first: 100) { nodes { path } }
comments(last: 30) { nodes { url body } }
reviews(last: 30) { nodes { url body comments(first: 30) { nodes { url path body } } } }
"""


@dataclass
class Text:
    kind: str  # description | comment | review | review comment | added line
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

    def label(self) -> str:
        return ("draft " if self.draft and self.state == "open" else "") + f"{self.state} pull request"


def _nodes(value: Any) -> list[dict[str, Any]]:
    nodes = value.get("nodes") if isinstance(value, dict) else None
    return [n for n in nodes or [] if isinstance(n, dict)]


def _parse(node: dict[str, Any]) -> Pull:
    pull = Pull(
        number=int(node.get("number") or 0),
        title=str(node.get("title") or ""),
        url=str(node.get("url") or ""),
        state=str(node.get("state") or "").lower() or "open",
        draft=bool(node.get("isDraft")),
        date=str(node.get("createdAt") or "")[:10],
        paths=[str(f.get("path")) for f in _nodes(node.get("files")) if f.get("path")],
    )
    pull.texts.append(Text("description", str(node.get("body") or ""), pull.url))
    for c in _nodes(node.get("comments")):
        pull.texts.append(Text("comment", str(c.get("body") or ""), str(c.get("url") or pull.url)))
    for r in _nodes(node.get("reviews")):
        pull.texts.append(Text("review", str(r.get("body") or ""), str(r.get("url") or pull.url)))
        for c in _nodes(r.get("comments")):
            pull.texts.append(
                Text(
                    "review comment",
                    str(c.get("body") or ""),
                    str(c.get("url") or pull.url),
                    str(c["path"]) if c.get("path") else None,
                )
            )
    return pull


class TooBig(NetworkError):
    """GitHub gave up on the query (502/504 or a timeout error); a smaller page usually works."""


def _graphql(http: Http, query: str, variables: dict[str, Any]) -> dict[str, Any]:
    body = {"query": query, "variables": variables}
    try:
        status, data = http.post_json(GRAPHQL, body)
    except RateLimited as exc:
        if exc.wait is None:
            raise
        time.sleep(exc.wait)  # the per-minute limit; a second refusal is passed on
        status, data = http.post_json(GRAPHQL, body)
    if status in (502, 503, 504) or (status == 200 and not isinstance(data, dict)):
        raise TooBig(f"GitHub GraphQL gave no usable answer (HTTP {status})")
    if not isinstance(data, dict):
        raise NetworkError(f"GitHub GraphQL answered HTTP {status}")
    errors = [e for e in data.get("errors") or [] if isinstance(e, dict)]
    if any(e.get("type") == "RATE_LIMITED" for e in errors):
        raise RateLimited("GitHub GraphQL rate limit reached; try again after it resets.")
    repo = (data.get("data") or {}).get("repository")
    if not isinstance(repo, dict):
        detail = str(errors[0].get("message")) if errors else f"HTTP {status}"
        raise NetworkError(f"GitHub GraphQL: {detail}")
    return repo


def index(http: Http, repo: str, states: str, limit: int) -> tuple[list[Pull], int]:
    """
    Pull requests in the given states ("OPEN", or "MERGED, CLOSED"), drafts included, newest first:
    description and changed paths, no comments. Also returns how many exist in total.
    """
    owner, name = repo.split("/", 1)
    query = (
        "query($owner: String!, $name: String!, $size: Int!, $after: String) {"
        " repository(owner: $owner, name: $name) { pullRequests("
        f"states: [{states}], first: $size, after: $after,"
        " orderBy: {field: CREATED_AT, direction: DESC}) {"
        f" totalCount pageInfo {{ hasNextPage endCursor }} nodes {{ {_INDEX} }} }} }} }}"
    )
    out: list[Pull] = []
    total, size = 0, INDEX_PAGE
    after: str | None = None
    while len(out) < limit:
        try:
            data = _graphql(http, query, {"owner": owner, "name": name, "size": size, "after": after})
        except TooBig:
            if size <= 10:
                raise
            size = max(10, size // 2)
            continue
        page = data.get("pullRequests") or {}
        total = int(page.get("totalCount") or 0)
        out += [_parse(n) for n in _nodes(page)]
        info = page.get("pageInfo") or {}
        after = info.get("endCursor")
        if not info.get("hasNextPage") or not after:
            break
    return out[:limit], total


def numbers_for_paths(http: Http, repo: str, paths: list[str], per_path: int = 50) -> list[int]:
    """Pull requests GitHub links to the latest commits of each path, newest commit first."""
    owner, name = repo.split("/", 1)
    query = (
        "query($owner: String!, $name: String!, $path: String!, $count: Int!) {"
        " repository(owner: $owner, name: $name) { object(expression: \"HEAD\") { ... on Commit {"
        " history(first: $count, path: $path) { nodes { associatedPullRequests(first: 3) { nodes { number } } } }"
        " } } } }"
    )
    out: list[int] = []
    for path in paths:
        variables = {"owner": owner, "name": name, "path": path, "count": per_path}
        history = (_graphql(http, query, variables).get("object") or {}).get("history")
        for commit in _nodes(history):
            for n in _nodes(commit.get("associatedPullRequests")):
                if isinstance(n.get("number"), int) and n["number"] not in out:
                    out.append(n["number"])
    return out


def pulls_by_number(http: Http, repo: str, numbers: list[int]) -> Iterator[Pull]:
    """Pull requests in full, by number. A number that is an issue, or was deleted, is left out."""
    owner, name = repo.split("/", 1)
    queue, size = list(numbers), PAGE
    while queue:
        chunk = queue[:size]
        fields = " ".join(f"p{n}: pullRequest(number: {int(n)}) {{ {_FIELDS} }}" for n in chunk)
        query = f"query($owner: String!, $name: String!) {{ repository(owner: $owner, name: $name) {{ {fields} }} }}"
        try:
            repo_data = _graphql(http, query, {"owner": owner, "name": name})
        except TooBig:
            if size <= 2:
                raise
            size = max(2, size // 3)
            continue
        queue = queue[size:]
        for n in chunk:
            node = repo_data.get(f"p{n}")
            if isinstance(node, dict):
                yield _parse(node)


def open_pull_bodies(http: Http, repo: str) -> list[Pull]:
    """Without a token: descriptions of the latest 100 open pull requests, in a single request."""
    status, data = http.get_json(
        f"{API}/repos/{repo}/pulls", params={"state": "open", "per_page": 100, "sort": "updated", "direction": "desc"}
    )
    out = []
    for p in data if status == 200 and isinstance(data, list) else []:
        url = str(p.get("html_url") or "")
        pull = Pull(
            int(p.get("number") or 0), str(p.get("title") or ""), url, "open", bool(p.get("draft")),
            str(p.get("created_at") or "")[:10],
        )  # fmt: skip
        pull.texts.append(Text("description", str(p.get("body") or ""), url))
        out.append(pull)
    return out


def added_lines(http: Http, repo: str, pull: Pull, wanted: set[str]) -> list[Text]:
    """Lines a pull request adds to the `wanted` paths (consecutive lines are kept together)."""
    status, data = http.get_json(f"{API}/repos/{repo}/pulls/{pull.number}/files", params={"per_page": 100})
    out: list[Text] = []
    for f in data if status == 200 and isinstance(data, list) else []:
        path = str(f.get("filename") or "")
        if path not in wanted:
            continue
        added = [line[1:] for line in str(f.get("patch") or "").splitlines() if line.startswith("+")]
        if added:
            out.append(Text("added line", "\n".join(added), f"{pull.url}/files", path))
    return out
