"""Public-discussion check against canned responses. No network is used."""

import json
import re
import time
from urllib.parse import unquote

import httpx
import pytest
from rich.console import Console

from predisclose import output
from predisclose.checks import discussion
from predisclose.core import run_check
from predisclose.http import Http
from predisclose.models import Finding, Report
from predisclose.sources import pulls

REPO = "acme/widget"
FILE = "src/widget/mounts.py"
SECRET = "zebra_option"


def pr(number, *, title="Change", body="", state="OPEN", draft=False, paths=(), comments=(), reviews=()):
    url = f"https://github.com/{REPO}/pull/{number}"
    return {
        "number": number, "title": title, "url": url, "isDraft": draft, "state": state,
        "createdAt": "2026-05-01T00:00:00Z", "body": body,
        "files": {"nodes": [{"path": p} for p in paths]},
        "comments": {"nodes": [{"url": f"{url}#c{i}", "body": c} for i, c in enumerate(comments)]},
        "reviews": {"nodes": [
            {"url": f"{url}#r", "body": "", "comments": {"nodes": [
                {"url": f"{url}#r{i}", "path": p, "body": b} for i, (p, b) in enumerate(reviews)]}}
        ]},
    }  # fmt: skip


class Server:
    """
    Answers like GitHub for one repository and keeps every request it saw. A GraphQL answer holds
    only the fields the query asked for, one page at a time, so a broken query fails the tests.
    """

    def __init__(self, opened=(), closed=(), linked=(), files=None, patches=None, docs=None):
        self.opened, self.closed, self.linked = list(opened), list(closed), list(linked)
        self.trees = {REPO: files or {FILE: "x = 1\n"}, **(docs or {})}
        self.patches = patches or {}
        self.sent: list[str] = []
        self.refuse: list[httpx.Response] = []  # answers to the next GraphQL requests
        self.broken: tuple[str, ...] = ()  # parts of URLs that answer 503
        self.private: tuple[str, ...] = ()

    def http(self, token="t"):
        return Http(use_cache=False, token=token, transport=httpx.MockTransport(self))

    def __call__(self, request):
        url = str(request.url)
        self.sent.append(url + " " + request.content.decode())
        if any(part in url for part in self.broken):
            return httpx.Response(503, text="busy")
        if url == "https://api.github.com/graphql":
            return self.refuse.pop(0) if self.refuse else self.graphql(json.loads(request.content))
        for repo, files in self.trees.items():
            if url == f"https://api.github.com/repos/{repo}":
                return httpx.Response(200, json={"private": repo in self.private})
            if f"/repos/{repo}/git/trees/" in url:
                return httpx.Response(200, json={"tree": [{"path": p, "type": "blob"} for p in files]})
            if url.startswith(f"https://raw.githubusercontent.com/{repo}/HEAD/"):
                path = unquote(url.split("/HEAD/", 1)[1])
                return httpx.Response(200, text=files[path]) if path in files else httpx.Response(404)
        if "/pulls/" in url:
            number = int(url.split("/pulls/")[1].split("/")[0])
            return httpx.Response(200, json=self.patches.get(number, []))
        if "/pulls?" in url:
            return httpx.Response(200, json=[
                {"number": p["number"], "title": p["title"], "html_url": p["url"], "draft": p["isDraft"],
                 "created_at": p["createdAt"], "body": p["body"]} for p in self.opened])  # fmt: skip
        return httpx.Response(404, json={})

    @staticmethod
    def select(pull, query):
        """Only what the query names, with the real totals."""
        lists = {"files": "first", "comments": "last", "reviews": "last"}
        out = {k: v for k, v in pull.items() if k not in lists and re.search(rf"\b{k}\b", query)}
        for k, end in lists.items():
            if asked := re.search(rf"\b{k}\({end}: (\d+)\)", query):
                cap = int(asked[1])
                out[k] = {"totalCount": len(pull[k]["nodes"]), "nodes": pull[k]["nodes"][-cap:]}
        return out

    def graphql(self, body):
        query, v = body["query"], body["variables"]
        if "history(" in query:
            nodes = [{"associatedPullRequests": {"nodes": [
                {"number": n, "repository": {"nameWithOwner": home}}]}} for n, home in self.linked]  # fmt: skip
            repo = {"nameWithOwner": REPO, "object": {"history": {"nodes": nodes}}}
        elif "states: [" in query:
            found = self.opened if "states: [OPEN]" in query else self.closed
            start = int(v["after"] or 0)
            end = start + v["size"]
            page = {"hasNextPage": end < len(found), "endCursor": str(end)}
            nodes = [self.select(p, query) for p in found[start:end]]
            repo = {"pullRequests": {"totalCount": len(found), "pageInfo": page, "nodes": nodes}}
        else:
            known = {p["number"]: p for p in [*self.opened, *self.closed]}
            asked = [int(n) for n in re.findall(r"\bp(\d+): pullRequest", query)]
            repo = {f"p{n}": self.select(known[n], query) if n in known else None for n in asked}
            missing = [{"type": "NOT_FOUND", "message": "Could not resolve"} for n in asked if n not in known]
            if missing:
                return httpx.Response(200, json={"data": {"repository": repo}, "errors": missing})
        return httpx.Response(200, text=json.dumps({"data": {"repository": repo}}))

    def read_in_full(self):
        return [int(n) for line in self.sent for n in re.findall(r"p(\d+): pullRequest", line)]


def run(server, *, files=(FILE,), words=("symlink",), functions=(), docs=None, token="t"):
    finding = Finding(repo=REPO, version="1.0", files=list(files), keywords=list(words), functions=list(functions))
    return discussion.check(server.http(token), finding, docs)


def test_limit_admitted_in_a_merged_description():
    note = "Note: this is a block list, so it does not follow symlinks and is not covered here."
    server = Server(closed=[pr(7, state="MERGED", body=note, paths=[FILE])])
    result = run(server, words=["symlinks"])
    assert result.level == "strong"
    assert result.evidence[0].id == "#7"
    assert "merged pull request" in result.evidence[0].reasons[0]


def test_review_comment_on_the_affected_file():
    server = Server(opened=[pr(8, paths=[FILE], reviews=[(FILE, "A symlink can still bypass this check.")])])
    ev = run(server).evidence[0]
    assert (ev.id, ev.level) == ("#8", "strong")
    assert ev.url.endswith("#r0")


def test_draft_that_writes_the_behaviour_down_as_a_rule():
    patch = "+Guests SHALL be able to read the calendar.\n+No such restriction applies when sharing is disabled."
    server = Server(
        opened=[pr(9, draft=True, body="Specify calendar and sharing contracts", paths=["docs/specs/calendar.md"])],
        patches={9: [{"filename": "docs/specs/calendar.md", "patch": patch}]},
    )
    ev = run(server, words=["calendar", "sharing"]).evidence[0]
    assert (ev.id, ev.level) == ("#9", "strong")
    assert "draft open pull request" in ev.reasons[0]
    assert "intended" in ev.reasons[1]


def test_pull_request_known_only_through_a_commit():
    old = pr(10, state="MERGED", body="Symlink targets are not checked. This is by design.", paths=[FILE])
    server = Server(linked=[(10, REPO), (11, "someone/fork")])
    server.closed = [old]
    original = server.graphql

    def hidden(body):
        if "MERGED, CLOSED" in body["query"]:
            empty = {"pullRequests": {"totalCount": 0, "pageInfo": {"hasNextPage": False}, "nodes": []}}
            return httpx.Response(200, json={"data": {"repository": empty}})
        return original(body)

    server.graphql = hidden
    assert run(server).evidence[0].id == "#10"
    assert 11 not in server.read_in_full()  # a pull request of another repository


def test_security_document_and_code_comment():
    server = Server(
        files={
            FILE: "# symlink targets are intentionally not resolved: the operator is trusted\nopen(p)\n",
            "docs/security.md": "# Security\n\nA symlink inside a mount is out of scope.\n",
            "README.md": "A symlink is intended.\n",
        }
    )
    found = {e.source: e for e in run(server).evidence}
    assert set(found) == {"docs", "code"}
    assert found["code"].url.endswith(f"{FILE}#L1")
    assert found["docs"].title == "docs/security.md"


def test_unrelated_pull_requests_are_not_listed():
    server = Server(
        opened=[
            pr(1, body="This fixes a bypass in the login form.", paths=["src/login.py"]),
            pr(2, body="Works as intended now.", paths=["src/theme.py"]),
            pr(3, body="- [ ] No behaviour change intended\n<!-- symlink bypass -->", paths=["src/other.py"]),
        ]
    )
    result = run(server)
    assert result.status == "none"
    assert discussion.NO_MATCH in result.summary


def test_quiet_fix_that_never_says_security():
    fix = pr(13, title="fix: handle odd targets", state="MERGED", body="Resolve the symlink first.", paths=[FILE])
    other = pr(14, title="Rename a symlink variable", state="MERGED", paths=["src/other.py"])
    ev = run(Server(closed=[fix, other])).evidence
    assert [(e.id, e.level) for e in ev] == [("#13", "medium")]
    assert "names: symlink" in ev[0].reasons[1]


def test_title_that_says_security_on_the_affected_file():
    server = Server(closed=[
        pr(15, title="fix: prevent mapped-address bypass", state="MERGED", body="Adds ranges.", paths=[FILE]),
        pr(16, title="fix: prevent login bypass", state="MERGED", body="Adds a check.", paths=["src/login.py"]),
    ])  # fmt: skip
    assert [(e.id, e.level) for e in run(server).evidence] == [("#15", "medium")]


def test_fix_that_only_links_an_advisory():
    body = f"Backport.\n\nFix for https://github.com/{REPO}/security/advisories/GHSA-p4f5-76q4-ffq7"
    server = Server(closed=[pr(17, title="fix: tidy ids", state="MERGED", body=body, paths=[FILE])])
    ev = run(server).evidence[0]
    assert (ev.id, ev.level) == ("#17", "medium")
    assert "GHSA-p4f5-76q4-ffq7" in " ".join(ev.reasons)


def test_project_name_is_not_a_keyword_and_the_closest_match_comes_first():
    server = Server(closed=[
        pr(20, title="Widget: tidy", state="MERGED", body="widget widget", paths=[FILE]),
        pr(21, title="Handle odd targets", state="MERGED", body="Resolve the symlink and mount_mode.", paths=[FILE]),
        pr(22, title="Handle targets", state="MERGED", body="Resolve the symlink.", paths=[FILE]),
    ])  # fmt: skip
    server.closed[2]["createdAt"] = "2026-06-01T00:00:00Z"
    result = run(server, words=["widget", "symlink", "mount_mode"])
    assert [e.id for e in result.evidence] == ["#21", "#22"]
    assert any("own name" in n for n in result.notes)


def test_common_words_are_dropped():
    noise = [pr(100 + i, state="MERGED", body="acmesuite: symlink bypass", paths=["src/x.py"]) for i in range(40)]
    fix = pr(50, state="MERGED", body="acmesuite: resolve the mount_mode target.", paths=[FILE])
    result = run(Server(closed=[*noise, fix]), words=["acmesuite", "mount_mode"])
    assert [e.id for e in result.evidence] == ["#50"]
    assert any("Too common" in n and "acmesuite" in n for n in result.notes)


def test_the_affected_file_is_read_before_pull_requests_that_only_share_words(monkeypatch):
    monkeypatch.setattr(discussion, "MAX_PAST", 3)
    wordy = [pr(100 + i, state="MERGED", body="symlink and mount_mode", paths=["src/x.py"]) for i in range(20)]
    fix = pr(50, state="MERGED", title="Tidy", paths=[FILE], comments=["The mount_mode target can still escape."])
    server = Server(closed=[*wordy, fix])
    result = run(server, words=["symlink", "mount_mode"])
    assert server.read_in_full() == [50, 100, 101]
    assert (result.evidence[0].id, result.evidence[0].level) == ("#50", "strong")
    assert any("Read 3 of 21 related merged or closed" in n for n in result.notes)


def test_another_keyword_never_removes_a_match():
    server = Server(opened=[pr(8, body="A symlink is by design.", paths=["src/other.py"])])
    assert [(e.id, e.level) for e in run(server).evidence] == [("#8", "medium")]
    assert [(e.id, e.level) for e in run(server, words=["symlink", "mount_mode"]).evidence] == [("#8", "info")]


def test_added_lines_of_a_rejected_pull_request():
    patch = "@@ -1,2 +1,3 @@\n x\n+# A symlink is by design.\n y"
    server = Server(
        closed=[pr(8, state="CLOSED", body="Docs.", paths=[FILE])], patches={8: [{"filename": FILE, "patch": patch}]}
    )
    ev = run(server).evidence[0]
    assert (ev.id, ev.level) == ("#8", "strong")
    assert "text it adds to mounts.py" in ev.reasons[1]


def test_separate_changes_are_not_read_as_one_sentence():
    patch = "@@ -2 +2 @@\n+Resolve the symlink\n x\n@@ -600 +600 @@\n+This other case is by design.\n x"
    changed = [{"filename": "docs/security.md", "patch": patch}]
    server = Server(opened=[pr(8, title="Symlink notes", paths=["docs/security.md"])], patches={8: changed})
    result = run(server, files=())
    assert any("/pulls/8/files" in line for line in server.sent)
    assert result.status == "none"


@pytest.mark.parametrize(
    "text",
    [
        "A symlink here is not intended.",
        "This symlink isn't by design.",
        "A symlink is *not* intended.",
        "A symlink isn\u2019t by design.",
        "This symlink is __not__ by design.",
    ],
)
def test_negated_intention_is_a_known_gap(text):
    hit = discussion.read_text(text, discussion.Hints([FILE], [], ["symlink"]), here=True)
    assert hit.kind == "limit"


def test_must_in_ordinary_prose_does_not_hide_a_later_phrase():
    hints = discussion.Hints([], [], ["symlink"])
    hit = discussion.read_text("You must know a symlink is by design.", hints, here=True)
    assert (hit.kind, hit.cue) == ("intended", "by design")


def test_one_hint_is_never_strong():
    one = discussion.Hints([], ["close_file"], [])
    assert discussion.read_text("The close_file call is by design.", one, here=False).level == "medium"
    same = discussion.Hints([], [], ["symlink", "Symlink", " SYMLINK "])
    assert discussion.read_text("Symlink is by design.", same, here=False).level == "medium"


def test_an_advisory_id_outranks_loose_security_words():
    server = Server(closed=[
        pr(8, state="MERGED", body="Security cleanup for the parser.", paths=[FILE], comments=["See CVE-2026-1234."])
    ])  # fmt: skip
    assert run(server).evidence[0].level == "medium"


def test_unrelated_security_talk_is_not_listed_without_a_token():
    server = Server(opened=[pr(8, body="This is an ordinary security change.")])
    assert run(server, files=(), token=None).status == "none"


def test_private_words_are_never_sent():
    server = Server(opened=[pr(4, body=f"{SECRET} is by design", paths=[FILE])])
    result = run(server, words=[SECRET], functions=["do_secret_thing"])
    assert result.level == "strong"
    assert not any(SECRET in line or "do_secret_thing" in line for line in server.sent)


def test_requests_for_documents_do_not_depend_on_the_words():
    docs = {f"guide/{i:03}.md": "text" for i in range(80)} | {"zebra_option.md": "text", "walrus.md": "text"}
    asked = []
    for word in ("zebra_option", "walrus"):
        server = Server(docs={"acme/docs": docs})
        run(server, words=[word], docs="acme/docs")
        asked.append(server.sent)
    assert asked[0] == asked[1]


def test_unread_discussions_are_an_error_not_none(monkeypatch):
    monkeypatch.setattr(pulls.time, "sleep", lambda s: None)
    server = Server()
    server.refuse = [httpx.Response(403, text="secondary rate limit") for _ in range(9)]
    result = run(server)
    assert result.status == "error"
    assert "Not everything was read" in result.summary


def test_waits_once_on_the_per_minute_limit(monkeypatch):
    waits = []
    monkeypatch.setattr(pulls.time, "sleep", waits.append)
    server = Server(opened=[pr(5, body="A symlink is by design.", paths=[FILE])])
    server.refuse = [httpx.Response(403, headers={"retry-after": "7"}, text="secondary rate limit")]
    assert run(server).evidence[0].id == "#5"
    assert waits == [7]


def test_hourly_limit_is_not_waited_for(monkeypatch):
    monkeypatch.setattr(pulls.time, "sleep", lambda s: pytest.fail("must not wait"))
    server = Server()
    server.refuse = [httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, text="rate limit")]
    listing = pulls.index(server.http(), REPO, "OPEN", 10)
    assert "rate limit" in listing.gap


def test_big_or_cut_off_answers_are_asked_again_in_smaller_pages():
    server = Server(opened=[pr(n) for n in range(1, 41)])
    timeout = {"data": None, "errors": [{"message": "Something went wrong"}]}
    server.refuse = [
        httpx.Response(502, text="<html>"),
        httpx.Response(200, text='{"data": {"repos'),
        httpx.Response(200, json=timeout),
    ]
    listing = pulls.index(server.http(), REPO, "OPEN", 100)
    assert (len(listing.pulls), listing.total, listing.gap) == (40, 40, "")
    sizes = [json.loads(line.split(" ", 1)[1])["variables"]["size"] for line in server.sent]
    assert sizes == [50, 25, 12, 6, 6, 6, 6, 6, 6, 6]


def test_paging_that_does_not_advance_stops():
    server = Server()
    page = {"totalCount": 9, "pageInfo": {"hasNextPage": True, "endCursor": "X"}, "nodes": []}
    server.graphql = lambda body: httpx.Response(200, json={"data": {"repository": {"pullRequests": page}}})
    assert "did not advance" in pulls.index(server.http(), REPO, "OPEN", 100).gap
    assert len(server.sent) == 1


def test_one_unreadable_pull_request_does_not_take_the_others_with_it():
    server = Server(opened=[pr(n, body="symlink", paths=[FILE], comments=["by design: symlink"]) for n in (1, 2, 3)])
    original = server.graphql

    def flaky(body):
        return httpx.Response(502) if "p2: pullRequest" in body["query"] else original(body)

    server.graphql = flaky
    result = run(server)
    assert {e.id: e.level for e in result.evidence} == {"#1": "strong", "#3": "strong", "#2": "medium"}
    assert "1 related open pull request could not be read" in result.summary


@pytest.mark.parametrize("part", ["/pulls/8/files", "/git/trees/", f"HEAD/{FILE}", "HEAD/SECURITY.md"])
def test_a_failed_read_is_an_error_unless_something_was_found(part):
    server = Server(opened=[pr(8, paths=[FILE])], files={FILE: "x\n", "SECURITY.md": "Hello there, reader.\n"})
    server.broken = (part, "/contents/")
    assert run(server).status == "error"
    server.opened.append(pr(9, body="A symlink is by design.", paths=[FILE]))
    result = run(server)
    assert (result.status, result.level) == ("found", "strong")
    assert "Not everything was read" in result.summary


@pytest.mark.parametrize("repository", [
    {"pullRequests": {"totalCount": "x", "pageInfo": None, "nodes": [None, 3, {"number": None, "files": [1]}]}},
    {"pullRequests": None, "object": 4},
    {"pullRequests": {"nodes": {"a": 1}}, "object": {"history": {"nodes": [{"associatedPullRequests": 7}]}}},
])  # fmt: skip
def test_malformed_answers_do_not_crash_the_run(repository):
    server = Server()
    server.graphql = lambda body: httpx.Response(200, json={"data": {"repository": repository}})
    finding = Finding(repo=REPO, version="1", files=[FILE], keywords=["symlink"])
    report = run_check(server.http(), finding, ("discussion", "route"))
    assert [r.check for r in report.results] == ["public_discussion", "where_to_report"]
    assert any("/graphql" in line for line in server.sent)
    assert report.results[0].status == "error"


@pytest.mark.parametrize("tree", [[None], {"a": 1}, [{"type": "blob"}]])
def test_malformed_file_list_keeps_what_was_found(tree):
    server = Server(opened=[pr(8, body="A symlink is by design.", paths=[FILE])])
    original = server.__call__

    def broken(request):
        return httpx.Response(200, json={"tree": tree}) if "/git/trees/" in str(request.url) else original(request)

    http = Http(use_cache=False, token="t", transport=httpx.MockTransport(broken))
    result = discussion.check(http, Finding(repo=REPO, version="1", files=[FILE], keywords=["symlink"]))
    assert result.evidence[0].id == "#8"


def test_unexpected_failure_in_one_step_keeps_the_others(monkeypatch):
    monkeypatch.setattr(discussion.Reading, "documents", lambda *a, **k: 1 / 0)
    result = run(Server(opened=[pr(8, body="A symlink is by design.", paths=[FILE])]))
    assert result.level == "strong"
    assert "unexpected data (ZeroDivisionError)" in result.summary


def test_empty_pull_request_objects_count_as_unread():
    server = Server(opened=[pr(8, body="symlink", paths=[FILE])])
    original = server.graphql

    def hollow(body):
        if "p8: pullRequest" in body["query"]:
            return httpx.Response(200, json={"data": {"repository": {"p8": {}}}})
        return original(body)

    server.graphql = hollow
    assert "1 related open pull request could not be read" in run(server).summary
    page = {"totalCount": 1, "pageInfo": {"hasNextPage": False}, "nodes": [None]}
    server.graphql = lambda body: httpx.Response(200, json={"data": {"repository": {"pullRequests": page}}})
    assert "could not be read" in pulls.index(server.http(), REPO, "OPEN", 10).gap


def test_private_repositories_are_not_read():
    server = Server(opened=[pr(8, body="A symlink is by design.", paths=[FILE])], docs={"acme/docs": {"a.md": "x"}})
    server.private = (REPO,)
    assert run(server).status == "skipped"
    server.private = ("acme/docs",)
    assert run(server, docs="acme/docs").status == "skipped"
    assert not any("graphql" in line or "/git/trees/" in line for line in server.sent)
    server.private, server.broken = (), (f"/repos/{REPO}",)
    assert run(server).status == "error"


def test_open_pull_request_linked_only_through_a_commit():
    many = [f"src/gen/{i}.py" for i in range(120)]
    big = pr(8, paths=many, comments=["A symlink is by design."])
    result = run(Server(opened=[big], linked=[(8, REPO)]))
    assert (result.evidence[0].id, result.evidence[0].level) == ("#8", "medium")
    assert any("changed more than 100 files" in n for n in result.notes)


def test_a_change_github_does_not_show_is_a_gap():
    server = Server(opened=[pr(8, paths=[FILE])], patches={8: [{"filename": FILE, "additions": 3}]})
    result = run(server)
    assert result.status == "error"
    assert "does not show the change of #8" in result.summary


def test_timeouts_are_asked_again_in_smaller_batches():
    server = Server(opened=[pr(n, body="symlink", paths=[FILE], comments=["by design: symlink"]) for n in range(1, 21)])
    original = server.graphql

    def slow(body):
        if body["variables"].get("size", 0) > 25 or body["query"].count(": pullRequest(") > 1:
            raise httpx.ReadTimeout("slow")
        return original(body)

    server.graphql = slow
    result = run(server)
    assert "Not everything" not in result.summary
    assert sum(e.level == "strong" for e in result.evidence) == 20


def test_file_names_with_special_characters():
    server = Server(files={FILE: "x\n", "docs/security#1 a.md": "A symlink mount_mode is by design.\n"})
    result = run(server, words=["symlink", "mount_mode"])
    assert result.evidence[0].title == "docs/security#1 a.md"
    assert result.evidence[0].url.endswith("docs/security%231%20a.md")


def test_only_a_file_is_given():
    server = Server(files={FILE: "# This is by design.\n"}, opened=[pr(8, title="Tidy", paths=[FILE])])
    result = run(server, words=())
    assert [(e.source, e.level) for e in result.evidence] == [("code", "medium")]


def test_security_document_that_describes_the_problem():
    text = "There is a security issue with symlink and mount_mode.\n"
    result = run(Server(files={FILE: "x\n", "SECURITY.md": text}), words=["symlink", "mount_mode"])
    assert [(e.source, e.level) for e in result.evidence] == [("docs", "medium")]


def test_anonymous_listing_failure_is_an_error():
    server = Server()
    server.broken = ("/pulls?",)
    assert run(server, token=None).status == "error"


def test_long_pull_requests_are_reported_as_read_in_part():
    server = Server(opened=[pr(8, paths=[FILE], comments=[f"note {i}" for i in range(60)])])
    assert any("read in part" in n for n in run(server).notes)


def test_cut_off_answers_are_not_cached(tmp_path):
    answers = [
        httpx.Response(200, text='{"data": {"a'),
        httpx.Response(200, text=""),
        httpx.Response(200, json={"ok": 1}),
        httpx.Response(200, json={"errors": [{"type": "RATE_LIMITED"}]}),
        httpx.Response(200, json={"data": 1}),
    ]
    http = Http(cache_dir=tmp_path, transport=httpx.MockTransport(lambda r: answers.pop(0)))
    url = "https://api.github.com/x"
    assert [http.get_json(url)[1] for _ in range(4)] == [None, None, {"ok": 1}, {"ok": 1}]
    assert "errors" in http.post_json("https://api.github.com/graphql", {})[1]
    assert http.post_json("https://api.github.com/graphql", {})[1] == {"data": 1}
    http.close()


def test_without_a_token_only_descriptions_are_read():
    server = Server(opened=[pr(11, body="A symlink in mounts.py is by design.")])
    result = run(server, token=None)
    assert result.evidence[0].id == "#11"
    assert any("GITHUB_TOKEN" in n for n in result.notes)
    assert not any("graphql" in line for line in server.sent)


def test_needs_hints_and_a_repository():
    assert run(Server(), files=(), words=()).status == "skipped"
    finding = Finding(package="widget", version="1.0", keywords=["x"])
    assert discussion.check(Server().http(), finding).status == "skipped"


@pytest.mark.parametrize("text", ["\n" * 65000, " \n" * 32000, "<!--" * 16000, "<details>" * 7000, "allow " * 11000])
def test_hostile_text_is_read_in_linear_time(text):
    hints = discussion.Hints([FILE], ["save"], ["symlink"])
    start = time.monotonic()
    discussion.read_text(text, hints, here=True)
    assert time.monotonic() - start < 1.0


def test_hidden_blocks_are_dropped_but_the_rest_is_kept():
    text = "One symlink rule.<!-- a bypass --> Two <details>x bypass</details> A symlink is by design. <!-- open"
    kept = " ".join(discussion.passages(text))
    assert "One symlink rule." in kept and "A symlink is by design." in kept
    assert "bypass" not in kept


def test_hostile_text_stays_text(capsys):
    body = "A symlink is by design \x1b[2J[link=https://evil.example]x[/link] | [a](https://evil.example)"
    server = Server(opened=[pr(12, title="one\ud800two [bold]", body=body, paths=[FILE])])
    result = run(server)
    assert "\x1b" not in " ".join(result.evidence[0].reasons)
    report = Report("0", "now", Finding(repo=REPO, version="1"), [result], [])
    output.to_terminal(report, Console(force_terminal=False, width=300))
    shown = capsys.readouterr().out
    assert "[link=https://evil.example]x[/link]" in shown  # shown as text, not turned into a link
    assert "onetwo [bold]" in shown
    markdown = output.to_markdown(report)
    assert "\\[a\\](https://evil.example)" in markdown
    for text in (shown, markdown, output.to_json(report)):
        text.encode("utf-8")


def test_a_failing_github_is_given_up_after_a_few_tries():
    many = [pr(n, body="symlink", paths=[FILE]) for n in range(1, 60)]
    server = Server(opened=many, closed=[pr(n, state="MERGED", paths=[FILE]) for n in range(100, 160)])
    original = server.graphql
    server.graphql = lambda body: httpx.Response(504) if ": pullRequest(" in body["query"] else original(body)
    result = run(server)
    assert sum("p1: pullRequest" in s or ": pullRequest(" in s for s in server.sent) < 20
    assert "could not be read" in result.summary


def test_waiting_has_a_limit_for_the_whole_run(monkeypatch):
    waits = []
    monkeypatch.setattr(pulls.time, "sleep", waits.append)
    server = Server(opened=[pr(n, paths=[FILE]) for n in range(1, 400)])
    original, turn = server.graphql, iter(range(10_000))
    limit = httpx.Response(403, text="secondary rate limit")
    server.graphql = lambda body: limit if next(turn) % 2 == 0 else original(body)
    run(server)
    assert sum(waits) <= pulls.MAX_WAIT


def test_a_long_retry_after_is_not_waited_for(monkeypatch):
    monkeypatch.setattr(pulls.time, "sleep", lambda s: pytest.fail("must not wait"))
    server = Server()
    server.refuse = [httpx.Response(403, headers={"retry-after": "3600"}, text="secondary rate limit")]
    assert "rate limit" in pulls.index(server.http(), REPO, "OPEN", 10).gap


def test_changes_are_not_asked_for_again_after_the_limit():
    server = Server(opened=[pr(n, paths=[FILE]) for n in range(1, 30)])
    original = server.__class__.__call__

    def refuse(request):
        if "/files" in str(request.url):
            server.sent.append(str(request.url))
            return httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, text="rate limit")
        return original(server, request)

    http = Http(use_cache=False, token="t", transport=httpx.MockTransport(refuse))
    result = discussion.check(http, Finding(repo=REPO, version="1", files=[FILE], keywords=["symlink"]))
    assert result.status == "error"
    assert sum(s.endswith("/files?per_page=100") for s in server.sent) == 1


def test_a_listed_file_that_is_missing_is_a_gap():
    server = Server(files={FILE: "# A symlink is by design.\n"})
    original = server.__class__.__call__

    def moved(request):
        return httpx.Response(404) if f"HEAD/{FILE}" in str(request.url) else original(server, request)

    http = Http(use_cache=False, token="t", transport=httpx.MockTransport(moved))
    result = discussion.check(http, Finding(repo=REPO, version="1", files=[FILE], keywords=["symlink"]))
    assert result.status == "error"
    assert "1 affected file could not be read" in result.summary


def test_texts_that_only_name_the_hints_are_listed_last():
    body = "Each symlink was followed outside the root when mount_mode was rw."
    server = Server(
        closed=[pr(3, title="Resolve symlink before applying mount_mode", body=body, state="MERGED", paths=["a.py"])],
        files={FILE: "x = 1\n", "SECURITY.md": "Symlink traversal is a security problem we know about.\n"},
    )
    result = run(server, words=("symlink", "mount_mode"))
    assert (result.status, result.level) == ("found", "info")
    assert {e.id for e in result.evidence} == {"#3", "SECURITY.md"}


def test_short_hints_are_named_and_short_korean_words_count():
    server = Server(opened=[pr(4, body="권한 s3 can still bypass", paths=[FILE])])
    result = run(server, words=("s3", "권한", "symlink"))
    assert result.level == "strong"
    assert any("s3" in n and "Too short" in n for n in result.notes)


def test_method_calls_name_the_function():
    server = Server(opened=[pr(4, body="`self.resolve_mount()` can still follow links out of the root.")])
    assert run(server, words=(), functions=("resolve_mount",)).evidence[0].level == "medium"


def test_a_gap_is_not_called_intended():
    text = "There is no permission check, so a guest can still follow a symlink."
    assert discussion._cue(text)[0] == "limit"
    assert discussion._cue("By design, a guest can still follow a symlink.")[0] == "intended"


def test_folded_sections_of_documents_are_read():
    text = "<details><summary>Scope</summary>\n\nA symlink in a mount is out of scope.\n\n</details>\n"
    server = Server(files={FILE: "x = 1\n", "SECURITY.md": text})
    assert run(server).evidence[0].id == "SECURITY.md"


def test_an_unknown_documents_repository_is_a_gap():
    server = Server(opened=[pr(9, body="A symlink is by design.", paths=[FILE])])
    result = run(server, docs="acme/typo")
    assert result.status == "found"
    assert "acme/typo was not found" in result.summary


@pytest.mark.parametrize(("text", "kind"), [
    ("A symlink bypass is not a vulnerability.", "intended"),
    ("It is allowed when mounted; this is by design, and links can still be followed.", "intended"),
    ("Allowed when mounted, so links can still be followed.", "limit"),
    ("Following a symlink is allowed by design when mounted, so a guest can still use it.", "intended"),
])  # fmt: skip
def test_which_phrase_of_a_sentence_counts(text, kind):
    assert discussion._cue(text)[0] == kind


def test_a_telling_phrase_ranks_above_pull_requests_that_only_name_the_hints():
    loose = [pr(n, title=f"Move symlink and mount_mode {n}", state="MERGED", paths=["a.py"]) for n in range(10, 40)]
    telling = pr(5, body="A symlink can still escape the root.", state="MERGED", paths=["b.py"])
    others = [pr(n, state="MERGED", paths=["c.py"]) for n in range(100, 400)]  # so that the words are not too common
    result = run(Server(closed=[*loose, telling, *others]), words=("symlink", "mount_mode"))
    assert result.evidence[0].id == "#5"


def test_a_loose_match_does_not_hide_that_github_failed():
    server = Server(files={FILE: "x = 1\n", "SECURITY.md": "Symlink traversal is a security problem we know about.\n"})
    server.graphql = lambda body: httpx.Response(502)
    result = run(server)
    assert (result.status, result.level) == ("error", "info")
    assert result.evidence


def test_a_short_function_name_is_not_a_file_extension():
    hints = discussion.Hints([], ["lock"], [])
    assert not hints.words("poetry.lock is out of scope")
    assert hints.words("self.lock() is out of scope") == ["lock"]


def test_a_failed_file_list_keeps_the_rest():
    server = Server(opened=[pr(5, body="A symlink is by design.", paths=[FILE])])
    seen = []

    def flaky(request):
        if "/git/trees/" in str(request.url):
            seen.append(1)
            if len(seen) == 2:
                raise httpx.ReadTimeout("slow")
        return Server.__call__(server, request)

    http = Http(use_cache=False, token="t", transport=httpx.MockTransport(flaky))
    result = discussion.check(http, Finding(repo=REPO, version="1", files=[FILE], keywords=["symlink"]))
    assert (result.status, result.level) == ("found", "strong")
    assert "could not be listed" in result.summary
