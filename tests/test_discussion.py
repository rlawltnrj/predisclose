"""Public-discussion check against canned responses. No network is used."""

import json
import time

import httpx
import pytest

from predisclose.checks import discussion
from predisclose.http import Http, RateLimited
from predisclose.models import Finding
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
    """Answers like GitHub for one repository and keeps every request it saw."""

    def __init__(self, opened=(), closed=(), linked=(), files=None, patches=None):
        self.opened, self.closed, self.linked = list(opened), list(closed), list(linked)
        self.files = files or {FILE: "x = 1\n"}
        self.patches = patches or {}
        self.sent: list[str] = []
        self.refuse: list[httpx.Response] = []

    def http(self, token="t"):
        return Http(use_cache=False, token=token, transport=httpx.MockTransport(self))

    def __call__(self, request):
        url = str(request.url)
        self.sent.append(url + " " + request.content.decode())
        if url == "https://api.github.com/graphql":
            return self.refuse.pop(0) if self.refuse else self.graphql(json.loads(request.content))
        if "/git/trees/" in url:
            return httpx.Response(200, json={"tree": [{"path": p, "type": "blob"} for p in self.files]})
        if url.startswith("https://raw.githubusercontent.com/"):
            path = url.split("/HEAD/", 1)[-1]
            return httpx.Response(200, text=self.files[path]) if path in self.files else httpx.Response(404)
        if "/pulls/" in url:
            number = int(url.split("/pulls/")[1].split("/")[0])
            return httpx.Response(200, json=self.patches.get(number, []))
        if "/pulls?" in url:
            return httpx.Response(200, json=[
                {"number": p["number"], "title": p["title"], "html_url": p["url"], "draft": p["isDraft"],
                 "created_at": p["createdAt"], "body": p["body"]} for p in self.opened])  # fmt: skip
        return httpx.Response(404, json={})

    def graphql(self, body):
        query = body["query"]
        if "history(" in query:
            nodes = [{"associatedPullRequests": {"nodes": [{"number": n}]}} for n in self.linked]
            repo = {"object": {"history": {"nodes": nodes}}}
        elif "states: [OPEN]" in query or "states: [MERGED, CLOSED]" in query:
            found = self.opened if "states: [OPEN]" in query else self.closed
            slim = [{k: v for k, v in p.items() if k not in ("comments", "reviews")} for p in found]
            repo = {"pullRequests": {"totalCount": len(slim), "pageInfo": {"hasNextPage": False}, "nodes": slim}}
        else:
            repo = {f"p{p['number']}": p for p in [*self.opened, *self.closed] if f"p{p['number']}:" in query}
        return httpx.Response(200, json={"data": {"repository": repo}})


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
    server = Server(linked=[10])
    server.closed = [old]
    original = server.graphql

    def hidden(body):
        if "MERGED, CLOSED" in body["query"]:
            empty = {"pullRequests": {"totalCount": 0, "pageInfo": {"hasNextPage": False}, "nodes": []}}
            return httpx.Response(200, json={"data": {"repository": empty}})
        return original(body)

    server.graphql = hidden
    assert run(server).evidence[0].id == "#10"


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
    assert "No passage matches" in result.summary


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


def test_common_words_are_dropped_and_the_affected_file_is_read_first(monkeypatch):
    monkeypatch.setattr(discussion, "MAX_PAST", 3)
    noise = [pr(100 + i, state="MERGED", body="acmesuite: symlink bypass", paths=["src/x.py"]) for i in range(40)]
    fix = pr(50, state="MERGED", body="acmesuite: resolve the mount_mode target.", paths=[FILE])
    result = run(Server(closed=[*noise, fix]), words=["acmesuite", "mount_mode"])
    assert [e.id for e in result.evidence] == ["#50"]
    assert any("Too common" in n and "acmesuite" in n for n in result.notes)
    result = run(Server(closed=[*noise[:20], fix]), words=["symlink", "mount_mode"])
    assert result.evidence[0].id == "#50"


def test_private_words_are_never_sent():
    server = Server(opened=[pr(4, body=f"{SECRET} is by design", paths=[FILE])])
    result = run(server, words=[SECRET], functions=["do_secret_thing"])
    assert result.level == "strong"
    assert not any(SECRET in line or "do_secret_thing" in line for line in server.sent)


def test_unread_discussions_are_an_error_not_none(monkeypatch):
    monkeypatch.setattr(pulls.time, "sleep", lambda s: None)
    server = Server()
    server.refuse = [httpx.Response(403, text="secondary rate limit") for _ in range(9)]
    result = run(server)
    assert result.status == "error"
    assert "not fully read" in result.summary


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
    with pytest.raises(RateLimited):
        pulls.index(server.http(), REPO, "OPEN", 10)


def test_big_or_cut_off_answers_are_asked_again_in_smaller_pages():
    server = Server(opened=[pr(6, body="A symlink is by design.", paths=[FILE])])
    server.refuse = [httpx.Response(502, text="<html>"), httpx.Response(200, text='{"data": {"repos')]
    listed, total = pulls.index(server.http(), REPO, "OPEN", 10)
    assert (len(listed), total) == (1, 1)
    sizes = [json.loads(line.split(" ", 1)[1])["variables"]["size"] for line in server.sent]
    assert sizes == [50, 25, 12]


def test_cut_off_answers_are_not_cached(tmp_path):
    answers = [httpx.Response(200, text='{"data": {"a'), httpx.Response(200, json={"ok": 1})]
    http = Http(cache_dir=tmp_path, transport=httpx.MockTransport(lambda r: answers.pop(0)))
    assert http.get_json("https://api.github.com/x") == (200, None)
    assert http.get_json("https://api.github.com/x") == (200, {"ok": 1})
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


def test_hostile_text_stays_text():
    body = "A symlink is by design \x1b[2J[link=https://evil.example]x[/link] | <script>"
    ev = run(Server(opened=[pr(12, body=body, paths=[FILE])])).evidence[0]
    assert "\x1b" not in " ".join(ev.reasons)
