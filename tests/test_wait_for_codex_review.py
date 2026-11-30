import json
import os
import shutil
import subprocess
from pathlib import Path
from textwrap import dedent
from unittest.mock import Mock, call

import pytest

from scripts import wait_for_codex_review as gate

REPOSITORY = "owner/example"
HEAD = "148f3c44faca98106022c914396368267f61199d"
OLD_HEAD = "b" * 40
PULL_PATH = f"/repos/{REPOSITORY}/pulls/42"
COMMENTS_PATH = f"/repos/{REPOSITORY}/issues/42/comments"
GRAPHQL_URL = "https://api.github.com/graphql"
WORKFLOW_PATH = Path(__file__).resolve().parents[1] / ".github/workflows/auto-merge.yml"
# Raw issue comment fields from this repository's clean review on PR #21.
CLEAN_SUMMARY = {
    "id": 7264617457,
    "user": {"login": "chatgpt-codex-connector[bot]", "type": "Bot"},
    "performed_via_github_app": {"slug": "chatgpt-codex-connector"},
    "updated_at": "2026-11-29T23:39:43Z",
    "body": (
        "<!-- codex-pull-request-review-summary -->\n"
        '<!-- codex-review-state:v1 {"code_review":{"commit_sha":"148f3c44faca98106022c914396368267f61199d",'
        '"has_any_findings":false,"has_unresolved_findings":false,"status":"completed"},'
        '"security_review":{"commit_sha":null,"has_any_findings":null,"has_unresolved_findings":null,'
        '"status":null}} -->\n\n'
        "<details>\n<summary><strong>Codex Review Summary</strong>: ✅ Completed</summary>\n"
    ),
}


@pytest.fixture
def api(monkeypatch):
    responses = {
        PULL_PATH: {"head": {"sha": HEAD}, "state": "open", "draft": False},
        COMMENTS_PATH: [],
    }
    request = Mock(side_effect=lambda path: responses[path.split("?")[0]])
    monkeypatch.setattr(gate, "github_get", request)
    return responses


@pytest.fixture(autouse=True)
def event(monkeypatch, tmp_path):
    event_file = tmp_path / "event.json"
    event_file.write_text(json.dumps({"pull_request": {"number": 42, "head": {"sha": HEAD}}}))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_file))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPOSITORY)
    monkeypatch.delenv("RESOLVE_CODEX_THREADS", raising=False)


@pytest.fixture
def clock(monkeypatch):
    now = 0

    def advance(seconds):
        nonlocal now
        now += seconds

    sleep = Mock(side_effect=advance)
    monkeypatch.setattr(gate.time, "monotonic", lambda: now)
    monkeypatch.setattr(gate.time, "sleep", sleep)
    return sleep


def test_clean_codex_summary_for_current_head_passes(api, clock):
    api[COMMENTS_PATH] = [CLEAN_SUMMARY]
    assert gate.main() == 0
    clock.assert_not_called()


@pytest.mark.parametrize("comments", [
    [],
    [{**CLEAN_SUMMARY, "body": CLEAN_SUMMARY["body"].replace(HEAD, OLD_HEAD)}],
    [{**CLEAN_SUMMARY, "body": CLEAN_SUMMARY["body"].replace(HEAD, HEAD[:10])}],
    [{**CLEAN_SUMMARY, "body": CLEAN_SUMMARY["body"].replace('"completed"', '"running"')}],
    [{**CLEAN_SUMMARY, "body": CLEAN_SUMMARY["body"].replace('"has_any_findings":false,', "")}],
    [{**CLEAN_SUMMARY, "body": CLEAN_SUMMARY["body"].replace('"has_any_findings":false', '"has_any_findings":0')}],
    [{**CLEAN_SUMMARY, "body": CLEAN_SUMMARY["body"].replace('{"code_review":', 'bad json:')}],
    [{**CLEAN_SUMMARY, "user": {"login": "someone-else"}}],
    [{**CLEAN_SUMMARY, "performed_via_github_app": None}],
])
def test_unbound_or_missing_clean_summary_fails_check(api, clock, capsys, comments):
    api[COMMENTS_PATH] = comments
    # Even a later thumbs-up on the PR cannot identify the reviewed revision.
    api[f"/repos/{REPOSITORY}/issues/42/reactions"] = [{
        "user": {"login": gate.CODEX_LOGIN}, "content": "+1", "created_at": "2026-11-29T12:00:01Z",
    }]
    assert gate.main() == 1
    assert clock.call_count == 40
    assert "Timed out" in capsys.readouterr().out
    assert all("/reactions" not in call.args[0] for call in gate.github_get.call_args_list)


@pytest.mark.parametrize("field", ["has_any_findings", "has_unresolved_findings"])
def test_current_head_findings_fail_even_if_an_older_summary_was_clean(api, clock, field):
    newer = {
        **CLEAN_SUMMARY,
        "id": CLEAN_SUMMARY["id"] + 1,
        "updated_at": "2026-11-29T23:40:43Z",
        "body": CLEAN_SUMMARY["body"].replace(f'"{field}":false', f'"{field}":true'),
    }
    api[COMMENTS_PATH] = [CLEAN_SUMMARY, newer]
    assert gate.main() == 1
    clock.assert_not_called()


def test_current_security_findings_fail_even_if_code_review_is_clean(api, clock):
    api[COMMENTS_PATH] = [{
        **CLEAN_SUMMARY,
        "body": CLEAN_SUMMARY["body"].replace('"commit_sha":null', f'"commit_sha":"{HEAD}"')
        .replace('"has_any_findings":null', '"has_any_findings":true'),
    }]
    assert gate.main() == 1
    clock.assert_not_called()


def test_waits_for_running_summary_to_be_updated(api, clock):
    api[COMMENTS_PATH] = [{**CLEAN_SUMMARY, "body": CLEAN_SUMMARY["body"].replace('"completed"', '"running"')}]
    advance = clock.side_effect

    def complete(seconds):
        advance(seconds)
        api[COMMENTS_PATH] = [CLEAN_SUMMARY]

    clock.side_effect = complete
    assert gate.main() == 0
    clock.assert_called_once_with(30)


@pytest.mark.parametrize("pull_change", [{"head": {"sha": OLD_HEAD}}, {"draft": True}, {"state": "closed"}])
def test_changed_pr_fails_check(api, clock, pull_change):
    api[PULL_PATH].update(pull_change)
    api[COMMENTS_PATH] = [CLEAN_SUMMARY]
    assert gate.main() == 1
    clock.assert_not_called()


def test_head_changed_during_review_lookup_fails_check(api, monkeypatch):
    api[COMMENTS_PATH] = [CLEAN_SUMMARY]
    get = gate.github_get

    def update_head(path):
        if path.startswith(f"{COMMENTS_PATH}?"):
            api[PULL_PATH]["head"]["sha"] = OLD_HEAD
        return get(path)

    monkeypatch.setattr(gate, "github_get", update_head)
    assert gate.main() == 1


@pytest.fixture
def graphql(monkeypatch):
    monkeypatch.setenv("GITHUB_GRAPHQL_URL", GRAPHQL_URL)
    monkeypatch.setenv("RESOLVE_CODEX_THREADS", "true")
    request = Mock()
    monkeypatch.setattr(gate, "github_request", request)
    return request


def thread(thread_id, author, *, resolved=False, replies=(), reply_to=None):
    return {
        "id": thread_id,
        "isResolved": resolved,
        "comments": {"nodes": [
            {"author": author, "replyTo": reply_to},
            *({"author": entry, "replyTo": {"id": thread_id}} for entry in replies),
        ]},
    }


def thread_page(threads, *, next_cursor=None, head=HEAD):
    return {"data": {"repository": {"pullRequest": {
        "headRefOid": head,
        "reviewThreads": {
            "nodes": threads,
            "pageInfo": {"hasNextPage": next_cursor is not None, "endCursor": next_cursor},
        },
    }}}}


def test_clean_gate_resolves_only_threads_opened_by_codex(api, graphql):
    api[COMMENTS_PATH] = [CLEAN_SUMMARY]
    codex = {"__typename": "Bot", "login": "chatgpt-codex-connector"}
    human = {"__typename": "User", "login": "chatgpt-codex-connector"}
    other_bot = {"__typename": "Bot", "login": "other-bot"}
    graphql.side_effect = [
        thread_page([
            thread("codex-1", codex, replies=[human]),
            thread("human", human, replies=[codex]),
            thread("bot-reply-without-root", codex, reply_to={"id": "missing-root"}),
            thread("other-bot", other_bot),
            thread("missing-author", None),
            thread("resolved-codex", codex, resolved=True),
        ], next_cursor="next-page"),
        thread_page([thread("codex-2", {**codex, "login": "chatgpt-codex-connector[bot]"})]),
        {"data": {"resolveReviewThread": {"thread": {"id": "codex-1", "isResolved": True}}}},
        {"data": {"resolveReviewThread": {"thread": {"id": "codex-2", "isResolved": True}}}},
    ]

    assert gate.main() == 0
    assert "comments(first: 1)" in gate.REVIEW_THREADS_QUERY
    assert "resolveReviewThread(input: {threadId: $threadId})" in gate.RESOLVE_THREAD_MUTATION
    query_variables = {"owner": "owner", "repo": "example", "number": 42}
    assert graphql.call_args_list == [
        call(
            GRAPHQL_URL,
            json.dumps({"query": query, "variables": variables}).encode("utf-8"),
            token_env="AUTOMERGE_TOKEN" if query == gate.RESOLVE_THREAD_MUTATION else "GH_TOKEN",
        )
        for query, variables in [
            (gate.REVIEW_THREADS_QUERY, {**query_variables, "cursor": None}),
            (gate.REVIEW_THREADS_QUERY, {**query_variables, "cursor": "next-page"}),
            (gate.RESOLVE_THREAD_MUTATION, {"threadId": "codex-1"}),
            (gate.RESOLVE_THREAD_MUTATION, {"threadId": "codex-2"}),
        ]
    ]


def test_failed_review_does_not_resolve_threads(api, graphql):
    api[COMMENTS_PATH] = [{
        **CLEAN_SUMMARY, "body": CLEAN_SUMMARY["body"].replace('"has_any_findings":false', '"has_any_findings":true'),
    }]
    assert gate.main() == 1
    graphql.assert_not_called()


def test_changed_head_does_not_resolve_threads(api, graphql):
    api[COMMENTS_PATH] = [CLEAN_SUMMARY]
    graphql.return_value = thread_page([], head=OLD_HEAD)
    assert gate.main() == 1
    graphql.assert_called_once()


def test_head_change_before_mutation_stops_resolution(api, graphql):
    api[COMMENTS_PATH] = [CLEAN_SUMMARY]

    def update_head(*_, **__):
        api[PULL_PATH]["head"]["sha"] = OLD_HEAD
        return thread_page([thread("codex", {"__typename": "Bot", "login": "chatgpt-codex-connector"})])

    graphql.side_effect = update_head
    assert gate.main() == 1
    graphql.assert_called_once()


def test_fork_gate_reports_review_result_without_mutating_threads(api, graphql, monkeypatch):
    api[COMMENTS_PATH] = [CLEAN_SUMMARY]
    monkeypatch.setenv("RESOLVE_CODEX_THREADS", "false")
    assert gate.main() == 0
    graphql.assert_not_called()


@pytest.mark.parametrize("response", [
    {"errors": [{"message": "Forbidden"}]},
    {"data": {"resolveReviewThread": {"thread": {"id": "codex", "isResolved": False}}}},
])
def test_failed_mutation_fails_check(api, graphql, response):
    api[COMMENTS_PATH] = [CLEAN_SUMMARY]
    graphql.side_effect = [
        thread_page([thread("codex", {"__typename": "Bot", "login": "chatgpt-codex-connector"})]),
        response,
    ]
    with pytest.raises(RuntimeError, match="review thread"):
        gate.main()


def test_ready_for_review_and_synchronize_trigger_workflow():
    workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
    events = workflow.split("  pull_request:\n", 1)[1].split("\n\n", 1)[0]
    types = events.split("[", 1)[1].split("]", 1)[0].split(", ")
    assert {"opened", "reopened", "ready_for_review", "synchronize"} <= set(types)


def test_gate_runs_independently_of_auto_merge_and_propagates_failures():
    workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
    auto_merge, required_check = workflow.split("\n  auto-merge:\n", 1)[1].split("\n  codex-review:\n", 1)
    for job in (auto_merge, required_check):
        assert "    needs:" not in job
        assert "continue-on-error" not in job
    assert "    if:" not in required_check
    assert "run: python scripts/wait_for_codex_review.py\n" in required_check
    assert "contents: read" in required_check
    assert "pull-requests: read" in required_check
    assert "RESOLVE_CODEX_THREADS: ${{ github.event.pull_request.head.repo.full_name == github.repository }}" in required_check
    for job in (auto_merge, required_check):
        assert "GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}" in job
        assert "secrets.AUTOMERGE_TOKEN" in job
    assert 'GH_TOKEN="$AUTOMERGE_TOKEN" gh pr merge --auto --squash' in auto_merge
    assert "wait_for_codex_review.py" not in auto_merge


@pytest.mark.parametrize("required_checks", ["ci\ncodex-review", "ci"])
def test_auto_merge_requires_branch_protection_but_does_not_wait_for_approval(required_checks):
    if os.name == "nt":
        git = shutil.which("git")
        bash = Path(git).resolve().parents[1] / "bin/bash.exe" if git else None
        if not bash or not bash.is_file():
            pytest.skip("Git Bash is unavailable")
    else:
        bash = "bash"

    workflow = WORKFLOW_PATH.read_text(encoding="utf-8")
    command = workflow.split("        run: |\n", 1)[1].split("\n\n", 1)[0]
    stub = """
    gh() {
      case "$1" in
        api) [ "$GH_TOKEN" = read-token ] || return 3; printf '%s\\n' "$REQUIRED_CHECKS" ;;
        pr) [ "$GH_TOKEN" = write-token ] || return 3; printf '%s\\n' "$*" ;;
        *) return 2 ;;
      esac
    }
    """
    result = subprocess.run(
        [bash, "-e", "-c", dedent(stub) + dedent(command)],
        env={**os.environ, "GH_TOKEN": "read-token", "AUTOMERGE_TOKEN": "write-token",
             "REQUIRED_CHECKS": required_checks, "BASE_REF": "main",
             "GITHUB_REPOSITORY": REPOSITORY, "PR_URL": "https://github.com/owner/example/pull/42"},
        capture_output=True,
        text=True,
        check=False,
    )
    if "codex-review" in required_checks:
        assert result.returncode == 0
        assert result.stdout == "pr merge --auto --squash https://github.com/owner/example/pull/42\n"
    else:
        assert result.returncode == 1
        assert "Require the codex-review check" in result.stdout
        assert "pr merge" not in result.stdout
