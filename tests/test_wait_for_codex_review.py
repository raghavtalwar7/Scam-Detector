import json
import os
import shutil
import subprocess
from pathlib import Path
from textwrap import dedent
from unittest.mock import Mock

import pytest

from scripts import wait_for_codex_review as gate

REPOSITORY = "owner/example"
HEAD = "a" * 40
OLD_HEAD = "b" * 40
PULL_PATH = f"/repos/{REPOSITORY}/pulls/42"
REVIEWS_PATH = f"{PULL_PATH}/reviews"
WORKFLOW_PATH = Path(__file__).resolve().parents[1] / ".github/workflows/auto-merge.yml"


@pytest.fixture
def api(monkeypatch):
    responses = {
        PULL_PATH: {"head": {"sha": HEAD}, "state": "open", "draft": False},
        REVIEWS_PATH: [],
        f"{REVIEWS_PATH}/7/comments": [],
        f"{REVIEWS_PATH}/8/comments": [],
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


def review(review_id=7, *, head=HEAD, login=gate.CODEX_LOGIN, state="APPROVED", body=""):
    return {"id": review_id, "user": {"login": login}, "commit_id": head, "state": state, "body": body}


def test_codex_approval_for_current_head_passes(api, clock):
    api[REVIEWS_PATH] = [review(head=OLD_HEAD, state="CHANGES_REQUESTED"), review(8)]
    assert gate.main() == 0
    clock.assert_not_called()


@pytest.mark.parametrize("reviews", [
    [], [review(head=OLD_HEAD)], [review(login="someone-else")],
    [review(state="COMMENTED")], [review(state="DISMISSED")], [review(state="PENDING")],
])
def test_unbound_or_missing_approval_fails_check(api, clock, capsys, reviews):
    api[REVIEWS_PATH] = reviews
    # Even a later thumbs-up on the PR cannot identify the reviewed revision.
    api[f"/repos/{REPOSITORY}/issues/42/reactions"] = [{
        "user": {"login": gate.CODEX_LOGIN}, "content": "+1", "created_at": "2026-11-29T12:00:01Z",
    }]
    assert gate.main() == 1
    assert clock.call_count == 40
    assert "Timed out" in capsys.readouterr().out
    assert all("/reactions" not in call.args[0] for call in gate.github_get.call_args_list)


@pytest.mark.parametrize(("state", "body", "comments"), [
    ("COMMENTED", "Codex found a bug.", []),
    ("COMMENTED", "", [{"id": 9, "body": "Inline finding."}]),
    ("CHANGES_REQUESTED", "", []),
])
def test_findings_fail_check_even_with_current_approval(api, clock, state, body, comments):
    api[REVIEWS_PATH] = [review(), review(8, state=state, body=body)]
    api[f"{REVIEWS_PATH}/8/comments"] = comments
    assert gate.main() == 1
    clock.assert_not_called()


@pytest.mark.parametrize("pull_change", [{"head": {"sha": OLD_HEAD}}, {"draft": True}, {"state": "closed"}])
def test_changed_pr_fails_check(api, clock, pull_change):
    api[PULL_PATH].update(pull_change)
    api[REVIEWS_PATH] = [review()]
    assert gate.main() == 1
    clock.assert_not_called()


def test_head_changed_during_review_lookup_fails_check(api, monkeypatch):
    api[REVIEWS_PATH] = [review()]
    get = gate.github_get

    def update_head(path):
        if path.startswith(f"{REVIEWS_PATH}?"):
            api[PULL_PATH]["head"]["sha"] = OLD_HEAD
        return get(path)

    monkeypatch.setattr(gate, "github_get", update_head)
    assert gate.main() == 1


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
    assert "gh pr merge --auto --squash" in auto_merge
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
        api) printf '%s\\n' "$REQUIRED_CHECKS" ;;
        pr) printf '%s\\n' "$*" ;;
        *) return 2 ;;
      esac
    }
    """
    result = subprocess.run(
        [bash, "-e", "-c", dedent(stub) + dedent(command)],
        env={**os.environ, "REQUIRED_CHECKS": required_checks, "BASE_REF": "main",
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
        assert "pr merge" not in result.stdout
