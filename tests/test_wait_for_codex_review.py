import json
from unittest.mock import Mock

import pytest

from scripts import wait_for_codex_review as gate

REPOSITORY = "owner/example"
HEAD = "a" * 40
PULL_PATH = f"/repos/{REPOSITORY}/pulls/42"
REACTIONS_PATH = f"/repos/{REPOSITORY}/issues/42/reactions"
PR_URL = "https://github.com/owner/example/pull/42"


@pytest.fixture
def api(monkeypatch):
    responses = {
        f"/repos/{REPOSITORY}/commits/{HEAD}": {
            "commit": {"committer": {"date": "2026-11-29T12:00:00Z"}}
        },
        PULL_PATH: {"head": {"sha": HEAD}, "state": "open", "draft": False},
        REACTIONS_PATH: [],
        f"{PULL_PATH}/reviews": [],
    }
    request = Mock(side_effect=lambda path: responses[path.split("?")[0]])
    monkeypatch.setattr(gate, "github_get", request)
    return responses


@pytest.fixture
def run_gate(monkeypatch, tmp_path):
    event_file = tmp_path / "event.json"
    event_file.write_text(json.dumps({
        "pull_request": {"number": 42, "head": {"sha": HEAD}, "html_url": PR_URL}
    }))
    monkeypatch.setenv("GITHUB_EVENT_PATH", str(event_file))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPOSITORY)
    merge = Mock()
    monkeypatch.setattr(gate.subprocess, "run", merge)
    return merge


def reaction(timestamp="2026-11-29T12:00:01Z", login=gate.CODEX_LOGIN):
    return {"user": {"login": login}, "content": "+1", "created_at": timestamp}


def test_fresh_codex_reaction_merges_reviewed_head(api, run_gate):
    api[REACTIONS_PATH] = [reaction()]
    gate.main()
    run_gate.assert_called_once_with(
        ["gh", "pr", "merge", "--auto", "--squash", "--match-head-commit", HEAD, PR_URL],
        check=True,
    )


@pytest.mark.parametrize("body", ["Codex found a bug.", ""])
def test_comment_review_takes_priority_over_reaction(api, run_gate, capsys, body):
    api[REACTIONS_PATH] = [reaction()]
    api[f"{PULL_PATH}/reviews"] = [{
        "id": 7, "user": {"login": gate.CODEX_LOGIN}, "commit_id": HEAD,
        "state": "COMMENTED", "body": body,
    }]
    api[f"{PULL_PATH}/reviews/7/comments"] = [{"id": 8, "body": "Inline finding."}]
    gate.main()
    run_gate.assert_not_called()
    assert "Codex review 7 has comments" in capsys.readouterr().out


@pytest.mark.parametrize("reactions", [[], [reaction("2026-11-29T11:59:59Z")], [reaction(login="someone-else")]])
def test_timeout_without_fresh_codex_reaction(api, run_gate, monkeypatch, capsys, reactions):
    api[REACTIONS_PATH] = reactions
    clock = [0]
    monkeypatch.setattr(gate.time, "monotonic", lambda: clock[0])

    def advance(seconds):
        assert seconds == 30
        clock[0] += seconds

    sleep = Mock(side_effect=advance)
    monkeypatch.setattr(gate.time, "sleep", sleep)
    gate.main()
    run_gate.assert_not_called()
    assert sleep.call_count == 40
    assert "Timed out waiting for Codex review" in capsys.readouterr().out


def test_superseded_head_does_not_merge(api, run_gate):
    api[REACTIONS_PATH] = [reaction()]
    api[PULL_PATH]["head"]["sha"] = "b" * 40
    gate.main()
    run_gate.assert_not_called()
