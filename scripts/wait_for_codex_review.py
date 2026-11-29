"""Wait for Codex to review the pull request head before requesting auto-merge."""

import json
import os
import subprocess
import time
from collections.abc import Iterator
from datetime import datetime
from itertools import count
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

CODEX_LOGIN = "chatgpt-codex-connector[bot]"
POLL_SECONDS = 30
TIMEOUT_SECONDS = 20 * 60


def github_get(path: str) -> Any:
    request = Request(
        f"{os.environ['GITHUB_API_URL']}{path}",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def github_items(path: str) -> Iterator[dict[str, Any]]:
    for page in count(1):
        items = github_get(f"{path}?per_page=100&page={page}")
        yield from items
        if len(items) < 100:
            return


def wait_for_review(repository: str, number: int, head: str) -> bool:
    deadline = time.monotonic() + TIMEOUT_SECONDS
    repo_path = f"/repos/{repository}"
    pull_path = f"{repo_path}/pulls/{number}"
    commit = github_get(f"{repo_path}/commits/{head}")
    committed_at = datetime.fromisoformat(commit["commit"]["committer"]["date"])

    while time.monotonic() < deadline:
        pull = github_get(pull_path)
        if pull["head"]["sha"] != head or pull["state"] != "open" or pull["draft"]:
            print("The PR changed, closed, or became a draft. Leaving it unmerged.")
            return False

        # Read reviews after reactions so findings in the same poll take priority.
        thumbs_up = any(
            reaction["user"]["login"] == CODEX_LOGIN
            and reaction["content"] == "+1"
            and datetime.fromisoformat(reaction["created_at"]) > committed_at
            for reaction in github_items(f"{repo_path}/issues/{number}/reactions")
        )
        for review in github_items(f"{pull_path}/reviews"):
            if (
                review["user"]["login"] != CODEX_LOGIN
                or review["commit_id"] != head
                or review["state"] in {"PENDING", "DISMISSED"}
            ):
                continue
            if (review.get("body") or "").strip() or any(
                github_items(f"{pull_path}/reviews/{review['id']}/comments")
            ):
                print(f"Codex review {review['id']} has comments on {head}. Leaving the PR unmerged.")
                return False

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if thumbs_up:
            print(f"Codex reacted +1 after commit {head}. Requesting squash auto-merge.", flush=True)
            return True
        time.sleep(min(POLL_SECONDS, remaining))

    print("Timed out waiting for Codex review. Leaving the PR unmerged.")
    return False


def main() -> None:
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    pull = event["pull_request"]
    head = pull["head"]["sha"]
    if wait_for_review(os.environ["GITHUB_REPOSITORY"], pull["number"], head):
        subprocess.run(
            [
                "gh", "pr", "merge", "--auto", "--squash",
                "--match-head-commit", head, pull["html_url"],
            ],
            check=True,
        )


if __name__ == "__main__":
    main()
