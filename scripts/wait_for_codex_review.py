"""Require an approval from Codex for the pull request head."""

import json
import os
import time
from collections.abc import Iterator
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


def is_open_head(pull_path: str, head: str) -> bool:
    pull = github_get(pull_path)
    return pull["head"]["sha"] == head and pull["state"] == "open" and not pull["draft"]


def wait_for_review(repository: str, number: int, head: str) -> bool:
    deadline = time.monotonic() + TIMEOUT_SECONDS
    pull_path = f"/repos/{repository}/pulls/{number}"
    while time.monotonic() < deadline:
        if not is_open_head(pull_path, head):
            print("The PR head changed, the PR closed, or the PR became a draft.")
            return False

        # PR-wide reactions have no commit ID. Only an approval review can pass the check.
        approved = False
        for review in github_items(f"{pull_path}/reviews"):
            if (
                review["user"]["login"] != CODEX_LOGIN
                or review["commit_id"] != head
                or review["state"] in {"PENDING", "DISMISSED"}
            ):
                continue
            state = review["state"]
            if (
                state == "CHANGES_REQUESTED"
                or (state == "COMMENTED" and (review.get("body") or "").strip())
                or any(github_items(f"{pull_path}/reviews/{review['id']}/comments"))
            ):
                print(f"Codex review {review['id']} raised concerns on {head}.")
                return False
            approved = approved or state == "APPROVED"

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if approved:
            if not is_open_head(pull_path, head):
                print("The PR changed while checking Codex approval.")
                return False
            print(f"Codex approved {head}.")
            return True
        time.sleep(min(POLL_SECONDS, remaining))

    print("Timed out waiting for Codex to approve the head commit.")
    return False


def main() -> int:
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    pull = event["pull_request"]
    head = pull["head"]["sha"]
    return 0 if wait_for_review(os.environ["GITHUB_REPOSITORY"], pull["number"], head) else 1


if __name__ == "__main__":
    raise SystemExit(main())
