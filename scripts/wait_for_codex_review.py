"""Require a clean Codex code review for the pull request head."""

import json
import os
import time
from collections.abc import Iterator
from itertools import count
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

CODEX_APP = "chatgpt-codex-connector"
CODEX_LOGIN = f"{CODEX_APP}[bot]"
SUMMARY_HEADER = "<!-- codex-pull-request-review-summary -->"
STATE_PREFIX = "<!-- codex-review-state:v1 "
POLL_SECONDS = 30
TIMEOUT_SECONDS = 20 * 60
REVIEW_THREADS_QUERY = """
query($owner: String!, $repo: String!, $number: Int!, $cursor: String) {
  repository(owner: $owner, name: $repo) {
    pullRequest(number: $number) {
      headRefOid
      reviewThreads(first: 100, after: $cursor) {
        nodes { id isResolved comments(first: 1) { nodes { author { __typename login } replyTo { id } } } }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}
"""
RESOLVE_THREAD_MUTATION = """
mutation($threadId: ID!) {
  resolveReviewThread(input: {threadId: $threadId}) {
    thread { id isResolved }
  }
}
"""


def github_request(url: str, body: bytes | None = None, *, token_env: str = "GH_TOKEN") -> Any:
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {os.environ[token_env]}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = Request(url, data=body, headers=headers)
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def github_get(path: str) -> Any:
    return github_request(f"{os.environ['GITHUB_API_URL']}{path}")


def github_graphql(query: str, variables: dict[str, Any], *, token_env: str = "GH_TOKEN") -> dict[str, Any]:
    body = json.dumps({"query": query, "variables": variables}).encode("utf-8")
    response = github_request(os.environ["GITHUB_GRAPHQL_URL"], body, token_env=token_env)
    if response.get("errors") or not isinstance(response.get("data"), dict):
        raise RuntimeError("GitHub GraphQL could not read or resolve review threads.")
    return response["data"]


def github_items(path: str) -> Iterator[dict[str, Any]]:
    for page in count(1):
        items = github_get(f"{path}?per_page=100&page={page}")
        yield from items
        if len(items) < 100:
            return


def is_open_head(pull_path: str, head: str) -> bool:
    pull = github_get(pull_path)
    return pull["head"]["sha"] == head and pull["state"] == "open" and not pull["draft"]


def codex_review_state(comments_path: str) -> dict[str, Any]:
    # The connector updates its summary comment as review state changes.
    summary = max(
        (
            comment for comment in github_items(comments_path)
            if (comment.get("user") or {}).get("login") == CODEX_LOGIN
            and (comment.get("performed_via_github_app") or {}).get("slug") == CODEX_APP
            and (comment.get("body") or "").startswith(SUMMARY_HEADER)
        ),
        key=lambda comment: (comment["updated_at"], comment["id"]),
        default=None,
    )
    if summary is None:
        return {}

    lines = summary["body"].splitlines()
    if len(lines) < 2 or lines[0] != SUMMARY_HEADER:
        return {}
    state = lines[1]
    if not state.startswith(STATE_PREFIX) or not state.endswith(" -->"):
        return {}
    try:
        payload = json.loads(state.removeprefix(STATE_PREFIX).removesuffix(" -->"))
    except json.JSONDecodeError:
        return {}
    return payload if isinstance(payload, dict) else {}


def wait_for_review(repository: str, number: int, head: str) -> bool:
    deadline = time.monotonic() + TIMEOUT_SECONDS
    pull_path = f"/repos/{repository}/pulls/{number}"
    comments_path = f"/repos/{repository}/issues/{number}/comments"
    while time.monotonic() < deadline:
        if not is_open_head(pull_path, head):
            print("The PR head changed, the PR closed, or the PR became a draft.")
            return False

        state = codex_review_state(comments_path)
        code = state.get("code_review")
        security = state.get("security_review")
        for review in (code, security):
            if isinstance(review, dict) and review.get("commit_sha") == head and (
                review.get("has_any_findings") is True or review.get("has_unresolved_findings") is True
            ):
                print(f"Codex review raised concerns on {head}.")
                return False

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        if (
            isinstance(code, dict)
            and code.get("commit_sha") == head
            and code.get("status") == "completed"
            and code.get("has_any_findings") is False
            and code.get("has_unresolved_findings") is False
        ):
            if not is_open_head(pull_path, head):
                print("The PR changed while checking the Codex review.")
                return False
            print(f"Codex completed a clean review of {head}.")
            return True
        time.sleep(min(POLL_SECONDS, remaining))

    print("Timed out waiting for a clean Codex review of the head commit.")
    return False


def resolve_codex_threads(repository: str, number: int, head: str) -> bool:
    owner, repo = repository.split("/", 1)
    pull_path = f"/repos/{repository}/pulls/{number}"
    thread_ids = []
    cursor = None
    while True:
        data = github_graphql(REVIEW_THREADS_QUERY, {
            "owner": owner, "repo": repo, "number": number, "cursor": cursor,
        })
        pull = data["repository"]["pullRequest"]
        if pull["headRefOid"] != head:
            return False
        threads = pull["reviewThreads"]
        for thread in threads["nodes"]:
            if thread["isResolved"]:
                continue
            # The opening comment owns the thread. A bot reply does not make it a bot thread.
            comments = thread["comments"]["nodes"]
            author = comments[0]["author"] if comments and comments[0]["replyTo"] is None else None
            if author and author["__typename"] == "Bot" and author["login"] in {CODEX_APP, CODEX_LOGIN}:
                thread_ids.append(thread["id"])
        page = threads["pageInfo"]
        if not page["hasNextPage"]:
            break
        cursor = page["endCursor"]

    for thread_id in thread_ids:
        if not is_open_head(pull_path, head):
            return False
        data = github_graphql(RESOLVE_THREAD_MUTATION, {"threadId": thread_id}, token_env="AUTOMERGE_TOKEN")
        thread = data["resolveReviewThread"]["thread"]
        if thread["id"] != thread_id or not thread["isResolved"]:
            raise RuntimeError(f"GitHub did not resolve review thread {thread_id}.")
    print(f"Resolved {len(thread_ids)} Codex review threads.")
    return is_open_head(pull_path, head)


def main() -> int:
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    pull = event["pull_request"]
    head = pull["head"]["sha"]
    repository = os.environ["GITHUB_REPOSITORY"]
    if not wait_for_review(repository, pull["number"], head):
        return 1
    if os.environ.get("RESOLVE_CODEX_THREADS") == "true" and not resolve_codex_threads(repository, pull["number"], head):
        print("The PR changed while resolving Codex review threads.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
