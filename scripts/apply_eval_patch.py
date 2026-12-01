"""Stage a small Codex proposal for weekly eval triage in a clean checkout."""

import subprocess
import sys
from pathlib import Path

ALLOWED_FILES = {"app/detector/rules.py", "app/detector/merge.py", "app/detector/llm.py"}
MAX_CHANGED_LINES = 80


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True)


def apply_patch(patch: Path) -> None:
    if git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Apply the proposal in a clean checkout.")
    subprocess.run(["git", "apply", "--index", "--", str(patch)], check=True)
    changes = git("diff", "--cached", "--raw", "--no-renames", "-z").split("\0")[:-1]
    if not changes:
        raise ValueError("The proposal has no changes.")
    for metadata, path in zip(changes[::2], changes[1::2], strict=True):
        old_mode, new_mode, _, _, status = metadata.split()
        if path not in ALLOWED_FILES or (old_mode, new_mode, status) != (":100644", "100644", "M"):
            raise ValueError("The proposal must only edit existing detector rule or prompt files.")
    sizes = git("diff", "--cached", "--numstat", "--no-renames").splitlines()
    changed = 0
    for line in sizes:
        added, removed, _ = line.split("\t", 2)
        if not (added.isdecimal() and removed.isdecimal()):
            raise ValueError("The proposal must contain text changes.")
        changed += int(added) + int(removed)
    if changed > MAX_CHANGED_LINES:
        raise ValueError(f"The proposal exceeds {MAX_CHANGED_LINES} changed lines.")
    subprocess.run(["git", "diff", "--cached", "--check"], check=True)


if __name__ == "__main__":
    apply_patch(Path(sys.argv[1]))
