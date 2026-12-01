"""Stage a small Codex proposal for weekly eval triage in a clean checkout."""

import subprocess
import sys
from pathlib import Path

DETECTOR_FILES = {"app/detector/rules.py", "app/detector/merge.py", "app/detector/llm.py"}
REGRESSION_TEST = "tests/weekly_detector/test_regression.py"
MAX_CHANGED_LINES = 80


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True)


def apply_patch(patch: Path) -> None:
    if git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError("Apply the proposal in a clean checkout.")
    subprocess.run(["git", "apply", "--index", "--", str(patch)], check=True)
    changes = git("diff", "--cached", "--raw", "--no-renames", "-z").split("\0")[:-1]
    changed_paths = set(changes[1::2])
    for metadata, path in zip(changes[::2], changes[1::2], strict=True):
        old_mode, new_mode, _, _, status = metadata.split()
        regular_edit = (old_mode, new_mode, status) == (":100644", "100644", "M")
        if path == REGRESSION_TEST and (regular_edit or (old_mode, new_mode, status) == (":000000", "100644", "A")):
            continue
        if path not in DETECTOR_FILES or not regular_edit:
            raise ValueError("The proposal must only edit existing detector files and the dedicated regression test.")
    if not changed_paths & DETECTOR_FILES or REGRESSION_TEST not in changed_paths:
        raise ValueError("The proposal must change both detector code and its dedicated regression test.")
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
