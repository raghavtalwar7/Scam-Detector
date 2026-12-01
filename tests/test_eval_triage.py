import os
import subprocess
from datetime import date, timedelta
from fractions import Fraction
from pathlib import Path

import pytest

from eval.triage import regressions, strict_metrics, verify_improvement
from eval.weekly import Recall
from scripts.apply_eval_patch import REGRESSION_TEST, apply_patch

WEEK = date(2026, 12, 7)
SAMPLE = "a" * 64
ROOT = Path(__file__).resolve().parents[1]
RULES = "app/detector/rules.py"


def report(hits, false_positives, sample=SAMPLE):
    return (
        Recall(sample, hits, 20).marker()
        + f"\n| scam | {hits} | 0 | {20 - hits} |\n"
        + f"| legitimate | {false_positives} | 0 | {20 - false_positives} |\n"
        + "\n## Fresh feed evaluation\n\n| scam | 20 | 0 | 0 |\n| legitimate | 0 | 0 | 0 |\n"
    )


@pytest.mark.parametrize(("hits", "fp", "expected"), [
    (9, 0, {"recall": Fraction(1, 20)}),
    (10, 1, {"precision": Fraction(1, 11)}),
    (9, 1, {"recall": Fraction(1, 20), "precision": Fraction(1, 10)}),
    (10, 0, {}),
    (11, 0, {}),
])
def test_comparison_uses_exact_labelled_counts(tmp_path, hits, fp, expected):
    (tmp_path / f"{WEEK - timedelta(days=7)}.md").write_text(report(10, 0))
    (tmp_path / f"{WEEK}.md").write_text(report(hits, fp))

    assert regressions(tmp_path, WEEK) == expected


def test_comparison_skips_missing_or_changed_sample(tmp_path):
    (tmp_path / f"{WEEK}.md").write_text(report(1, 1, "b" * 64))
    assert regressions(tmp_path, WEEK) == {}

    (tmp_path / f"{WEEK - timedelta(days=7)}.md").write_text(report(20, 0))
    assert regressions(tmp_path, WEEK) == {}


def test_zero_predicted_positives_and_invalid_table():
    assert strict_metrics(report(0, 0)) == {"recall": 0, "precision": 0}
    with pytest.raises(ValueError, match="confusion table"):
        strict_metrics("Malformed report")


def test_verification_requires_improvement_without_tradeoffs():
    verify_improvement(report(10, 2), report(11, 2), ["recall", "precision"])
    verify_improvement(report(10, 2), report(10, 1), ["precision"])
    with pytest.raises(ValueError, match="recall"):
        verify_improvement(report(10, 2), report(10, 1), ["recall", "precision"])
    with pytest.raises(ValueError, match="precision"):
        verify_improvement(report(10, 2), report(11, 3), ["recall"])


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.chdir(repo)

    def git(*args):
        return subprocess.check_output(["git", *args])

    git("init", "--quiet")
    (repo / "app/detector").mkdir(parents=True)
    (repo / "app/detector/rules.py").write_text("# original\n")
    (repo / "README.md").write_text("Original\n")
    (repo / REGRESSION_TEST).parent.mkdir(parents=True)
    (repo / "docs").mkdir()
    (repo / "docs/evidence-log.md").write_text("| Existing row |\n")
    git("add", ".")
    git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-qm", "Base")
    return git, repo, tmp_path / "proposal.patch"


@pytest.mark.parametrize(("file", "content", "mode", "error"), [
    ("app/detector/rules.py", "# changed\n", 0o644, None),
    ("README.md", "Changed\n", 0o644, "only edit existing detector"),
    ("app/detector/rules.py", "# changed\n", 0o755, "only edit existing detector"),
    ("app/detector/rules.py", "# changed\n" * 81, 0o644, "exceeds"),
])
def test_patch_enforces_scope_type_and_size(checkout, file, content, mode, error):
    git, repo, patch = checkout
    path = repo / file
    (repo / REGRESSION_TEST).write_text("def test_regression():\n    assert True\n")
    git("add", "--intent-to-add", REGRESSION_TEST)
    path.write_text(content)
    os.chmod(path, mode)
    patch.write_bytes(git("diff", "--binary", "HEAD"))
    git("reset", "--", REGRESSION_TEST)
    (repo / REGRESSION_TEST).unlink()
    git("restore", file)
    if error:
        with pytest.raises(ValueError, match=error):
            apply_patch(patch)
    else:
        apply_patch(patch)
        assert git("diff", "--cached", "--name-only").decode().splitlines() == [file, REGRESSION_TEST]
        assert path.read_text() == content


def test_patch_requires_detector_and_test_changes(checkout):
    git, repo, patch = checkout
    (repo / RULES).write_text("# corrected\n")
    patch.write_bytes(git("diff", "HEAD"))
    git("restore", RULES)

    with pytest.raises(ValueError, match="both detector code and its dedicated regression test"):
        apply_patch(patch)


def test_publisher_stages_evidence_reproducibly_on_retry(checkout, monkeypatch):
    git, repo, patch = checkout
    # Test the actual staging step, including the case where the test file already exists.
    (repo / REGRESSION_TEST).write_text("# previous test\n")
    git("add", REGRESSION_TEST)
    git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-qm", "Previous test")
    (repo / REGRESSION_TEST).write_text("def test_regression():\n    assert True\n")
    (repo / RULES).write_text("# corrected\n")
    proposal = patch.parent / "proposal"
    proposal.mkdir()
    (proposal / "detector.patch").write_bytes(git("diff", "HEAD"))
    git("restore", RULES, REGRESSION_TEST)
    (repo / "scripts").mkdir()
    script = "scripts/apply_eval_patch.py"
    (repo / script).write_bytes((ROOT / script).read_bytes())
    git("add", script)
    git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-qm", "Publisher script")

    workflow = (ROOT / ".github/workflows/weekly-phishing-eval.yml").read_text()
    step = workflow.split("      - name: Stage the verified patch and evidence\n", 1)[1]
    command = step.split("        run: |\n", 1)[1].split("\n      - name:", 1)[0]
    command = "\n".join(line[10:] for line in command.splitlines())
    monkeypatch.setenv("WEEK", WEEK.isoformat())
    monkeypatch.setenv("RUNNER_TEMP", str(patch.parent))
    subprocess.run(["bash", "-eo", "pipefail", "-c", command], check=True)
    first_tree = git("write-tree")
    assert git("diff", "--cached", "--name-only").decode().splitlines() == [
        RULES, "docs/evidence-log.md", REGRESSION_TEST,
    ]
    rows = (repo / "docs/evidence-log.md").read_text().splitlines()
    assert rows[0] == "| Existing row |"
    assert len(rows) == 2 and f"| {WEEK} | Automate | Triage weekly eval regression |" in rows[1]

    git("restore", "--source=HEAD", "--staged", "--worktree", RULES, REGRESSION_TEST, "docs/evidence-log.md")
    subprocess.run(["bash", "-eo", "pipefail", "-c", command], check=True)
    assert git("write-tree") == first_tree
