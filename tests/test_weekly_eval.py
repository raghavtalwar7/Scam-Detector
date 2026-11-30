import csv
import json
from datetime import date, timedelta
from subprocess import CompletedProcess
from unittest.mock import Mock

import pytest

from eval import weekly
from eval.run_eval import DEFAULT_DATA, read_examples

WEEK = date(2026, 11, 30)
SAMPLE = "a" * 64
REPORT_URL = "https://github.example/report"


def save_recall(directory, week, hits, total=100, sample=SAMPLE):
    report = directory / f"{week}.md"
    report.write_text(weekly.Recall(sample, hits, total).marker() + "\n", encoding="utf-8")
    return report


@pytest.mark.parametrize(("previous_hits", "current_hits", "creates_issue"), [
    (72, 66, True),
    (72, 67, False),
    (72, 68, False),
    (72, 72, False),
    (72, 73, False),
])
def test_alert_uses_strict_percentage_point_threshold(tmp_path, monkeypatch, previous_hits, current_hits, creates_issue):
    save_recall(tmp_path, WEEK - timedelta(days=7), previous_hits)
    save_recall(tmp_path, WEEK, current_hits)
    gh = Mock(return_value=CompletedProcess([], 0, stdout="[]"))
    monkeypatch.setattr(weekly.subprocess, "run", gh)

    pr_body = weekly.report_pr_body(tmp_path, WEEK)
    weekly.open_alert(tmp_path, WEEK, REPORT_URL)

    assert "Automate stage" in pr_body
    if creates_issue:
        assert gh.call_count == 2
        assert gh.call_args_list[0].args[0][:3] == ["gh", "issue", "list"]
        assert gh.call_args.args[0] == [
            "gh", "issue", "create", "--title", f"Weekly phishing recall regression for {WEEK}", "--body-file", "-",
        ]
        body = gh.call_args.kwargs["input"]
        summary, _, _ = body.partition("\n\n[Weekly report]")
        assert f"## Recall regression\n\n{summary}" in pr_body
        assert all(text in body for text in ("6.00 percentage points", "72/100", "66/100", REPORT_URL))
    else:
        assert "Recall regression" not in pr_body
        gh.assert_not_called()


@pytest.mark.parametrize(("days_ago", "sample"), [(14, SAMPLE), (7, "b" * 64)])
def test_missing_or_changed_baseline_skips_comparison(tmp_path, days_ago, sample):
    save_recall(tmp_path, WEEK - timedelta(days=days_ago), 100, sample=sample)
    save_recall(tmp_path, WEEK, 0)
    assert weekly.recall_drop(tmp_path, WEEK) is None
    assert "Recall regression" not in weekly.report_pr_body(tmp_path, WEEK)


def test_existing_alert_is_not_duplicated(tmp_path, monkeypatch):
    save_recall(tmp_path, WEEK - timedelta(days=7), 16, 20)
    save_recall(tmp_path, WEEK, 14, 20)
    issues = [{"title": f"Weekly phishing recall regression for {WEEK}"}]
    gh = Mock(return_value=CompletedProcess([], 0, stdout=json.dumps(issues)))
    monkeypatch.setattr(weekly.subprocess, "run", gh)

    weekly.open_alert(tmp_path, WEEK, REPORT_URL)

    gh.assert_called_once()
    assert gh.call_args.args[0][:3] == ["gh", "issue", "list"]


def test_malformed_baseline_fails_instead_of_alerting(tmp_path):
    save_recall(tmp_path, WEEK, 90)
    (tmp_path / f"{WEEK - timedelta(days=7)}.md").write_text("Incomplete report.", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected one weekly recall marker"):
        weekly.recall_drop(tmp_path, WEEK)


def test_feed_wrapping_filters_and_deduplicates_urls(tmp_path):
    feed = tmp_path / "feed.txt"
    feed.write_text(
        "bad\nftp://invalid.example/a\nhttps://user:pass@ignore.example/a\nhttps://invalid.example:port\n"
        "https://alpha.example/a?private=token#fragment\nhttp://ALPHA.example/duplicate\n"
        "http://beta.example/b\nhttps://gamma.example/c\n"
        + "".join(f"https://test{i}.example/path\n" for i in range(30)),
        encoding="utf-8",
    )
    data = tmp_path / "feed.csv"

    assert weekly.prepare_feed(feed, data) == 25

    with data.open(encoding="utf-8", newline="") as file:
        rows = list(csv.DictReader(file))
    assert [row["type"] for row in rows[:4]] == ["bank", "parcel", "unknown", "bank"]
    assert all(row["source"] == "synthetic" and row["label"] == "scam" for row in rows)
    assert "https://alpha.example/a" in rows[0]["text"]
    assert "http://beta.example/b" in rows[1]["text"]
    assert all("token" not in row["text"] and "ignore.example" not in row["text"] for row in rows)


def test_unusable_feed_fails(tmp_path):
    feed = tmp_path / "feed.txt"
    feed.write_text("not a URL\n", encoding="utf-8")
    with pytest.raises(ValueError, match="no usable"):
        weekly.prepare_feed(feed, tmp_path / "feed.csv")


def test_assembled_report_records_exact_recall(tmp_path):
    examples = read_examples(DEFAULT_DATA, 100)
    positives = sum(row.label == "scam" for row in examples)
    labelled = tmp_path / "labelled.md"
    labelled.write_text(
        "# Detector evaluation\n\nMode `rules` · Rows evaluated 100\n\n"
        f"## Rules-only metrics\n\n| scam | 1 | {positives - 1} | 0 |\n",
        encoding="utf-8",
    )
    feed = tmp_path / "feed.md"
    feed.write_text("# Detector evaluation\n\n## Rules-only metrics\n\n| scam | 2 | 3 | 0 |\n", encoding="utf-8")
    output = tmp_path / "weekly.md"

    weekly.assemble(WEEK, labelled, feed, output)

    report = output.read_text(encoding="utf-8")
    assert "## Labelled evaluation" in report
    assert "## Fresh feed evaluation" in report
    assert report.count("### Rules-only metrics") == 2
    counts = weekly.read_recall(output)
    assert (counts.hits, counts.total) == (1, positives)
    assert len(counts.sample) == 64


def test_generated_evidence_row_preserves_existing_rows(tmp_path):
    log = tmp_path / "evidence-log.md"
    original = "| Date | Stage | Task |\n| --- | --- | --- |\n| Existing row |\n"
    log.write_text(original, encoding="utf-8")

    weekly.append_evidence(WEEK, log)

    expected_row = (
        "| 2026-11-30 | Automate | Publish weekly phishing evaluation | Cloud | unknown | unknown | unknown "
        "| this PR | Ran the rules-only detector on the labelled sample and fresh feed cases "
        "and generated the Markdown report. |\n"
    )
    assert log.read_text(encoding="utf-8") == original + expected_row
