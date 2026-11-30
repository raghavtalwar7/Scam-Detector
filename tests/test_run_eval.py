import asyncio
import csv
import sqlite3
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from app.detector.contract import CheckRequest, CheckResponse, LLMStatus, Verdict
from app.detector.llm import Assessor, RateLimited
from eval import run_eval

COLUMNS = ["message", "label", "scam_type", "source", "sender"]


def write_csv(path: Path, rows: list[tuple[str, ...]]) -> None:
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(COLUMNS)
        writer.writerows(rows)


def result(verdict: Verdict, score: float, status: LLMStatus = "used") -> CheckResponse:
    return CheckResponse(
        verdict=verdict, score=score, llm_status=status,
        analysis_source="llm" if status == "used" else "rules_only",
        tactics=[], evidence=[], next_steps=["fixture"], aftermath=["fixture"],
    )


def test_metrics_and_report_with_mocked_detector(tmp_path):
    path = tmp_path / "eval.csv"
    write_csv(path, [
        ('private text, "quoted"\nsecond line', "scam", "bank", "public:fixture", ""),
        ("private two", "scam", "bank", "synthetic", "private sender"),
        ("private three", "legitimate", "bank", "public:fixture", ""),
        ("private four", "legitimate", "parcel", "public:other", ""),
        ("private five", "scam", "job", "synthetic", ""),
        ("private six", "legitimate", "bank", "synthetic", ""),
    ])
    examples = run_eval.read_examples(path)
    detector = AsyncMock(side_effect=[
        result("likely_scam", 0.9),
        result("suspicious", 0.4, "rate_limited"),
        result("likely_scam", 0.8),
        result("likely_safe", 0.0),
        result("likely_safe", 0.0),
        result("suspicious", 0.5),
    ])
    cache = tmp_path / "cache.sqlite3"
    predictions = asyncio.run(run_eval.evaluate(examples, Assessor(None), cache, detector=detector))
    report = run_eval.render_report(examples, predictions)
    out = tmp_path / "reports/latest.md"
    run_eval.write_report(out, report)

    assert out.read_text() == report
    assert detector.await_count == 6
    assert detector.await_args_list[0].args[0].message == 'private text, "quoted"\nsecond line'
    assert detector.await_args_list[1].args[0].sender == "private sender"
    assert "| Overall | 6 | 2 | 50.00% | 33.33% | 40.00% |" in report
    assert "| Type · `bank` | 4 | 2 | 50.00% | 50.00% | 50.00% |" in report
    assert "| Type · `parcel` | 1 | 0 | 0.00% | 0.00% | 0.00% |" in report
    assert "| Source · `public` | 3 | 0 | 50.00% | 100.00% | 66.67% |" in report
    assert "| Source · `public:fixture` | 2 | 0 | 50.00% | 100.00% | 66.67% |" in report
    assert "| Source · `synthetic` | 3 | 2 | 0.00% | 0.00% | 0.00% |" in report
    assert "| scam | 1 | 1 | 1 |\n| legitimate | 1 | 1 | 1 |" in report
    assert "- `rate_limited` — 1" in report
    assert "| Overall | 1 | 1 | 0.00% | 0.00% | 0.00% |" in report
    assert "| `job` | scam |\n| `bank` | scam |" in report
    assert "private" not in report
    assert b"private" not in cache.read_bytes()


def test_worst_errors_are_ranked_and_limited_per_label():
    examples = []
    predictions = []
    for label, verdict in [("scam", "suspicious"), ("legitimate", "likely_scam")]:
        for i in range(12):
            examples.append(run_eval.Example(CheckRequest(message="fixture"), label, f"type-{i}", "synthetic"))
            predictions.append(run_eval.Prediction(verdict, i / 12, "used"))

    report = run_eval.render_report(examples, predictions)
    errors = report.split("### Worst false positives\n")[1]
    fp, fn = errors.split("### Worst false negatives\n")
    assert [line for line in fp.splitlines() if line.startswith("| `")] == [
        f"| `type-{i}` | legitimate |" for i in range(11, 1, -1)
    ]
    assert [line for line in fn.splitlines() if line.startswith("| `")] == [
        f"| `type-{i}` | scam |" for i in range(10)
    ]


def test_cache_is_reused_and_provider_requests_are_paced(tmp_path, monkeypatch):
    clock = 50.0
    waits = []

    async def sleep(delay):
        nonlocal clock
        waits.append(delay)
        clock += delay

    monkeypatch.setattr(run_eval, "monotonic", lambda: clock)
    monkeypatch.setattr(run_eval.asyncio, "sleep", sleep)
    cached = run_eval.Example(CheckRequest(message="first"), "scam", "bank", "synthetic")
    other_sender = run_eval.Example(
        CheckRequest(message="first", sender="other"), "legitimate", "bank", "public:fixture",
    )
    retry = run_eval.Example(CheckRequest(message="retry"), "scam", "bank", "synthetic")
    used = result("likely_scam", 0.8)
    fallback = result("suspicious", 0.4, "rate_limited")
    detector = AsyncMock(side_effect=[used, used, fallback, used, used])
    provider = AsyncMock(side_effect=AssertionError("Mocked detector should handle the call"))
    cache = tmp_path / "cache.sqlite3"

    def evaluate(examples, namespace):
        return asyncio.run(run_eval.evaluate(
            examples, Assessor(provider, namespace), cache, detector=detector,
        ))

    first = evaluate([cached, cached, other_sender, retry], "model:v1")
    assert [prediction.llm_status for prediction in first] == ["used", "used", "used", "rate_limited"]
    assert waits == [15.0, 15.0]
    assert [call.args[0] for call in detector.await_args_list] == [
        cached.request, other_sender.request, retry.request,
    ]
    second = evaluate([cached, other_sender, retry], "model:v1")
    assert all(prediction.llm_status == "used" for prediction in second)
    assert detector.await_count == 4
    assert waits == [15.0, 15.0]
    evaluate([cached], "model:v2")
    assert detector.await_count == 5
    with sqlite3.connect(cache) as db:
        assert db.execute("SELECT count(*) FROM predictions").fetchone() == (4,)
    provider.assert_not_awaited()


def test_real_detector_falls_back_on_mocked_provider_rate_limit(tmp_path):
    provider = AsyncMock(side_effect=RateLimited)
    examples = [
        run_eval.Example(CheckRequest(message=text), "legitimate", "bank", "synthetic")
        for text in ("Hello", "Hi")
    ]
    predictions = asyncio.run(run_eval.evaluate(
        examples, Assessor(provider), tmp_path / "cache.sqlite3", interval=0.001,
    ))
    provider.assert_awaited_once_with("Hello")
    assert predictions == [run_eval.Prediction("suspicious", 0.4, "rate_limited")] * 2


@pytest.mark.parametrize("row, error", [
    (("private text", "private label", "bank", "synthetic", ""), "requires a scam or legitimate label"),
    (("private text", "scam", "bad | type", "synthetic", ""), "requires a scam type slug"),
    (("private text", "scam", "bank", "public:", ""), "requires source"),
    (("private text", "scam", "bank"), "wrong number of fields"),
    ((" " * 8001, "scam", "bank", "synthetic", ""), "invalid message or sender"),
])
def test_invalid_csv_is_rejected_without_echoing_values(tmp_path, row, error):
    path = tmp_path / "eval.csv"
    write_csv(path, [row])
    with pytest.raises(run_eval.DatasetError, match=error) as raised:
        run_eval.read_examples(path)
    assert "private" not in str(raised.value)


def test_missing_dataset_preserves_existing_report(tmp_path, capsys):
    report = tmp_path / "latest.md"
    report.write_text("previous result")
    with pytest.raises(SystemExit) as raised:
        run_eval.main(["--data", str(tmp_path / "missing.csv"), "--out", str(report)])
    assert raised.value.code == 1
    assert report.read_text() == "previous result"
    assert "Evaluation CSV missing" in capsys.readouterr().err
