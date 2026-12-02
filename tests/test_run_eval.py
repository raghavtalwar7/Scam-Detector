import asyncio
import csv
import sqlite3
from collections import Counter
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from app.detector.contract import CheckRequest, CheckResponse, LLMStatus, Verdict
from app.detector.llm import Assessor, RateLimited, RawAssessment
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
    assert "- LLM rows — 5" in report
    assert "- Rules-only rows — 1" in report
    llm_report, rules_report = report.split("## Rules-only metrics")
    assert "| Overall | 5 | 1 | 50.00% | 50.00% | 50.00% |" in llm_report
    llm_broader = llm_report.split("### Suspicious or likely scam", 1)[1]
    assert "| Overall | 5 | 1 | 33.33% | 50.00% | 40.00% |" in llm_broader
    assert "| Type · `bank` | 3 | 1 | 33.33% | 100.00% | 50.00% |" in llm_broader
    assert "| Source · `synthetic` | 2 | 1 | 0.00% | 0.00% | 0.00% |" in llm_broader
    assert "| Type · `bank` | 3 | 1 | 50.00% | 100.00% | 66.67% |" in llm_report
    assert "| Type · `parcel` | 1 | 0 | 0.00% | 100.00% |" in report
    assert "| Source · `public` | 3 | 0 | 50.00% | 100.00% | 66.67% |" in report
    assert "| Source · `public:fixture` | 2 | 0 | 50.00% | 100.00% | 66.67% |" in report
    assert "| Source · `synthetic` | 2 | 1 | 0.00% | 0.00% | 0.00% |" in llm_report
    assert "| scam | 1 | 0 | 1 |\n| legitimate | 1 | 1 | 1 |" in llm_report
    assert "- `rate_limited` — 1" in report
    assert "| Overall | 1 | 1 | 0.00% | 0.00% | 0.00% |" in rules_report
    assert "| Overall | 1 | 1 | 100.00% | 100.00% | 100.00% |" in rules_report
    assert "| `job` | scam |" in llm_report
    assert "| `bank` | scam |" in rules_report
    assert "private" not in report
    assert b"private" not in cache.read_bytes()


def test_legitimate_only_groups_use_false_positive_rates_at_both_cutoffs():
    examples = [
        run_eval.Example(CheckRequest(message="Fixture"), "legitimate", kind, source)
        for kind, source in (
            ("otp", "synthetic"), ("otp", "synthetic"), ("otp", "synthetic"),
            ("unknown", "public:zenodo-enron"), ("unknown", "public:zenodo-enron"),
        )
    ]
    predictions = [
        run_eval.Prediction(verdict, score, "used")
        for verdict, score in (("likely_scam", 0.8), ("suspicious", 0.5), ("likely_safe", 0.0),
                               ("suspicious", 0.5), ("likely_safe", 0.0))
    ]

    report = run_eval.render_report(examples, predictions)
    strict, broad = report.split("### Suspicious or likely scam", 1)
    assert "| False-positive rate | Specificity |" in strict
    assert "| False-positive rate | Specificity |" in broad
    assert "| Precision | Recall | F1 |" not in report
    assert "| Type · `otp` | 3 | 1 | 33.33% | 66.67% |" in strict
    assert "| Type · `otp` | 3 | 1 | 66.67% | 33.33% |" in broad
    assert "| Source · `public:zenodo-enron` | 2 | 1 | 0.00% | 100.00% |" in strict
    assert "| Source · `public:zenodo-enron` | 2 | 1 | 50.00% | 50.00% |" in broad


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


def test_cache_resumes_after_interruption_and_preserves_fallback(tmp_path):
    first = run_eval.Example(CheckRequest(message="first"), "scam", "bank", "synthetic")
    other_sender = run_eval.Example(
        CheckRequest(message="first", sender="other"), "legitimate", "bank", "public:fixture",
    )
    last = run_eval.Example(CheckRequest(message="last"), "scam", "bank", "synthetic")
    used = result("likely_scam", 0.8)
    fallback = result("suspicious", 0.4, "rate_limited")
    detector = AsyncMock(side_effect=[used, fallback, KeyboardInterrupt, used, used])
    cache = tmp_path / "cache.sqlite3"

    def evaluate(examples, namespace):
        return asyncio.run(run_eval.evaluate(examples, Assessor(AsyncMock(), namespace), cache, detector=detector))

    with pytest.raises(KeyboardInterrupt):
        evaluate([first, first, other_sender, last], "model:v1")
    resumed = evaluate([first, other_sender, last], "model:v1")
    assert [row.llm_status for row in resumed] == ["used", "rate_limited", "used"]
    assert [call.args[0] for call in detector.await_args_list] == [
        first.request, other_sender.request, last.request, last.request,
    ]
    evaluate([first], "model:v2")
    with sqlite3.connect(cache) as db:
        assert db.execute("SELECT count(*) FROM predictions").fetchone() == (4,)


@pytest.mark.parametrize("fallback_available", [True, False])
def test_eval_retries_transient_failures_then_falls_back(tmp_path, monkeypatch, fallback_available):
    clock = 50.0
    waits = []

    async def sleep(delay):
        nonlocal clock
        waits.append(delay)
        clock += delay

    monkeypatch.setattr("app.detector.llm.monotonic", lambda: clock)
    monkeypatch.setattr(run_eval.asyncio, "sleep", sleep)
    primary = AsyncMock(side_effect=[
        httpx.HTTPStatusError("unavailable", request=httpx.Request("POST", "https://example.test"),
                              response=httpx.Response(503)),
        httpx.ReadTimeout("slow"),
        httpx.HTTPStatusError("deadline", request=httpx.Request("POST", "https://example.test"),
                              response=httpx.Response(504)),
    ])
    fallback = AsyncMock(return_value=RawAssessment(verdict="likely_safe", scam_type="unknown", tactics=[]))
    example = run_eval.Example(CheckRequest(message="Hello"), "legitimate", "bank", "synthetic")
    assessor = Assessor(
        primary, fallback=fallback if fallback_available else None, retries=True, interval=4,
    )
    prediction, = asyncio.run(run_eval.evaluate([example], assessor, tmp_path / "cache.sqlite3", mode="llm"))
    assert primary.await_count == 3
    assert waits == [4.0, 8.0]
    if fallback_available:
        fallback.assert_awaited_once_with("Hello", "en")
        assert prediction == run_eval.Prediction("likely_safe", 0.0, "used")
    else:
        fallback.assert_not_awaited()
        assert prediction == run_eval.Prediction("likely_safe", 0.0, "timeout")


def test_eval_retries_can_recover_and_requests_are_paced(tmp_path, monkeypatch):
    clock = 50.0
    waits = []

    async def sleep(delay):
        nonlocal clock
        waits.append(delay)
        clock += delay

    monkeypatch.setattr("app.detector.llm.monotonic", lambda: clock)
    monkeypatch.setattr(run_eval.asyncio, "sleep", sleep)
    safe = RawAssessment(verdict="likely_safe", scam_type="unknown", tactics=[])
    provider = AsyncMock(side_effect=[TimeoutError, safe, safe])
    fallback = AsyncMock(side_effect=AssertionError("Primary recovered"))
    assessor = Assessor(provider, fallback=fallback, retries=True, interval=15)
    examples = [
        run_eval.Example(CheckRequest(message=message), "legitimate", "bank", "synthetic")
        for message in ("Hello", "Hi")
    ]
    predictions = asyncio.run(run_eval.evaluate(examples, assessor, tmp_path / "cache.sqlite3"))
    assert predictions == [run_eval.Prediction("likely_safe", 0.0, "used")] * 2
    assert [call.args[0] for call in provider.await_args_list] == ["Hello", "Hello", "Hi"]
    fallback.assert_not_awaited()
    assert waits == [15, 15]


def test_modes_score_differently_and_do_not_share_cached_predictions(tmp_path):
    example = run_eval.Example(CheckRequest(message="Go to https://secure.paypa1.com."), "scam", "bank", "synthetic")
    provider = AsyncMock(return_value=RawAssessment(verdict="likely_safe", scam_type="unknown", tactics=[]))
    cache = tmp_path / "cache.sqlite3"
    for mode, expected in (
        ("rules", run_eval.Prediction("likely_scam", 0.8, "not_configured")),
        ("llm", run_eval.Prediction("likely_safe", 0.0, "used")),
        ("hybrid", run_eval.Prediction("likely_scam", 0.8, "used")),
    ):
        assert asyncio.run(run_eval.evaluate([example], Assessor(provider), cache, mode=mode)) == [expected]
    assert provider.await_count == 2


@pytest.mark.parametrize("fallback_configured", [False, True])
def test_eval_waits_when_all_providers_are_rate_limited(tmp_path, monkeypatch, fallback_configured):
    clock = 50.0
    waits = []

    async def sleep(delay):
        nonlocal clock
        waits.append(delay)
        clock += delay

    monkeypatch.setattr("app.detector.llm.monotonic", lambda: clock)
    monkeypatch.setattr(run_eval.asyncio, "sleep", sleep)
    safe = RawAssessment(verdict="likely_safe", scam_type="unknown", tactics=[])
    provider = AsyncMock(side_effect=[RateLimited, safe])
    fallback = AsyncMock(side_effect=RateLimited) if fallback_configured else None
    assessor = Assessor(provider, fallback=fallback, retries=True, interval=15)
    examples = [
        run_eval.Example(CheckRequest(message=text), "legitimate", "bank", "synthetic")
        for text in ("Hello", "Hi")
    ]
    cache = tmp_path / "cache.sqlite3"
    predictions = asyncio.run(run_eval.evaluate(examples, assessor, cache))

    assert predictions == [
        run_eval.Prediction("likely_safe", 0.0, "rate_limited"),
        run_eval.Prediction("likely_safe", 0.0, "used"),
    ]
    assert [call.args[0] for call in provider.await_args_list] == ["Hello", "Hi"]
    assert waits == [30.0]
    if fallback is not None:
        fallback.assert_awaited_once_with("Hello", "en")
    assert asyncio.run(run_eval.evaluate(examples, assessor, cache)) == predictions
    assert provider.await_count == 2


def test_cli_limit_progress_and_resume(tmp_path, monkeypatch, capsys):
    dataset = tmp_path / "eval.csv"
    report = tmp_path / "latest.md"
    cache = tmp_path / "cache.sqlite3"
    write_csv(dataset, [
        ("Hello", "legitimate", "bank", "synthetic", ""),
        ("Private text", "scam", "bank", "synthetic", ""),
    ])
    provider = AsyncMock(return_value=RawAssessment(verdict="likely_safe", scam_type="unknown", tactics=[]))
    factory_calls = []

    def factory(**kwargs):
        factory_calls.append(kwargs)
        return Assessor(provider, **kwargs)

    monkeypatch.setattr(run_eval, "configured_assessor", factory)
    monkeypatch.setattr(run_eval, "load_dotenv", lambda _path: None)
    args = ["--data", str(dataset), "--out", str(report), "--cache", str(cache), "--mode", "llm"]
    assert run_eval.main([*args, "--limit", "1", "--interval", "0.1"]) == 0
    assert "row 1/1 | ETA 0s | scored" in capsys.readouterr().err
    assert "Mode `llm` · Rows evaluated 1" in report.read_text(encoding="utf-8")
    assert run_eval.main(args) == 0
    progress = capsys.readouterr().err
    assert "row 1/2 | ETA 0s | scored" in progress
    assert "row 2/2 | ETA 0s | cached" in progress
    assert "Private text" not in progress
    assert [call.args[0] for call in provider.await_args_list] == ["Private text", "Hello"]
    assert factory_calls == [{"retries": True, "interval": 0.1}, {"retries": True, "interval": 15.0}]


def test_limit_samples_joint_strata_without_replacement(tmp_path):
    path = tmp_path / "eval.csv"
    strata = {
        ("scam", "bank", "public:fixture"): 10,
        ("legitimate", "bank", "public:fixture"): 7,
        ("scam", "parcel", "public:fixture"): 4,
        ("scam", "bank", "synthetic"): 1,
    }
    write_csv(path, [
        (f"Example {group}-{index}", *key, "")
        for group, (key, size) in enumerate(strata.items())
        for index in range(size)
    ])
    all_rows = run_eval.read_examples(path)
    sample = run_eval.read_examples(path, 10)

    assert sample == run_eval.read_examples(path, 10)
    assert len({row.request.message for row in sample}) == 10
    assert Counter((row.label, row.scam_type, row.source) for row in sample) == dict(
        zip(strata, [4, 3, 2, 1], strict=True),
    )
    largest = [row for row in sample if (row.label, row.scam_type, row.source) == next(iter(strata))]
    assert largest != all_rows[:4]
    assert len(run_eval.read_examples(path, 2)) == 2
    assert run_eval.read_examples(path, 30) == all_rows


def test_limit_still_validates_rows_after_the_prefix(tmp_path):
    path = tmp_path / "eval.csv"
    write_csv(path, [
        ("Valid", "scam", "bank", "synthetic", ""),
        ("Invalid", "unknown", "bank", "synthetic", ""),
    ])
    with pytest.raises(run_eval.DatasetError, match="requires a scam or legitimate label"):
        run_eval.read_examples(path, 1)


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


def test_cli_source_filter_checks_only_the_requested_source(tmp_path, monkeypatch):
    dataset = tmp_path / "eval.csv"
    cache = tmp_path / "cache.sqlite3"
    report = tmp_path / "india.md"
    write_csv(dataset, [
        ("Public fixture", "legitimate", "bank", "public:fixture", ""),
        ("Original synthetic fixture", "scam", "bank", "synthetic", ""),
        ("Indian fixture", "legitimate", "upi", "synthetic-india", ""),
    ])
    provider = AsyncMock(return_value=RawAssessment(verdict="likely_safe", scam_type="unknown", tactics=[]))
    monkeypatch.setattr(run_eval, "configured_assessor", lambda **kwargs: Assessor(provider, **kwargs))
    monkeypatch.setattr(run_eval, "load_dotenv", lambda _path: None)
    args = ["--data", str(dataset), "--out", str(report), "--cache", str(cache), "--mode", "hybrid"]
    assert run_eval.main([*args, "--source", "synthetic-india", "--limit", "2"]) == 0
    provider.assert_awaited_once_with("Indian fixture", "en")
    assert "Rows evaluated 1" in report.read_text(encoding="utf-8")
    assert "Source · `synthetic-india`" in report.read_text(encoding="utf-8")
