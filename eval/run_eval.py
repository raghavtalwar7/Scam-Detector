"""Evaluate the shared detector on a labelled CSV."""

import argparse
import asyncio
import csv
import json
import math
import re
import sqlite3
import sys
from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable
from contextlib import closing
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from random import Random
from tempfile import NamedTemporaryFile
from time import monotonic
from typing import Literal, get_args

from dotenv import load_dotenv
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from app.detector.contract import CheckRequest, CheckResponse, LLMStatus, Verdict
from app.detector.llm import Assessor, configured_assessor
from app.detector.merge import WEIGHTS, detect, merge

DEFAULT_DATA = ROOT / "eval/data/eval.csv"
DEFAULT_REPORT = ROOT / "eval/reports/latest.md"
DEFAULT_CACHE = ROOT / "eval/.cache/predictions.sqlite3"
DEFAULT_INTERVAL = 15.0
SAMPLE_SEED = 42
LABELS = ("scam", "legitimate")
VERDICTS = get_args(Verdict)
TAG = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
Detector = Callable[[CheckRequest, Assessor], Awaitable[CheckResponse]]
Mode = Literal["rules", "llm", "hybrid"]


class DatasetError(ValueError):
    pass


@dataclass(frozen=True)
class Example:
    request: CheckRequest
    label: str
    scam_type: str
    source: str


@dataclass(frozen=True)
class Prediction:
    verdict: Verdict
    score: float
    llm_status: LLMStatus


@dataclass
class Counts:
    cells: Counter[tuple[str, Verdict]] = field(default_factory=Counter)

    def total_for(self, label: str) -> int:
        return sum(self.cells[label, verdict] for verdict in VERDICTS)

    def warned(self, label: str, *, include_suspicious: bool) -> int:
        return self.cells[label, "likely_scam"] + (
            self.cells[label, "suspicious"] if include_suspicious else 0
        )

    def metrics(self, *, include_suspicious: bool) -> tuple[float, float, float]:
        tp = self.warned("scam", include_suspicious=include_suspicious)
        fp = self.warned("legitimate", include_suspicious=include_suspicious)
        positives = self.total_for("scam")
        fn = positives - tp
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / positives if positives else 0.0
        f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0
        return precision, recall, f1


@dataclass
class Metrics:
    overall: Counts = field(default_factory=Counts)
    by_type: dict[str, Counts] = field(default_factory=lambda: defaultdict(Counts))
    by_source: dict[str, Counts] = field(default_factory=lambda: defaultdict(Counts))

    def add(self, example: Example, prediction: Prediction) -> None:
        cell = example.label, prediction.verdict
        self.overall.cells[cell] += 1
        self.by_type[example.scam_type].cells[cell] += 1
        self.by_source[example.source].cells[cell] += 1
        if example.source.startswith("public:"):
            self.by_source["public"].cells[cell] += 1


def read_examples(path: Path, limit: int | None = None) -> list[Example]:
    examples = []
    with path.open(newline="", encoding="utf-8-sig") as file:
        reader = csv.DictReader(file, strict=True)
        columns = reader.fieldnames or []
        message_column = "message" if "message" in columns else "text"
        type_column = "scam_type" if "scam_type" in columns else "type"
        required = {message_column, "label", type_column, "source"}
        if not required.issubset(columns) or len(set(columns)) != len(columns):
            raise DatasetError("CSV requires unique text (or message), label, type (or scam_type), and source columns.")
        for row in reader:
            line = reader.line_num
            if None in row or None in row.values():
                raise DatasetError(f"CSV line {line} has the wrong number of fields.")
            label = row["label"].strip()
            scam_type = row[type_column].strip()
            source = row["source"].strip()
            if label not in LABELS:
                raise DatasetError(f"CSV line {line} requires a scam or legitimate label.")
            if not TAG.fullmatch(scam_type):
                raise DatasetError(f"CSV line {line} requires a scam type slug.")
            prefix, _, name = source.partition(":")
            if source not in {"synthetic", "synthetic-india", "user-feedback"} and not (prefix == "public" and TAG.fullmatch(name)):
                raise DatasetError(f"CSV line {line} requires source public:<dataset>, synthetic, synthetic-india or user-feedback.")
            try:
                request = CheckRequest(message=row[message_column], sender=row.get("sender") or None)
            except ValidationError:
                raise DatasetError(f"CSV line {line} has an invalid message or sender.") from None
            examples.append(Example(request, label, scam_type, source))
    if not examples:
        raise DatasetError("CSV contains no evaluation rows.")
    if limit is None or limit >= len(examples):
        return examples
    return stratified_sample(examples, limit)


def stratified_sample(examples: list[Example], limit: int) -> list[Example]:
    strata = defaultdict(list)
    for index, example in enumerate(examples):
        strata[example.label, example.scam_type, example.source].append(index)

    # Reserve one row per joint stratum when the budget covers every stratum.
    # Allocate the remaining rows proportionally using the largest remainders.
    rng = Random(SAMPLE_SEED)
    groups = [strata[key] for key in sorted(strata)]
    rng.shuffle(groups)
    minimum = int(limit >= len(groups))
    budget = limit - minimum * len(groups)
    capacity = len(examples) - minimum * len(groups)
    shares = [divmod(budget * (len(group) - minimum), capacity) for group in groups]
    extras = budget - sum(quota for quota, _ in shares)
    ranked = sorted(range(len(groups)), key=lambda i: shares[i][1], reverse=True)
    extra_groups = set(ranked[:extras])
    selected = [
        index
        for i, (group, (quota, _)) in enumerate(zip(groups, shares, strict=True))
        for index in rng.sample(group, minimum + quota + (i in extra_groups))
    ]
    return [examples[index] for index in sorted(selected)]


def cache_scope(assessor: Assessor, mode: Mode) -> str:
    # Scoring changes and provider/model/prompt changes invalidate old predictions.
    digest = sha256()
    for path in [Path(__file__), *sorted((ROOT / "app/detector").glob("*.py"))]:
        digest.update(sha256(path.read_bytes()).digest())
    provider = assessor.namespace if assessor.providers else assessor.disabled_status
    return f"{digest.hexdigest()}:{mode}:{provider}"


async def predict_llm(request: CheckRequest, assessor: Assessor) -> Prediction:
    assessment, status = await assessor.assess(request.message)
    if assessment is not None:
        return Prediction(assessment.verdict, WEIGHTS[assessment.verdict], status)
    result = merge(request.message, None, request.sender, llm_status=status)
    return Prediction(result.verdict, result.score, result.llm_status)


async def evaluate(
    examples: list[Example],
    assessor: Assessor,
    cache_path: Path,
    *,
    mode: Mode = "hybrid",
    progress: bool = False,
    detector: Detector = detect,
) -> list[Prediction]:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    if mode == "rules":
        assessor = Assessor(None)
    scope = cache_scope(assessor, mode)
    # Include the sender and the field boundaries in the digest.
    keys = [sha256(json.dumps([scope, example.request.model_dump()]).encode()).hexdigest() for example in examples]
    predictions = []
    with closing(sqlite3.connect(cache_path)) as cache:
        cache.execute(
            "CREATE TABLE IF NOT EXISTS predictions ("
            "key TEXT PRIMARY KEY, verdict TEXT NOT NULL, score REAL NOT NULL, status TEXT NOT NULL)"
        )
        lookup = "SELECT verdict, score, status FROM predictions WHERE key = ?"
        saved = {key: cache.execute(lookup, (key,)).fetchone() for key in dict.fromkeys(keys)}
        remaining = sum(row is None for row in saved.values())
        scored = 0
        started = monotonic()
        if progress:
            eta = "estimating" if remaining else "0s"
            print(f"row 0/{len(keys)} | ETA {eta}", file=sys.stderr, flush=True)
        for index, (key, example) in enumerate(zip(keys, examples, strict=True), 1):
            row = saved[key]
            from_cache = row is not None
            if row is None:
                if mode == "llm":
                    prediction = await predict_llm(example.request, assessor)
                else:
                    result = await detector(example.request, assessor)
                    prediction = Prediction(result.verdict, result.score, result.llm_status)
                with cache:
                    inserted = cache.execute(
                        "INSERT INTO predictions VALUES (?, ?, ?, ?) ON CONFLICT(key) DO NOTHING",
                        (key, prediction.verdict, prediction.score, prediction.llm_status),
                    )
                    row = (prediction.verdict, prediction.score, prediction.llm_status)
                    if not inserted.rowcount:
                        row = cache.execute(lookup, (key,)).fetchone()
                saved[key] = row
                remaining -= 1
                scored += 1
            predictions.append(Prediction(*row))
            if progress:
                eta = "estimating"
                if not remaining:
                    eta = "0s"
                elif scored:
                    eta = f"{math.ceil((monotonic() - started) / scored * remaining)}s"
                status = "cached" if from_cache else "scored"
                print(f"row {index}/{len(keys)} | ETA {eta} | {status}", file=sys.stderr, flush=True)
    return predictions


def metric_tables(metrics: Metrics, *, include_suspicious: bool) -> list[str]:
    groups = [("Overall", metrics.overall)]
    groups.extend((f"Type · `{kind}`", counts) for kind, counts in sorted(metrics.by_type.items()))
    groups.extend((f"Source · `{source}`", counts) for source, counts in sorted(metrics.by_source.items()))

    scam_rows = []
    legitimate_only_rows = []
    for group, counts in groups:
        samples = counts.cells.total()
        suspicious = sum(counts.cells[label, "suspicious"] for label in LABELS)
        prefix = f"| {group} | {samples} | {suspicious} |"
        if counts.total_for("scam"):
            precision, recall, f1 = counts.metrics(include_suspicious=include_suspicious)
            scam_rows.append(f"{prefix} {precision:.2%} | {recall:.2%} | {f1:.2%} |")
        else:
            false_positives = counts.warned("legitimate", include_suspicious=include_suspicious)
            fpr, specificity = false_positives / samples, (samples - false_positives) / samples
            legitimate_only_rows.append(f"{prefix} {fpr:.2%} | {specificity:.2%} |")

    lines = []
    if scam_rows:
        lines += [
            "| Group | Samples | Suspicious | Precision | Recall | F1 |",
            "| --- | ---: | ---: | ---: | ---: | ---: |",
            *scam_rows, "",
        ]
    if legitimate_only_rows:
        lines += [
            "#### Legitimate-only groups", "",
            "| Group | Samples | Suspicious | False-positive rate | Specificity |",
            "| --- | ---: | ---: | ---: | ---: |",
            *legitimate_only_rows, "",
        ]
    return lines


def report_group(rows: list[tuple[Example, Prediction]]) -> list[str]:
    if not rows:
        return ["No rows.", ""]
    metrics = Metrics()
    false_positives = []
    false_negatives = []
    for example, prediction in rows:
        metrics.add(example, prediction)
        predicted_scam = prediction.verdict == "likely_scam"
        if predicted_scam and example.label == "legitimate":
            false_positives.append((example, prediction.score))
        if not predicted_scam and example.label == "scam":
            false_negatives.append((example, prediction.score))

    lines = [
        "### Likely scam only", "", *metric_tables(metrics, include_suspicious=False),
        "### Suspicious or likely scam", "", *metric_tables(metrics, include_suspicious=True),
        "### Confusion table", "",
        "| Expected label | likely_scam | suspicious | likely_safe |",
        "| --- | ---: | ---: | ---: |",
    ]
    for label in LABELS:
        cells = " | ".join(str(metrics.overall.cells[label, verdict]) for verdict in VERDICTS)
        lines.append(f"| {label} | {cells} |")

    lines.append("")
    for heading, errors, reverse in (
        ("Worst false positives", false_positives, True),
        ("Worst false negatives", false_negatives, False),
    ):
        lines += [f"### {heading}", ""]
        if errors:
            lines += ["| Scam type | Expected label |", "| --- | --- |"]
            for example, _ in sorted(errors, key=lambda entry: entry[1], reverse=reverse)[:10]:
                lines.append(f"| `{example.scam_type}` | {example.label} |")
        else:
            lines.append("None.")
        lines.append("")
    return lines


def render_report(examples: list[Example], predictions: list[Prediction], mode: Mode = "hybrid") -> str:
    groups = {"LLM": [], "Rules-only": []}
    statuses = Counter(prediction.llm_status for prediction in predictions)
    for example, prediction in zip(examples, predictions, strict=True):
        group = "LLM" if prediction.llm_status == "used" else "Rules-only"
        groups[group].append((example, prediction))

    lines = [
        "# Detector evaluation", "", f"Mode `{mode}` · Rows evaluated {len(predictions)}", "",
        "The strict metrics count `likely_scam` as positive. The broader metrics also count `suspicious`.",
        "For groups with scams, metrics with a zero denominator are shown as 0%.",
        "For legitimate-only groups, the false-positive rate is the share flagged at that cutoff.",
        "Specificity is the share that did not receive a flag at that cutoff.",
        "Scam types are the dataset's labels.",
        "Synthetic results describe performance on generated examples.",
        *(["User-feedback results describe reviewed opt-in samples."] if any(
            example.source == "user-feedback" for example in examples
        ) else []),
        "The strict error lists rank false positives from highest score and false negatives from lowest score.",
        "Ties follow CSV order.", "", "## Detector coverage", "",
    ]
    lines.extend(f"- {group} rows — {len(rows)}" for group, rows in groups.items())
    lines.extend(f"- `{status}` — {count}" for status, count in sorted(statuses.items()))
    for group, rows in groups.items():
        lines += ["", f"## {group} metrics", "", *report_group(rows)]
    return "\n".join(lines)


def write_report(path: Path, report: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(
        mode="w", dir=path.parent, encoding="utf-8", delete_on_close=False,
    ) as file:
        file.write(report)
        file.close()
        Path(file.name).replace(path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=(
            "CSV columns are text, label (scam or legitimate), type (a slug), "
            "source (public:<dataset>, synthetic, synthetic-india or user-feedback), and optional sender. "
            "The aliases message and scam_type are also accepted."
        ),
    )
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA, help="Labelled CSV")
    parser.add_argument("--source", help="Only evaluate rows with this exact source tag")
    parser.add_argument("--out", type=Path, default=DEFAULT_REPORT, help="Markdown report")
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE, help="SQLite prediction cache")
    parser.add_argument("--mode", choices=get_args(Mode), default="hybrid", help="Scoring mode (default: hybrid)")
    parser.add_argument(
        "--limit", type=int, help=f"Score up to N rows sampled by label, type and source (seed {SAMPLE_SEED})",
    )
    parser.add_argument(
        "--interval", type=float, default=DEFAULT_INTERVAL,
        help="Minimum seconds between requests to each provider (default: 15)",
    )
    args = parser.parse_args(argv)
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("--interval must be a positive finite number.")
    if args.limit is not None and args.limit <= 0:
        parser.error("--limit must be positive.")
    if len({path.resolve() for path in (args.data, args.out, args.cache)}) != 3:
        parser.error("--data, --out and --cache must be distinct paths.")
    try:
        examples = read_examples(args.data)
        if args.source:
            examples = [row for row in examples if row.source == args.source]
            if not examples:
                raise DatasetError(f"No evaluation rows for source {args.source}.")
        if args.limit is not None and args.limit < len(examples):
            examples = stratified_sample(examples, args.limit)
    except FileNotFoundError:
        parser.exit(1, f"Evaluation CSV missing at {args.data}.\n")
    except (DatasetError, csv.Error, UnicodeError, OSError) as error:
        detail = str(error) if isinstance(error, DatasetError) else "Could not read a valid UTF-8 CSV."
        parser.exit(1, f"{detail}\n")

    assessor = Assessor(None)
    if args.mode != "rules":
        load_dotenv(ROOT / ".env")
        assessor = configured_assessor(retries=True, interval=args.interval)
    predictions = asyncio.run(evaluate(examples, assessor, args.cache, mode=args.mode, progress=True))
    write_report(args.out, render_report(examples, predictions, args.mode))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
