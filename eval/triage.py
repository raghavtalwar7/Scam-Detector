"""Find comparable weekly regressions and check detector proposals offline."""

import argparse
import re
from datetime import date, timedelta
from fractions import Fraction
from pathlib import Path

from eval.weekly import read_recall

CONFUSION = re.compile(r"^\| (scam|legitimate) \| (\d+) \| (\d+) \| (\d+) \|$", re.MULTILINE)


def strict_metrics(report: str) -> dict[str, Fraction]:
    # Weekly reports include a second table for the changing OpenPhish feed.
    labelled = report.split("\n## Fresh feed evaluation\n", 1)[0]
    rows = CONFUSION.findall(labelled)
    counts = {label: tuple(map(int, cells)) for label, *cells in rows}
    if len(rows) != 2 or counts.keys() != {"scam", "legitimate"} or not sum(counts["scam"]):
        raise ValueError("Expected one labelled rules-only confusion table with scam examples.")
    hits = counts["scam"][0]
    predicted = hits + counts["legitimate"][0]
    return {"recall": Fraction(hits, sum(counts["scam"])), "precision": Fraction(hits, predicted or 1)}


def regressions(reports: Path, week: date) -> dict[str, Fraction]:
    previous = reports / f"{week - timedelta(days=7)}.md"
    current = reports / f"{week}.md"
    if not previous.exists() or read_recall(previous).sample != read_recall(current).sample:
        return {}
    before = strict_metrics(previous.read_text(encoding="utf-8"))
    after = strict_metrics(current.read_text(encoding="utf-8"))
    return {metric: before[metric] - value for metric, value in after.items() if value < before[metric]}


def verify_improvement(before: str, after: str, dropped: list[str]) -> None:
    base, candidate = strict_metrics(before), strict_metrics(after)
    for metric, value in candidate.items():
        change = value - base[metric]
        if change < 0 or (metric in dropped and change == 0):
            raise ValueError(f"Candidate must improve each regressed metric without reducing either: {metric}.")
        print(f"Strict {metric}: {float(base[metric]):.2%} → {float(value):.2%}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    compare = commands.add_parser("compare")
    compare.add_argument("reports", type=Path)
    compare.add_argument("week", type=date.fromisoformat)
    verify = commands.add_parser("verify")
    verify.add_argument("before", type=Path)
    verify.add_argument("after", type=Path)
    verify.add_argument("dropped", nargs="+", choices=("recall", "precision"))
    args = parser.parse_args()
    if args.command == "compare":
        for metric, drop in regressions(args.reports, args.week).items():
            print(f"{metric} {float(drop) * 100:.2f} percentage points")
    else:
        verify_improvement(
            args.before.read_text(encoding="utf-8"), args.after.read_text(encoding="utf-8"), args.dropped,
        )


if __name__ == "__main__":
    main()
