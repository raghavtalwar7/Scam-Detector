"""Prepare weekly phishing evaluation inputs, reports, and regression alerts."""

import argparse
import csv
import json
import re
import subprocess
from dataclasses import dataclass
from datetime import date, timedelta
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from eval.run_eval import DEFAULT_DATA, read_examples, write_report

LIMIT = 100
FEED_LIMIT = 25
DROP_THRESHOLD = Fraction(5, 100)
TEMPLATES = (
    ("bank", "Your account has been locked. Verify your account at {url} within 24 hours."),
    ("parcel", "Delivery failed. Please pay the rebooking fee at {url} to arrange a new delivery."),
    ("unknown", "A document was shared with you. Open {url} to view it."),
)
CONFUSION = re.compile(r"^\| scam \| ([0-9]+) \| ([0-9]+) \| ([0-9]+) \|$", re.MULTILINE)
SUMMARY = re.compile(r"^<!-- weekly-recall-v1 sample=([0-9a-f]{64}) hits=([0-9]+) total=([0-9]+) -->$", re.MULTILINE)


@dataclass(frozen=True)
class Recall:
    sample: str
    hits: int
    total: int

    def __post_init__(self) -> None:
        if self.total <= 0 or not 0 <= self.hits <= self.total:
            raise ValueError("Weekly report has invalid recall counts.")

    @property
    def value(self) -> Fraction:
        return Fraction(self.hits, self.total)

    def marker(self) -> str:
        return f"<!-- weekly-recall-v1 sample={self.sample} hits={self.hits} total={self.total} -->"


def prepare_feed(feed: Path, output: Path) -> int:
    hosts = set()
    with feed.open(encoding="utf-8-sig") as source, output.open("w", encoding="utf-8", newline="") as target:
        writer = csv.writer(target)
        writer.writerow(("text", "label", "type", "source"))
        for line in source:
            url = line.strip()
            if len(url) > 2048 or re.search(r"[\s<>\x00-\x1f\x7f\"']", url):
                continue
            try:
                parts = urlsplit(url)
                host = parts.hostname
                _ = parts.port
            except ValueError:
                continue
            if parts.scheme not in {"http", "https"} or not host or parts.username is not None:
                continue
            host = host.rstrip(".")
            if not host or host in hosts:
                continue
            kind, template = TEMPLATES[len(hosts) % len(TEMPLATES)]
            link = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
            writer.writerow((template.format(url=link), "scam", kind, "synthetic"))
            hosts.add(host)
            if len(hosts) == FEED_LIMIT:
                break
    if not hosts:
        raise ValueError("Phishing feed contains no usable HTTP or HTTPS URLs.")
    return len(hosts)


def assemble(week: date, labelled_report: Path, feed_report: Path, output: Path) -> None:
    labelled = labelled_report.read_text(encoding="utf-8")
    feed = feed_report.read_text(encoding="utf-8")
    examples = read_examples(DEFAULT_DATA, LIMIT)
    sample_rows = [(row.request.model_dump(), row.label, row.scam_type, row.source) for row in examples]
    sample = sha256(json.dumps(sample_rows, sort_keys=True).encode()).hexdigest()
    counts = CONFUSION.findall(labelled)
    if f"Mode `rules` · Rows evaluated {len(examples)}\n" not in labelled or len(counts) != 1:
        raise ValueError("Expected one rules-only confusion table for the weekly labelled sample.")
    hits, suspicious, safe = map(int, counts[0])
    total = hits + suspicious + safe
    if total != sum(row.label == "scam" for row in examples):
        raise ValueError("Weekly recall counts do not match the labelled sample.")
    recall = Recall(sample, hits, total)
    write_report(output, "\n".join((
        f"# Weekly phishing evaluation · {week.isoformat()}", "", recall.marker(), "",
        "## Labelled evaluation", "",
        f"Strict recall used for regression alerts is {float(recall.value):.2%} ({hits}/{total}).", "",
        report_section(labelled), "",
        "## Fresh feed evaluation", "",
        "Synthetic messages use links from the [OpenPhish Community Feed](https://openphish.com/phishing_feeds.html).",
        "This sample contains only phishing examples and changes each week.", "",
        report_section(feed), "",
    )))


def report_section(report: str) -> str:
    return re.sub(r"^(#{2,}) ", r"#\1 ", report.partition("\n")[2].strip(), flags=re.MULTILINE)


def append_evidence(week: date, log: Path) -> None:
    with log.open("a", encoding="utf-8") as file:
        file.write(
            f"| {week} | Automate | Publish weekly phishing evaluation | Cloud | unknown | unknown | unknown "
            "| this PR | Ran the rules-only detector on the labelled sample and fresh feed cases "
            "and generated the Markdown report. |\n"
        )


def read_recall(path: Path) -> Recall:
    summaries = SUMMARY.findall(path.read_text(encoding="utf-8"))
    if len(summaries) != 1:
        raise ValueError(f"Expected one weekly recall marker in {path.name}.")
    sample, hits, total = summaries[0]
    return Recall(sample, int(hits), int(total))


def recall_drop(reports: Path, week: date) -> tuple[Recall, Recall] | None:
    current = read_recall(reports / f"{week}.md")
    prior = reports / f"{week - timedelta(days=7)}.md"
    if not prior.exists():
        return None
    previous = read_recall(prior)
    if previous.sample == current.sample and previous.value - current.value > DROP_THRESHOLD:
        return previous, current
    return None


def regression_summary(reports: Path, week: date) -> str | None:
    if (regression := recall_drop(reports, week)) is None:
        return None
    previous, current = regression
    drop = float(previous.value - current.value) * 100
    return (
        f"Strict rules-only recall fell by {drop:.2f} percentage points on the same labelled sample.\n\n"
        f"- {week - timedelta(days=7)} · {float(previous.value):.2%} ({previous.hits}/{previous.total})\n"
        f"- {week} · {float(current.value):.2%} ({current.hits}/{current.total})"
    )


def report_pr_body(reports: Path, week: date) -> str:
    body = (
        f"Automate stage. Generated the {week} report by running the detector in rules-only mode "
        "on the labelled sample and fresh feed messages. This scheduled workflow has no Codex task header, "
        "so model, effort, and reason are recorded as unknown in the evidence log."
    )
    if summary := regression_summary(reports, week):
        body += f"\n\n## Recall regression\n\n{summary}"
    return body


def open_alert(reports: Path, week: date, report_url: str) -> None:
    if (summary := regression_summary(reports, week)) is None:
        print("No comparable recall drop above 5 percentage points.")
        return
    title = f"Weekly phishing recall regression for {week}"
    found = subprocess.run(
        ["gh", "issue", "list", "--state", "all", "--search", f'"{title}" in:title', "--json", "title"],
        check=True, capture_output=True, text=True,
    )
    if any(issue["title"] == title for issue in json.loads(found.stdout)):
        print("The recall issue already exists for this week.")
        return
    body = f"{summary}\n\n[Weekly report]({report_url})\n"
    subprocess.run(["gh", "issue", "create", "--title", title, "--body-file", "-"], check=True, input=body, text=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    feed = commands.add_parser("prepare-feed")
    feed.add_argument("feed", type=Path)
    feed.add_argument("output", type=Path)
    report = commands.add_parser("assemble")
    report.add_argument("week", type=date.fromisoformat)
    report.add_argument("labelled_report", type=Path)
    report.add_argument("feed_report", type=Path)
    report.add_argument("output", type=Path)
    evidence = commands.add_parser("record-evidence")
    evidence.add_argument("week", type=date.fromisoformat)
    evidence.add_argument("log", type=Path)
    pr_body = commands.add_parser("pr-body")
    pr_body.add_argument("week", type=date.fromisoformat)
    pr_body.add_argument("reports", type=Path)
    alert = commands.add_parser("alert")
    alert.add_argument("week", type=date.fromisoformat)
    alert.add_argument("reports", type=Path)
    alert.add_argument("report_url")
    args = parser.parse_args()
    if args.command == "prepare-feed":
        print(f"Prepared {prepare_feed(args.feed, args.output)} synthetic feed messages.")
    elif args.command == "assemble":
        assemble(args.week, args.labelled_report, args.feed_report, args.output)
    elif args.command == "record-evidence":
        append_evidence(args.week, args.log)
    elif args.command == "pr-body":
        print(report_pr_body(args.reports, args.week))
    else:
        open_alert(args.reports, args.week, args.report_url)


if __name__ == "__main__":
    main()
