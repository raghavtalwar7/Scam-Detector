"""Export opt-in examples for private review before adding them to evaluation."""

import argparse
import csv
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
FIELDS = ("text", "label", "type", "source", "verdict", "vote", "language")


def export_feedback(db_path: Path, output: Path) -> None:
    with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as db:
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'shared_feedback'",
        ).fetchone()
        rows = db.execute(
            "SELECT message, verdict, vote, language FROM shared_feedback ORDER BY rowid",
        ) if exists else ()
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open("x", encoding="utf-8", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(FIELDS)
            for message, verdict, vote, language in rows:
                writer.writerow((message, "needs_review", "unknown", "user-feedback", verdict, vote, language))


def main(argv: list[str] | None = None) -> int:
    load_dotenv(ROOT / ".env")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=Path(os.getenv("FEEDBACK_DB_PATH") or ROOT / "feedback.sqlite3"))
    parser.add_argument("--out", type=Path, default=ROOT / "eval/private/feedback-review.csv")
    args = parser.parse_args(argv)
    try:
        export_feedback(args.db, args.out)
    except FileExistsError:
        parser.exit(1, "The output file already exists. Choose a new path.\n")
    except (OSError, sqlite3.Error):
        parser.exit(1, "Could not read the feedback database or write the review CSV.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
