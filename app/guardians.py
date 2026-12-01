import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from secrets import token_urlsafe
from typing import Literal

from app.detector.contract import Verdict

Vote = Literal["right", "wrong"]


class GuardianStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA secure_delete = ON")
            db.execute("""
                CREATE TABLE IF NOT EXISTS guardians (
                    user_id INTEGER PRIMARY KEY,
                    guardian_id INTEGER UNIQUE,
                    code TEXT UNIQUE
                )
            """)
            yield db

    def issue_code(self, user_id: int) -> str | None:
        code = token_urlsafe(16)
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if self.is_linked(db, user_id):
                return None
            db.execute("""
                INSERT INTO guardians (user_id, code) VALUES (?, ?)
                ON CONFLICT (user_id) DO UPDATE SET code = excluded.code
            """, (user_id, code))
        return code

    @staticmethod
    def is_linked(db: sqlite3.Connection, chat_id: int) -> bool:
        return db.execute("""
            SELECT 1 FROM guardians
            WHERE (user_id = ? AND guardian_id IS NOT NULL) OR guardian_id = ?
        """, (chat_id, chat_id)).fetchone() is not None

    def link(self, code: str, guardian_id: int) -> bool:
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if self.is_linked(db, guardian_id):
                return False
            linked = db.execute("""
                UPDATE guardians SET guardian_id = ?, code = NULL
                WHERE code = ? AND user_id != ?
            """, (guardian_id, code, guardian_id)).rowcount
            if linked:
                db.execute("DELETE FROM guardians WHERE user_id = ?", (guardian_id,))
        return bool(linked)

    def unlink(self, chat_id: int) -> bool:
        with self.connect() as db:
            return bool(db.execute(
                "DELETE FROM guardians WHERE user_id = ? OR guardian_id = ?", (chat_id, chat_id),
            ).rowcount)

    def guardian_for(self, user_id: int) -> int | None:
        with self.connect() as db:
            row = db.execute("SELECT guardian_id FROM guardians WHERE user_id = ?", (user_id,)).fetchone()
        return row[0] if row else None

    def record_vote(self, verdict: Verdict, vote: Vote) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS telegram_votes (
                    verdict TEXT NOT NULL,
                    vote TEXT NOT NULL
                )
            """)
            db.execute("INSERT INTO telegram_votes (verdict, vote) VALUES (?, ?)", (verdict, vote))
