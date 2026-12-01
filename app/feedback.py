import re
import sqlite3
from asyncio import TimerHandle, get_running_loop
from collections import OrderedDict
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from secrets import token_urlsafe
from typing import Literal

from app.detector.contract import Verdict
from app.guardians import Vote

EMAIL_LOCAL = r"[\w.!#$%&'*+/=?^`{|}~%-]"
QUOTED_EMAIL_LOCAL = r'"(?:[^"\\\r\n]|\\[^\r\n])*"'
EMAIL = re.compile(rf"(?:{QUOTED_EMAIL_LOCAL}|(?<!{EMAIL_LOCAL}){EMAIL_LOCAL}+)@[\w-]+(?:\.[\w-]+)+")
PHONE = re.compile(r"(?<!\d)\+?\(?\d(?:[\s()./\-–]*\d){6,}(?:[ \t]*(?:ext\.?|x|#)[ \t]*\d+)?", re.IGNORECASE)
FEEDBACK_TTL = 600
FEEDBACK_PROMPT = "Share this message anonymously to improve the checker?"
FEEDBACK_PRIVACY = (
    "We remove phone numbers and emails before saving the text. "
    "Other private details may remain. Share only if you’re comfortable."
)
FEEDBACK_SHARE = "Yes, share message"
FEEDBACK_SHARED = "Thanks. Your message was shared without phone numbers or emails."
FEEDBACK_EXPIRED = "This sharing option expired. Check the message again to share it."
FEEDBACK_FAILED = "Couldn't save your feedback. Try again."


def scrub_contacts(message: str) -> str:
    return PHONE.sub("[phone]", EMAIL.sub("[email]", message))


class FeedbackStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    def record(
        self, submission: str, verdict: Verdict, vote: Vote, language: str, message: str | None,
        *, channel: Literal["web", "telegram"],
    ) -> bool:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS shared_feedback (
                    submission TEXT PRIMARY KEY, message TEXT NOT NULL, verdict TEXT NOT NULL,
                    vote TEXT NOT NULL, language TEXT NOT NULL
                )
            """)
            if channel == "web":
                db.execute("""
                    CREATE TABLE IF NOT EXISTS web_votes (
                        submission TEXT PRIMARY KEY, verdict TEXT NOT NULL, vote TEXT NOT NULL
                    )
                """)
                if not db.execute(
                    "INSERT OR IGNORE INTO web_votes VALUES (?, ?, ?)", (submission, verdict, vote),
                ).rowcount:
                    return db.execute(
                        "SELECT 1 FROM shared_feedback WHERE submission = ?", (submission,),
                    ).fetchone() is not None
            if message is not None:
                db.execute("INSERT OR IGNORE INTO shared_feedback VALUES (?, ?, ?, ?, ?)", (
                    submission, scrub_contacts(message), verdict, vote, language,
                ))
        return message is not None


@dataclass
class PendingFeedback:
    chat_id: int
    message: str
    verdict: Verdict
    language: str
    expiry: TimerHandle
    vote: Vote | None = None
    voted_message_id: int | None = None


class FeedbackOffers:
    """Keep scrubbed Telegram text in memory briefly so it can be shared after a vote."""

    def __init__(self) -> None:
        self.entries: OrderedDict[str, PendingFeedback] = OrderedDict()

    def offer(self, chat_id: int, message: str, verdict: Verdict, language: str) -> str:
        token = token_urlsafe(9)
        expiry = get_running_loop().call_later(FEEDBACK_TTL, self.discard, token)
        self.entries[token] = PendingFeedback(chat_id, scrub_contacts(message), verdict, language, expiry)
        if len(self.entries) > 1024:
            self.discard(next(iter(self.entries)))
        return token

    def get(self, token: str, chat_id: int) -> PendingFeedback | None:
        offer = self.entries.get(token)
        return offer if offer and offer.chat_id == chat_id else None

    def discard(self, token: str) -> None:
        if offer := self.entries.pop(token, None):
            offer.expiry.cancel()

    def close(self) -> None:
        for token in list(self.entries):
            self.discard(token)
