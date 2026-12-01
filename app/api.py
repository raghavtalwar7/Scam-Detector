import asyncio
import logging
import os
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from sqlite3 import Error as SQLiteError
from uuid import UUID

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, StrictBool, field_validator, model_validator

from app.bot import router as telegram_router
from app.detector.contract import CheckRequest, CheckResponse, Verdict
from app.detector.language import LANGUAGES, translate
from app.detector.links import LinkInspector
from app.detector.llm import configured_assessor
from app.detector.merge import detect
from app.feedback import (
    FEEDBACK_FAILED,
    FEEDBACK_PRIVACY,
    FEEDBACK_PROMPT,
    FEEDBACK_SHARED,
    FeedbackOffers,
    FeedbackStore,
)
from app.guardians import GuardianStore, Vote
from app.report import (
    REPORT_COPIED,
    REPORT_COPY,
    REPORT_SELECT,
    ScamReport,
    scam_report,
)
from app.telegram_reply import TACTICS
from app.vision import MAX_IMAGE_BYTES, ScreenshotError, ScreenshotReader

ROOT = Path(__file__).resolve().parent.parent
logger = logging.getLogger(__name__)


def configured_link_inspector(client: httpx.AsyncClient) -> LinkInspector:
    return LinkInspector(client, os.getenv("SAFE_BROWSING_KEY", "").strip())


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    load_dotenv(ROOT / ".env")
    app.state.assessor = configured_assessor()
    app.state.screenshots = ScreenshotReader()
    app.state.telegram_webhook_secret = os.getenv("TELEGRAM_WEBHOOK_SECRET", "")
    app.state.telegram_bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    app.state.guardians = GuardianStore(Path(os.getenv("GUARDIAN_DB_PATH") or ROOT / "guardians.sqlite3"))
    app.state.feedback = FeedbackStore(Path(os.getenv("FEEDBACK_DB_PATH") or ROOT / "feedback.sqlite3"))
    app.state.feedback_offers = FeedbackOffers()
    app.state.alerted_updates = OrderedDict()
    app.state.recent_votes = OrderedDict()
    app.state.reply_languages = OrderedDict()
    app.state.vote_lock = asyncio.Lock()
    async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False) as client:
        app.state.links = configured_link_inspector(client)
        try:
            yield
        finally:
            app.state.feedback_offers.close()


app = FastAPI(lifespan=lifespan)
app.include_router(telegram_router)
app.mount("/static", StaticFiles(directory=ROOT / "web"), name="static")


@app.exception_handler(RequestValidationError)
async def invalid_request(request: Request, _error: RequestValidationError) -> JSONResponse:
    detail = "Enter a message up to 8,000 characters and a sender up to 256 characters."
    if request.url.path == "/feedback":
        detail = "Invalid feedback."
    return JSONResponse(
        {"detail": detail},
        status_code=422,
        headers={"Cache-Control": "no-store"},
    )


@app.get("/", include_in_schema=False)
async def home() -> FileResponse:
    return FileResponse(ROOT / "web" / "index.html")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


WEB_LABELS = (
    "Likely a scam", "Suspicious", "Likely safe", "Scam risk score", "What stood out",
    "Link checks", "What to do", "I already clicked or paid", "Your message",
    "Text from your screenshot", "Checked with rules and AI.", "Only basic checks ran.",
    "We couldn’t check enough to tell. Verify the message using a contact you trust.",
    "Copy summary", "Second Look result", "Summary copied without the original message.",
    "Your browser couldn’t copy it. Use the selected summary below.", "Select and copy this summary",
    "Was this result right?", "👍 Right", "👎 Wrong", "Thanks for your feedback.",
    FEEDBACK_PROMPT, FEEDBACK_PRIVACY, FEEDBACK_SHARED, FEEDBACK_FAILED, REPORT_COPY, REPORT_COPIED, REPORT_SELECT,
)


class WebCheckResponse(CheckResponse):
    labels: dict[str, str] = Field(default_factory=dict)
    report: ScamReport | None = None


def web_result(result: CheckResponse, message: str) -> dict:
    data = result.model_dump()
    data["report"] = scam_report(result, message)
    if result.language != "en":
        data["labels"] = {label: translate(result.language, label) for label in WEB_LABELS}
        data["labels"].update({name: translate(result.language, label) for name, label in TACTICS.items()})
    return data


@app.post("/check", response_model=WebCheckResponse)
async def check(payload: CheckRequest, request: Request, response: Response) -> WebCheckResponse:
    response.headers["Cache-Control"] = "no-store"
    result = await detect(payload, request.app.state.assessor, request.app.state.links)
    return WebCheckResponse(**web_result(result, payload.message))


class FeedbackRequest(BaseModel):
    submission: UUID
    verdict: Verdict
    vote: Vote
    language: str
    share: StrictBool = False
    message: str | None = Field(default=None, max_length=8000)

    @field_validator("language")
    @classmethod
    def supported_language(cls, language: str) -> str:
        if language not in LANGUAGES:
            raise ValueError("Unsupported language.")
        return language

    @model_validator(mode="after")
    def check_consent(self) -> "FeedbackRequest":
        if self.share:
            CheckRequest(message=self.message or "")
        elif self.message is not None:
            raise ValueError("Message requires consent.")
        return self


@app.post("/feedback")
async def feedback(payload: FeedbackRequest, request: Request) -> Response:
    headers = {"Cache-Control": "no-store"}
    try:
        shared = await run_in_threadpool(
            request.app.state.feedback.record, str(payload.submission), payload.verdict, payload.vote,
            payload.language, payload.message if payload.share else None, channel="web",
        )
    except SQLiteError:
        logger.warning("Web feedback storage unavailable.")
        return JSONResponse({"detail": "Couldn't save feedback."}, status_code=503, headers=headers)
    return JSONResponse({"shared": shared}, headers=headers)


class ScreenshotResponse(WebCheckResponse):
    message: str


@app.post("/check/screenshot", response_model=ScreenshotResponse)
async def check_screenshot(
    request: Request, response: Response,
    conversation_language: str | None = Query(default=None, max_length=32),
    reply_language: str | None = Query(default=None, max_length=32),
) -> Response | ScreenshotResponse:
    no_store = {"Cache-Control": "no-store"}
    image = bytearray()
    try:
        # Read the raw upload incrementally so no multipart parser can spool it to disk.
        async for chunk in request.stream():
            if len(image) + len(chunk) > MAX_IMAGE_BYTES:
                raise ScreenshotError(413, "Choose an image up to 2 MB.")
            image.extend(chunk)
        payload = await request.app.state.screenshots.read(image)
    except ScreenshotError as error:
        return JSONResponse({"detail": str(error)}, status_code=error.status, headers=no_store)
    finally:
        image.clear()
    try:
        payload.conversation_language = conversation_language
        payload.reply_language = reply_language
        result = await detect(payload, request.app.state.assessor, request.app.state.links)
    except Exception:  # noqa: BLE001 - detector errors can contain the extracted text.
        return JSONResponse(
            {"detail": "Couldn't check the screenshot text. Please try again."},
            status_code=503, headers=no_store,
        )
    response.headers.update(no_store)
    return ScreenshotResponse(message=payload.message, **web_result(result, payload.message))
