import asyncio
import os
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.bot import router as telegram_router
from app.detector.contract import CheckRequest, CheckResponse
from app.detector.links import LinkInspector
from app.detector.llm import configured_assessor
from app.detector.merge import detect
from app.guardians import GuardianStore
from app.vision import MAX_IMAGE_BYTES, ScreenshotError, ScreenshotReader

ROOT = Path(__file__).resolve().parent.parent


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
    app.state.alerted_updates = OrderedDict()
    app.state.recent_votes = OrderedDict()
    app.state.vote_lock = asyncio.Lock()
    async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False) as client:
        app.state.links = configured_link_inspector(client)
        yield


app = FastAPI(lifespan=lifespan)
app.include_router(telegram_router)
app.mount("/static", StaticFiles(directory=ROOT / "web"), name="static")


@app.exception_handler(RequestValidationError)
async def invalid_request(_request: Request, _error: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        {"detail": "Enter a message up to 8,000 characters and a sender up to 256 characters."},
        status_code=422,
        headers={"Cache-Control": "no-store"},
    )


@app.get("/", include_in_schema=False)
async def home() -> FileResponse:
    return FileResponse(ROOT / "web" / "index.html")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/check", response_model=CheckResponse)
async def check(payload: CheckRequest, request: Request, response: Response) -> CheckResponse:
    response.headers["Cache-Control"] = "no-store"
    return await detect(payload, request.app.state.assessor, request.app.state.links)


class ScreenshotResponse(CheckResponse):
    message: str


@app.post("/check/screenshot", response_model=ScreenshotResponse)
async def check_screenshot(request: Request, response: Response) -> Response | ScreenshotResponse:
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
        result = await detect(payload, request.app.state.assessor, request.app.state.links)
    except Exception:  # noqa: BLE001 - detector errors can contain the extracted text.
        return JSONResponse(
            {"detail": "Couldn't check the screenshot text. Please try again."},
            status_code=503, headers=no_store,
        )
    response.headers.update(no_store)
    return ScreenshotResponse(message=payload.message, **result.model_dump())
