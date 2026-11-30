import os
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.bot import router as telegram_router
from app.detector.contract import CheckRequest, CheckResponse
from app.detector.llm import configured_assessor
from app.detector.merge import detect
from app.guardians import GuardianStore

ROOT = Path(__file__).resolve().parent.parent


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    load_dotenv(ROOT / ".env")
    app.state.assessor = configured_assessor()
    app.state.telegram_webhook_secret = os.getenv("TELEGRAM_WEBHOOK_SECRET", "")
    app.state.telegram_bot_token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    app.state.guardians = GuardianStore(Path(os.getenv("GUARDIAN_DB_PATH") or ROOT / "guardians.sqlite3"))
    app.state.alerted_updates = OrderedDict()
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
    return await detect(payload, request.app.state.assessor)
