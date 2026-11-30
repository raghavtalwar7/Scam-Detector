from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.detector.contract import CheckRequest, CheckResponse
from app.detector.llm import configured_assessor
from app.detector.merge import merge

ROOT = Path(__file__).resolve().parent.parent


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    load_dotenv(ROOT / ".env")
    app.state.assessor = configured_assessor()
    yield


app = FastAPI(lifespan=lifespan)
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
    assessment, llm_status = await request.app.state.assessor.assess(payload.message)
    return merge(payload.message, assessment, payload.sender, llm_status=llm_status)
