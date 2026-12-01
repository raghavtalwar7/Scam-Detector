import asyncio
from base64 import b64encode
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from app import api, vision
from app.detector.llm import Assessor, RateLimited

PNG = b"\x89PNG\r\n\x1a\n" + b"test image"
MESSAGE = "Please visit https://paypa1.com/."


@pytest.fixture
def screenshot_client(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARDIAN_DB_PATH", str(tmp_path / "guardians.sqlite3"))
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini")
    monkeypatch.setenv("GROQ_API_KEY", "")
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(None))
    transport = AsyncMock(return_value={"candidates": [{
        "finishReason": "STOP", "content": {"parts": [{"text": MESSAGE}]},
    }]})
    monkeypatch.setattr(vision, "post_assessment", transport)
    with TestClient(api.app) as client:
        yield client, transport


def test_screenshot_detects_extracted_text_and_returns_exact_quotes(screenshot_client):
    client, transport = screenshot_client
    response = client.post("/check/screenshot", content=PNG, headers={"Content-Type": "image/png"})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    text_result = client.post("/check", json={"message": MESSAGE}).json()
    assert response.json() == {"message": MESSAGE, **text_result}
    assert response.json()["verdict"] == "likely_scam"
    assert response.json()["tactics"][0]["quote"] in MESSAGE
    url, headers, body = transport.call_args.args
    assert "generativelanguage.googleapis.com" in url
    assert headers["x-goog-api-key"] == "fake-gemini"
    assert body["contents"][0]["parts"][0]["inlineData"] == {
        "mimeType": "image/png", "data": b64encode(PNG).decode(),
    }


@pytest.mark.parametrize(("provider", "failure", "calls"), [
    ("gemini", RateLimited(), 2),
    ("gemini", httpx.ReadTimeout("fake timeout"), 2),
    ("groq", None, 1),
])
def test_groq_vision_fallback_and_direct_selection(screenshot_client, monkeypatch, provider, failure, calls):
    client, transport = screenshot_client
    monkeypatch.setenv("LLM_PROVIDER", provider)
    monkeypatch.setenv("GROQ_API_KEY", "fake-groq")
    groq_response = {"choices": [{"finish_reason": "stop", "message": {"content": MESSAGE}}]}
    transport.side_effect = [failure, groq_response] if failure else [groq_response]
    response = client.post("/check/screenshot", content=PNG)
    assert response.status_code == 200
    assert response.json()["message"] == MESSAGE
    assert transport.await_count == calls
    url, headers, body = transport.call_args.args
    assert url.startswith("https://api.groq.com/")
    assert headers["Authorization"] == "Bearer fake-groq"
    assert body["model"] == vision.GROQ_VISION_MODEL
    assert body["messages"][0]["content"][1]["image_url"]["url"] == f"data:image/png;base64,{b64encode(PNG).decode()}"


def test_rejects_nonimages_and_oversize_uploads_before_vision(screenshot_client):
    client, transport = screenshot_client
    fake_png = client.post("/check/screenshot", content=b"not an image", headers={"Content-Type": "image/png"})
    assert fake_png.status_code == 415
    oversized = client.post("/check/screenshot", content=iter([PNG, b"x" * vision.MAX_IMAGE_BYTES]))
    assert oversized.status_code == 413
    assert oversized.headers["cache-control"] == "no-store"
    transport.assert_not_awaited()


@pytest.mark.parametrize(("text", "detail"), [
    (" ", "No readable text found"),
    ("x" * 8001, "Crop the screenshot"),
])
def test_blank_and_oversize_transcripts_are_rejected(screenshot_client, text, detail):
    client, transport = screenshot_client
    transport.return_value["candidates"][0]["content"]["parts"][0]["text"] = text
    response = client.post("/check/screenshot", content=PNG)
    assert response.status_code == 422
    assert detail in response.json()["detail"]


def test_provider_failure_has_clear_error_without_logging_content(screenshot_client, caplog):
    client, transport = screenshot_client
    transport.side_effect = ValueError(MESSAGE)
    response = client.post("/check/screenshot", content=PNG)
    assert response.status_code == 503
    assert "paste the message text" in response.json()["detail"]
    assert MESSAGE not in caplog.text + response.text


def test_missing_credentials_has_clear_error(screenshot_client, monkeypatch):
    client, transport = screenshot_client
    monkeypatch.setenv("GEMINI_API_KEY", "")
    response = client.post("/check/screenshot", content=PNG)
    assert response.status_code == 503
    assert "isn't set up" in response.json()["detail"]
    transport.assert_not_awaited()


def test_overlapping_transcriptions_share_work_without_retaining_results(monkeypatch):
    async def run():
        started = asyncio.Event()
        release = asyncio.Event()
        image = bytearray(PNG)

        async def transcribe(upload, mime):
            started.set()
            await release.wait()
            assert upload == PNG
            assert mime == "image/png"
            return vision.CheckRequest(message=MESSAGE)

        mock = AsyncMock(side_effect=transcribe)
        monkeypatch.setattr(vision, "transcribe_screenshot", mock)
        reader = vision.ScreenshotReader()
        first = asyncio.create_task(reader.read(image))
        await started.wait()
        second = asyncio.create_task(reader.read(PNG, sender="Forwarded sender"))
        await asyncio.sleep(0)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        image.clear()
        release.set()

        result = await second
        assert (result.message, result.sender) == (MESSAGE, "Forwarded sender")
        mock.assert_awaited_once()
        assert reader.in_flight == {}

        result = await reader.read(PNG)
        assert result.sender is None
        assert mock.await_count == 2
        assert reader.in_flight == {}

    asyncio.run(run())
