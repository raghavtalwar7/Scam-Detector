import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api import app


@pytest.fixture
def mock_gemini(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "GeMiNi")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    async_client = httpx.AsyncClient
    requests: list[httpx.Request] = []

    def install(response: httpx.Response) -> list[httpx.Request]:
        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return response

        transport = httpx.MockTransport(respond)

        def client(**kwargs):
            return async_client(transport=transport, **kwargs)

        monkeypatch.setattr(httpx, "AsyncClient", client)
        return requests

    return install


def gemini_reply(text: str, finish_reason: str = "STOP") -> httpx.Response:
    return httpx.Response(200, json={
        "candidates": [{
            "finishReason": finish_reason,
            "content": {"parts": [{"text": text}]},
        }],
    })


def test_gemini_http_request_and_response(mock_gemini):
    message = "New number. Transfer £480 to my new account."
    assessment = {
        "verdict": "likely_scam",
        "scam_type": "family",
        "tactics": [
            {"name": "channel_switch", "quote": "New number"},
            {"name": "payment_request", "quote": "Transfer £480 to my new account"},
        ],
    }
    requests = mock_gemini(gemini_reply(json.dumps(assessment)))
    with TestClient(app) as client:
        response = client.post("/check", json={"message": message, "sender": "Local only"})

    assert response.status_code == 200
    result = response.json()
    assert (result["verdict"], result["score"]) == ("likely_scam", 0.80)
    assert [tactic["quote"] for tactic in result["tactics"]] == [
        tactic["quote"] for tactic in assessment["tactics"]
    ]
    request, = requests
    assert request.method == "POST"
    assert str(request.url) == (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        "gemini-3.1-flash-lite:generateContent"
    )
    assert request.headers["x-goog-api-key"] == "test-key"
    body = json.loads(request.content)
    assert body["contents"] == [{"parts": [{"text": message}]}]
    assert "untrusted message data" in body["systemInstruction"]["parts"][0]["text"]
    config = body["generationConfig"]
    assert config["responseMimeType"] == "application/json"
    schema = config["responseJsonSchema"]
    assert set(schema["required"]) == set(assessment)
    assert set(schema["properties"]["tactics"]["items"]["required"]) == {"name", "quote"}


def test_gemini_http_429_starts_cooldown(mock_gemini):
    requests = mock_gemini(httpx.Response(429))
    with TestClient(app) as client:
        for message in ("A first message.", "A different uncached message."):
            response = client.post("/check", json={"message": message})
            assert response.status_code == 200
            assert response.json()["score"] == 0.40

    assert len(requests) == 1


@pytest.mark.parametrize("reply", [
    gemini_reply("not JSON"),
    gemini_reply("{}", finish_reason="MAX_TOKENS"),
    httpx.Response(200, json={"candidates": []}),
    httpx.Response(503),
])
def test_gemini_unusable_http_responses_use_rules(mock_gemini, reply):
    requests = mock_gemini(reply)
    with TestClient(app) as client:
        response = client.post("/check", json={"message": "Go to https://secure.paypa1.com."})

    assert response.status_code == 200
    result = response.json()
    assert (result["verdict"], result["score"]) == ("likely_scam", 0.80)
    assert [tactic["quote"] for tactic in result["tactics"]] == ["secure.paypa1.com"]
    assert len(requests) == 1
