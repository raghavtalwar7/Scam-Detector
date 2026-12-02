import asyncio
import json
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from app import api
from app.detector.llm import Assessor, RawAssessment

app = api.app
POSTNL_MESSAGE = (
    "Your parcel could not be delivered. Pay the €1.99 redelivery "
    "fee within 24 hours: http://postnl-redelivery.top/pay"
)


@pytest.fixture
def mock_gemini(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "GeMiNi")
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    monkeypatch.setenv("GROQ_API_KEY", "")  # Override any local .env value.
    async_client = httpx.AsyncClient
    requests: list[httpx.Request] = []

    def install(*replies: httpx.Response) -> list[httpx.Request]:
        def respond(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return replies[len(requests) - 1]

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
        "gemini-3.5-flash-lite:generateContent"
    )
    assert request.headers["x-goog-api-key"] == "test-key"
    body = json.loads(request.content)
    assert body["contents"] == [{"role": "user", "parts": [{"text": message}]}]
    assert "untrusted message data" in body["systemInstruction"]["parts"][0]["text"]
    assert "in English in the why field" in body["systemInstruction"]["parts"][0]["text"]
    config = body["generationConfig"]
    assert config["thinkingConfig"] == {"thinkingLevel": "MINIMAL"}
    assert request.extensions["timeout"]["read"] == 20
    assert request.extensions["timeout"]["connect"] == 5
    assert config["responseMimeType"] == "application/json"
    schema = config["responseJsonSchema"]
    assert set(schema["required"]) == set(assessment)
    assert set(schema["properties"]["tactics"]["items"]["required"]) == {"name", "quote", "why"}


def test_gemini_http_429_starts_cooldown(mock_gemini):
    requests = mock_gemini(httpx.Response(429))
    with TestClient(app) as client:
        for message in ("A first message.", "A different uncached message."):
            response = client.post("/check", json={"message": message})
            assert response.status_code == 200
            assert response.json()["score"] == 0.0

    assert len(requests) == 1


@pytest.mark.parametrize(("reply", "status"), [
    (gemini_reply("not JSON"), "invalid_response"),
    (gemini_reply("{}", finish_reason="MAX_TOKENS"), "invalid_response"),
    (httpx.Response(200, json={"candidates": []}), "invalid_response"),
    (httpx.Response(503), "provider_error"),
])
def test_gemini_unusable_http_responses_use_rules(mock_gemini, reply, status):
    requests = mock_gemini(reply)
    with TestClient(app) as client:
        response = client.post("/check", json={"message": "Go to https://secure.paypa1.com."})

    assert response.status_code == 200
    result = response.json()
    assert (result["verdict"], result["score"]) == ("likely_scam", 0.80)
    assert (result["analysis_source"], result["llm_status"]) == ("rules_only", status)
    assert [tactic["quote"] for tactic in result["tactics"]] == ["secure.paypa1.com"]
    assert len(requests) == 1


@pytest.mark.parametrize(("status", "source"), [
    ("used", "llm"), ("rate_limited", "rules_only"), ("not_configured", "rules_only"),
])
def test_postnl_redelivery_verdict_is_repeatable(mock_gemini, monkeypatch, tmp_path, status, source):
    monkeypatch.setattr(api, "ROOT", tmp_path)
    monkeypatch.delenv("LLM_PROVIDER")
    monkeypatch.delenv("GEMINI_API_KEY")
    env = "LLM_PROVIDER=gemini\n"
    if status != "not_configured":
        env += "GEMINI_API_KEY=from-dotenv\n"
    (tmp_path / ".env").write_text(env)
    # Return only a partial finding to reproduce the original inconsistent result.
    reply = gemini_reply(json.dumps({
        "verdict": "suspicious", "scam_type": "unknown",
        "tactics": [{"name": "urgency", "quote": "24 hours"}],
    }))
    requests = mock_gemini(httpx.Response(429) if status == "rate_limited" else reply)

    with TestClient(app) as client:
        response = client.post("/check", json={"message": POSTNL_MESSAGE})
        assert response.status_code == 200
        result = response.json()
        assert client.post("/check", json={"message": POSTNL_MESSAGE}).json() == result

    assert (result["verdict"], result["score"]) == ("likely_scam", 0.80)
    assert (result["analysis_source"], result["llm_status"]) == (source, status)
    assert len(result["tactics"]) == 4
    assert {item["name"]: item["quote"] for item in result["tactics"]} == {
        "payment_request": "Pay the €1.99 redelivery fee",
        "urgency": "within 24 hours",
        "impersonation": "postnl-redelivery.top",
        "suspicious_link": "postnl-redelivery.top",
    }
    assert all(item["quote"] in POSTNL_MESSAGE for item in result["tactics"])
    evidence = {item["check"]: item["detail"] for item in result["evidence"]}
    assert evidence.keys() == {"payment_request", "urgency", "brand_impersonation", "suspicious_tld"}
    assert "PostNL" in evidence["brand_impersonation"]
    assert ".top" in evidence["suspicious_tld"]
    assert "card provider" in result["aftermath"][0]
    if status == "not_configured":
        assert not requests
    else:
        request, = requests
        assert request.headers["x-goog-api-key"] == "from-dotenv"
        assert json.loads(request.content)["generationConfig"]["responseMimeType"] == "application/json"


def groq_reply() -> httpx.Response:
    return httpx.Response(200, json={"choices": [{
        "finish_reason": "stop",
        "message": {"content": '{"verdict":"likely_safe","scam_type":"unknown","tactics":[]}'},
    }]})


@pytest.mark.parametrize("gemini_failure", [httpx.Response(503), httpx.Response(429), gemini_reply("{}")])
def test_groq_fallback_uses_a_valid_assessment(mock_gemini, monkeypatch, gemini_failure):
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
    requests = mock_gemini(gemini_failure, groq_reply())
    message = "Meet me at noon."
    payload = {"message": message, "reply_language": "ta"}
    with TestClient(app) as client:
        response = client.post("/check", json=payload)
        assert response.json() == client.post("/check", json=payload).json()

    assert (response.json()["llm_status"], response.json()["verdict"]) == ("used", "likely_safe")
    gemini, groq = requests
    assert gemini.url.host == "generativelanguage.googleapis.com"
    assert str(groq.url) == "https://api.groq.com/openai/v1/chat/completions"
    assert groq.headers["Authorization"] == "Bearer test-groq-key"
    body = json.loads(groq.content)
    assert body["model"] == "openai/gpt-oss-20b"
    assert body["messages"][0]["role"] == "system"
    assert "in Tamil in the why field" in body["messages"][0]["content"]
    assert body["messages"][1] == {"role": "user", "content": message}
    schema = body["response_format"]["json_schema"]
    assert schema["strict"] is True
    assert schema["schema"]["additionalProperties"] is False
    assert schema["schema"]["properties"]["tactics"]["items"]["additionalProperties"] is False


def test_groq_selected_as_primary(mock_gemini, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
    requests = mock_gemini(groq_reply())
    with TestClient(app) as client:
        assert client.post("/check", json={"message": "Hello"}).json()["llm_status"] == "used"
    assert [request.url.host for request in requests] == ["api.groq.com"]


def test_gemini_cooldown_leaves_groq_available(mock_gemini, monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
    requests = mock_gemini(httpx.Response(429), groq_reply(), httpx.Response(503))
    with TestClient(app) as client:
        assert client.post("/check", json={"message": "Hello"}).json()["llm_status"] == "used"
        result = client.post("/check", json={"message": "Different message"}).json()
    assert (result["analysis_source"], result["llm_status"]) == ("rules_only", "provider_error")
    assert [request.url.host for request in requests] == ["generativelanguage.googleapis.com", "api.groq.com", "api.groq.com"]


def test_concurrent_checks_share_one_assessment():
    async def assess(_message: str, _language: str) -> RawAssessment:
        await asyncio.sleep(0)
        return RawAssessment(verdict="likely_safe", scam_type="unknown", tactics=[])

    async def check_twice() -> None:
        provider = AsyncMock(side_effect=assess)
        assessor = Assessor(provider)
        first, second = await asyncio.gather(assessor.assess(POSTNL_MESSAGE), assessor.assess(POSTNL_MESSAGE))
        assert first == second
        assert first[1] == "used"
        provider.assert_awaited_once_with(POSTNL_MESSAGE, "en")

    asyncio.run(check_twice())
