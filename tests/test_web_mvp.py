from unittest.mock import AsyncMock
from urllib.parse import urlsplit

import httpx
import pytest
from fastapi.testclient import TestClient

from app import api
from app.detector.llm import Assessor, RateLimited, RawAssessment
from app.detector.rules import url_findings


@pytest.fixture
def client_and_provider(monkeypatch):
    provider = AsyncMock()
    assessor = Assessor(provider)
    monkeypatch.setattr(api, "configured_assessor", lambda: assessor)
    with TestClient(api.app) as client:
        yield client, provider


def assessment(verdict, tactics=(), scam_type="unknown"):
    return RawAssessment(verdict=verdict, scam_type=scam_type, tactics=list(tactics))


def test_live_routes(client_and_provider):
    client, provider = client_and_provider
    assert client.get("/health").json() == {"status": "ok"}
    assert 'id="check-form"' in client.get("/").text
    assert client.get("/static/check.js").status_code == 200
    provider.assert_not_awaited()


def test_family_scam_grounds_highlights_and_caches_assessment(client_and_provider):
    client, provider = client_and_provider
    message = "Hi Mum, new number! Please transfer £480 to my new account by 6."
    payment = {"name": "payment_request", "quote": "transfer £480 to my new account"}
    provider.return_value = assessment(
        "likely_scam",
        [payment, payment, {"name": "channel_switch", "quote": "new number!"},
         {"name": "urgency", "quote": "BY 6"}, {"name": "invented", "quote": "Hi Mum"}],
        "family",
    )
    response = client.post("/check", json={"message": message, "sender": "Unknown"})
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    data = response.json()
    assert set(data) == {"verdict", "score", "tactics", "evidence", "next_steps", "aftermath"}
    assert (data["verdict"], data["score"]) == ("likely_scam", 0.80)
    assert [item["quote"] for item in data["tactics"]] == ["new number!", payment["quote"]]
    assert "saved number" in data["aftermath"][0]
    assert client.post("/check", json={"message": message}).json() == data
    provider.assert_awaited_once_with(message)


def test_ordinary_message_is_likely_safe(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    result = client.post("/check", json={"message": "Dinner is at 6 as usual."}).json()
    assert (result["verdict"], result["score"]) == ("likely_safe", 0.0)
    assert result["tactics"] == result["evidence"] == []
    assert result["next_steps"] and result["aftermath"]


def test_lookalike_rule_overrides_reassuring_model(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    result = client.post("/check", json={"message": "Go to https://PayPa1.com/pay?reference=private."}).json()
    assert result["score"] == 0.8
    assert result["evidence"] == [{"check": "lookalike_domain", "detail": "paypa1.com resembles paypal.com."}]
    assert result["tactics"][0]["quote"] == "PayPa1.com"


@pytest.mark.parametrize("host", ["www.PayPa1.com", "login.secure.paypa1.com"])
@pytest.mark.parametrize("model_available", [True, False])
def test_lookalike_subdomains_keep_original_host_quote(client_and_provider, host, model_available):
    client, provider = client_and_provider
    if model_available:
        provider.return_value = assessment("likely_safe")
    else:
        provider.side_effect = httpx.ReadTimeout("timeout")

    result = client.post("/check", json={"message": f"Go to https://{host}/login."}).json()
    assert (result["verdict"], result["score"]) == ("likely_scam", 0.80)
    assert result["evidence"] == [{"check": "lookalike_domain", "detail": "paypa1.com resembles paypal.com."}]
    assert result["tactics"][0]["quote"] == host


@pytest.mark.parametrize("host", ["www.paypal.com", "paypa1.com.example", "notpaypa1.com"])
def test_official_and_unrelated_hosts_do_not_trigger_rule(client_and_provider, host):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    result = client.post("/check", json={"message": f"See https://{host}/"}).json()
    assert result["verdict"] == "likely_safe"
    assert result["evidence"] == []


def test_overlapping_cues_cannot_corroborate(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_scam", [
        {"name": "payment_request", "quote": "pay right now"},
        {"name": "urgency", "quote": "right now"},
    ])
    result = client.post("/check", json={"message": "Please pay right now."}).json()
    assert result["score"] == 0.50


@pytest.mark.parametrize("failure", [httpx.ReadTimeout("timeout"), ValueError("invalid JSON")])
def test_provider_failure_falls_back(client_and_provider, failure):
    client, provider = client_and_provider
    provider.side_effect = failure
    result = client.post("/check", json={"message": "About our next appointment"}).json()
    assert (result["verdict"], result["score"]) == ("suspicious", 0.40)


def test_rate_limit_cools_down_but_rules_still_run(client_and_provider):
    client, provider = client_and_provider
    provider.side_effect = RateLimited
    assert client.post("/check", json={"message": "Hello there."}).json()["score"] == 0.40
    result = client.post("/check", json={"message": "https://paypa1.com/"}).json()
    assert result["score"] == 0.80
    provider.assert_awaited_once()


@pytest.mark.parametrize("payload", [
    {"message": "   "}, {"message": "x" * 8001}, {"message": "hi", "sender": "x" * 257},
])
def test_invalid_input_is_rejected_before_assessment(client_and_provider, payload):
    client, provider = client_and_provider
    response = client.post("/check", json=payload)
    assert response.status_code == 422
    assert set(response.json()) == {"detail"}
    provider.assert_not_awaited()


def test_sender_evidence_is_local_and_does_not_supply_quotes(client_and_provider):
    client, provider = client_and_provider
    provider.return_value = assessment("likely_safe")
    message = "Your monthly statement is ready."
    response = client.post("/check", json={"message": message, "sender": "  PayPa1  "})
    result = response.json()
    assert result["score"] == 0.20
    assert result["tactics"] == []
    assert result["evidence"] == [
        {"check": "sender_pattern", "detail": "The sender name resembles PayPal."},
    ]
    provider.assert_awaited_once_with(message)


def test_rule_parsing_does_not_cache_submitted_urls():
    cache_before = urlsplit.cache_info()
    message = "https://account:example@ordinary.example/path?private=example#fragment"
    assert url_findings(message) == []
    assert urlsplit.cache_info() == cache_before
