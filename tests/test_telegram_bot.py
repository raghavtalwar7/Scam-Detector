from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from app import api, bot
from app.detector.llm import Assessor, RawAssessment

SECRET_HEADER = "X-Telegram-Bot-Api-Secret-Token"
SECRET = "test-webhook-secret"
WEBHOOK = "/telegram/webhook"
CHAT_ID = 123456789


@pytest.fixture
def telegram(monkeypatch):
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET", SECRET)
    provider = AsyncMock(return_value=RawAssessment(verdict="likely_safe", scam_type="unknown", tactics=[]))
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(provider))
    with TestClient(api.app) as client:
        yield client, provider


def deliver(client, **message):
    response = client.post(
        WEBHOOK,
        headers={SECRET_HEADER: SECRET},
        json={"update_id": 1, "message": {"chat": {"id": CHAT_ID}, **message}},
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    reply = response.json()
    assert reply == {"method": "sendMessage", "chat_id": CHAT_ID, "text": reply["text"]}
    return reply["text"]


@pytest.mark.parametrize(("origin", "sender"), [
    (None, None),
    ({"type": "user", "sender_user": {"first_name": "PayPa1"}}, "PayPa1"),
    ({"type": "hidden_user", "sender_user_name": "Private name"}, None),
    ({"type": "channel", "chat": {"title": "Private channel", "username": "PayPa1"}}, "PayPa1"),
])
def test_forwarded_and_pasted_text_share_web_detector(telegram, monkeypatch, caplog, origin, sender):
    client, provider = telegram
    detector = AsyncMock(wraps=bot.detect)
    monkeypatch.setattr(bot, "detect", detector)
    message = "  Private order: go to https://PayPa1.com/pay.  "
    web_result = client.post("/check", json={"message": message, "sender": sender}).json()
    reply = deliver(client, text=message, forward_origin=origin, **{"from": {"first_name": "Person forwarding"}})

    provider.assert_awaited_once_with(message)
    payload = detector.await_args.args[0]
    assert (payload.message, payload.sender) == (message, sender)
    assert web_result["verdict"] == "likely_scam"
    assert reply.startswith("Likely a scam\n")
    assert "Uses a link that looks like a real website" in reply
    assert all(step in reply for step in web_result["next_steps"])
    assert "Private order" not in reply + caplog.text
    assert "PayPa1.com" not in reply + caplog.text


def test_safe_reply_includes_next_steps(telegram):
    client, _ = telegram
    reply = deliver(client, text="Dinner is at seven.")
    assert reply.startswith("Likely safe\n")
    assert "No clear warning signs found." in reply
    assert "Check independently" in reply


def test_reply_lists_at_most_three_distinct_tactics(telegram):
    client, provider = telegram
    provider.return_value = RawAssessment(verdict="suspicious", scam_type="unknown", tactics=[
        {"name": "impersonation", "quote": "Support team"},
        {"name": "impersonation", "quote": "Payroll team"},
        {"name": "reward", "quote": "bonus"},
        {"name": "trust_building", "quote": "our long history"},
        {"name": "channel_switch", "quote": "get in touch"},
    ])
    reply = deliver(client, text="Support team and Payroll team offer a bonus. Remember our long history? Get in touch.")
    assert reply.startswith("Suspicious message\n")
    signs = reply.split("What stood out\n")[1].split("\n\n")[0].splitlines()
    assert signs == ["• Claims to be someone you trust", "• Promises a reward", "• Tries to win your trust"]


@pytest.mark.parametrize("message", [{"photo": [{"file_id": "fake"}]}, {"text": "/start"}])
def test_non_text_and_start_explain_how_to_send_text(telegram, message):
    client, provider = telegram
    reply = deliver(client, **message)
    assert "Forward a text message or paste" in reply
    assert "If an AI check is set up, it sees the text." in reply
    provider.assert_not_awaited()


@pytest.mark.parametrize("text", ["  ", "x" * 8001])
def test_invalid_text_is_not_checked(telegram, text):
    client, provider = telegram
    assert "1 to 8,000 characters" in deliver(client, text=text)
    provider.assert_not_awaited()


def test_non_message_update_is_acknowledged(telegram):
    client, provider = telegram
    response = client.post(WEBHOOK, headers={SECRET_HEADER: SECRET}, json={"update_id": 2, "callback_query": {}})
    assert response.status_code == 200
    assert response.content == b""
    provider.assert_not_awaited()


def test_provider_timeout_still_uses_rules(telegram):
    client, provider = telegram
    provider.side_effect = httpx.ReadTimeout("provider detail")
    assert deliver(client, text="Go to https://paypa1.com/").startswith("Likely a scam\n")


def test_detector_failure_replies_without_logging_request_text(telegram, caplog):
    client, provider = telegram
    message = "Private test message"
    provider.side_effect = RuntimeError(message)
    reply = deliver(client, text=message)
    assert "I couldn't check this message." in reply
    assert message not in reply + caplog.text


@pytest.mark.parametrize("secret", [None, "incorrect", "é"])
def test_unauthenticated_updates_are_rejected_before_parsing(telegram, secret):
    client, provider = telegram
    headers = {SECRET_HEADER: secret.encode("latin-1")} if secret else {}
    assert client.post(WEBHOOK, headers=headers, content=b"invalid JSON").status_code == 403
    provider.assert_not_awaited()


def test_malformed_updates_return_fixed_error(telegram, caplog):
    client, provider = telegram
    private_text = "Private malformed message"
    response = client.post(WEBHOOK, headers={SECRET_HEADER: SECRET}, json={"message": {"text": private_text}})
    assert response.status_code == 400
    assert response.json() == {"detail": "Invalid Telegram update."}
    assert private_text not in response.text + caplog.text
    provider.assert_not_awaited()


def test_webhook_is_disabled_without_secret(monkeypatch):
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET", "")
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(None))
    with TestClient(api.app) as client:
        assert client.post(WEBHOOK, headers={SECRET_HEADER: SECRET}, json={}).status_code == 503
        assert client.get("/health").status_code == 200
