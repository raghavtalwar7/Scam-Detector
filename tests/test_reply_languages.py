from string import Formatter
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi.testclient import TestClient

from app import api, bot
from app.detector.language import select_language, translate
from app.detector.llm import Assessor, RawAssessment
from app.detector.regional_translations import REGIONAL_LANGUAGES
from app.detector.translations import TRANSLATIONS
from app.telegram_reply import ReplyAction, keyboard

CASES = (
    ("ta", "இது உண்மையான செய்தியா?", "பாதுகாப்பானதாகத் தெரிகிறது", "என்ன செய்யலாம்?"),
    ("te", "ఈ సందేశం నిజమైనదా?", "సురక్షితంగా కనిపిస్తోంది", "ఏం చేయాలి?"),
    ("bn", "এই বার্তাটি কি আসল?", "সম্ভবত নিরাপদ", "কী করবেন"),
    ("mr", "हा संदेश खरा आहे का?", "बहुधा सुरक्षित", "काय करावे"),
    ("gu", "આ સંદેશ સાચો છે?", "સુરક્ષિત લાગે છે", "શું કરવું"),
    ("kn", "ಈ ಸಂದೇಶ ನಿಜವೇ?", "ಸುರಕ್ಷಿತವಾಗಿರಬಹುದು", "ಏನು ಮಾಡಬೇಕು?"),
    ("ml", "ഈ സന്ദേശം ശരിയാണോ?", "സുരക്ഷിതമെന്ന് തോന്നുന്നു", "എന്ത് ചെയ്യണം?"),
    ("pa", "ਕੀ ਇਹ ਸੁਨੇਹਾ ਅਸਲੀ ਹੈ?", "ਸੁਰੱਖਿਅਤ ਲੱਗਦਾ ਹੈ", "ਕੀ ਕਰਨਾ ਹੈ"),
    ("hinglish", "Kya yeh message asli hai?", "Safe lagta hai", "Kya karein"),
)
WEBHOOK = "/telegram/webhook"
TELEGRAM_HEADERS = {"X-Telegram-Bot-Api-Secret-Token": "test-regional-secret"}


@pytest.fixture
def regional_client(monkeypatch, tmp_path):
    monkeypatch.setenv("TELEGRAM_WEBHOOK_SECRET", TELEGRAM_HEADERS["X-Telegram-Bot-Api-Secret-Token"])
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "test-bot-token")
    monkeypatch.setenv("GUARDIAN_DB_PATH", str(tmp_path / "guardians.sqlite3"))
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(None))
    monkeypatch.setattr(bot, "telegram_request", Mock(return_value=True))
    with TestClient(api.app) as client:
        yield client


@pytest.mark.parametrize(("code", "message", "safe_label", "steps_label"), CASES)
def test_auto_detects_and_localizes_both_clients(regional_client, code, message, safe_label, steps_label):
    assert select_language(message, conversation="fr") == (code, message)
    assert select_language("1234", conversation=code) == (code, "1234")
    assert select_language(f"Please reply in {code}: Hello.") == (code, "Hello.")

    web = regional_client.post("/check", json={"message": message})
    assert web.status_code == 200
    result = web.json()
    assert (result["verdict"], result["language"], result["analysis_source"]) == ("likely_safe", code, "rules_only")
    assert result["labels"]["Likely safe"] == safe_label
    assert result["labels"]["What to do"] == steps_label
    assert result["next_steps"][0] != "Check independently before sending money or sharing private information."

    telegram = regional_client.post(WEBHOOK, headers=TELEGRAM_HEADERS, json={
        "update_id": 1, "message": {"chat": {"id": 42, "type": "private"}, "text": message},
    })
    assert telegram.status_code == 200
    reply = telegram.json()
    assert reply["method"] == "sendMessage"
    assert reply["text"].startswith(f"<b>🟢 {safe_label}</b>")
    steps = reply["reply_markup"]["inline_keyboard"][0][0]
    assert steps["text"] == steps_label
    assert ReplyAction.decode(steps["callback_data"]).language == code


@pytest.mark.parametrize("code", REGIONAL_LANGUAGES)
def test_fixed_reply_copy_covers_every_translation_key_and_format_field(code):
    assert TRANSLATIONS[code].keys() == TRANSLATIONS["hi"].keys()
    formatter = Formatter()
    for key, text in TRANSLATIONS[code].items():
        assert text.strip() and text != key
        assert {field for _, field, _, _ in formatter.parse(text)} == {
            field for _, field, _, _ in formatter.parse(key)
        }


def test_devanagari_distinguishes_hindi_and_marathi_and_hinglish_has_a_script_override():
    assert select_language("कृपया तुरंत शुल्क का भुगतान करें।")[0] == "hi"
    assert select_language("कृपया आत्ताच शुल्क भरा.")[0] == "mr"
    assert select_language("Please check the text.", explicit="hi-Latn-IN")[0] == "hinglish"
    assert select_language("We checked your recent transfer to the merchant.")[0] == "en"


def test_dynamic_explanation_cache_follows_reply_language_and_keeps_exact_quotes(regional_client, monkeypatch):
    quote = "பரிசு கிடைக்கும்"
    message = f"உங்களுக்கு {quote} என்று ஒருவர் சொன்னார்."
    explanations = {
        "ta": "பரிசைச் சொல்லி நம்ப வைக்க முயல்கிறார்கள்.",
        "te": "బహుమతి ఆశ చూపి నమ్మించడానికి ప్రయత్నిస్తున్నారు.",
        "hi": "They want you to believe the reward is real.",
    }

    async def assess(text, language):
        assert text == message
        return RawAssessment(verdict="suspicious", scam_type="unknown", tactics=[
            {"name": "reward", "quote": quote, "why": explanations[language]},
            {"name": "urgency", "quote": "Invented quote", "why": explanations[language]},
        ])

    provider = AsyncMock(side_effect=assess)
    monkeypatch.setattr(regional_client.app.state, "assessor", Assessor(provider))
    english_explanation = "A promised reward can make the request seem worth pursuing."
    for code, why in [("ta", explanations["ta"]), ("te", explanations["te"]), ("hi", translate("hi", english_explanation))]:
        for _ in range(2):
            payload = {"message": message} if code == "ta" else {"message": message, "reply_language": code}
            result = regional_client.post("/check", json=payload).json()
            assert result["language"] == code
            assert result["tactics"] == [{"name": "reward", "quote": quote, "why": why}]
    assert [call.args for call in provider.await_args_list] == [(message, code) for code in explanations]


def test_hinglish_callbacks_fit_with_a_feedback_offer():
    markup = keyboard("likely_scam", "unknown", "aftermath", True, language="hinglish", offer="abcdefghijkl", can_share=True)
    for row in markup["inline_keyboard"]:
        data = row[0]["callback_data"]
        assert len(data.encode()) <= 64
        action = ReplyAction.decode(data)
        assert (action.language, action.offer) == ("hinglish", "abcdefghijkl")
