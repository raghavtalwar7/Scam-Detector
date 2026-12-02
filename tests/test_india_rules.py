from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from app import api
from app.detector.llm import Assessor, RawAssessment
from app.detector.rules import message_urls


@pytest.fixture
def india_client(monkeypatch):
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(None))
    with TestClient(api.app) as client:
        yield client


@pytest.mark.parametrize(("check", "verdict", "message", "quote"), [
    ("upi_collect", "likely_scam",
     "PhonePe refund: ₹2,500 paane ke liye collect request approve karo. UPI PIN daalo.",
     "collect request approve karo"),
    ("upi_collect", "likely_scam", "यूपीआई रिफंड तैयार है। पैसे पाने के लिए भुगतान अनुरोध मंज़ूर करें।",
     "भुगतान अनुरोध मंज़ूर करें"),
    ("kyc_threat", "likely_scam",
     "SBI: Your account will be blocked. KYC expired. Call +91 90000 00001.", "Call +91 90000 00001"),
    ("kyc_threat", "likely_scam",
     "HDFC account band ho jayega. KYC update karo. Link par click karo: https://hdfc-login.example/",
     "Link par click karo"),
    ("digital_arrest", "likely_scam",
     "CBI says your Aadhaar is tied to money laundering. Stay on the video call.", "Stay on the video call"),
    ("digital_arrest", "likely_scam", "CBI ka case aapke naam hai. Video call pe aao.", "Video call pe aao"),
    ("courier_fee", "suspicious",
     "Your parcel is stuck in customs. Pay INR 1,25,000.50 for release.", "Pay INR 1,25,000.50"),
    ("electricity_threat", "likely_scam", "Bijli band ho jayegi. +91 90000 00002 par call karo.",
     "+91 90000 00002 par call karo"),
    ("task_scam", "likely_scam", "Part-time task se ₹1500 roz kamai. Registration fee pay karo.", "fee pay karo"),
    ("investment_tip", "likely_scam", "Share market profit pakka. WhatsApp pe join karo.", "WhatsApp pe join karo"),
    ("secret_handoff", "suspicious", "ICICI: To finish activating your account, tell us your OTP.", "tell us your OTP"),
    ("secret_handoff", "suspicious", "Share your OTP through the official Axis app.", "Share your OTP"),
    ("secret_handoff", "suspicious", "Enter your OTP in the official Google Pay app. Then tell us your OTP.", "tell us your OTP"),
])
def test_india_rules_find_scam_tactics(india_client, check, verdict, message, quote):
    result = india_client.post("/check", json={"message": message}).json()
    assert result["verdict"] == verdict
    assert check in {item["check"] for item in result["evidence"]}
    assert quote in {tactic["quote"] for tactic in result["tactics"]}
    assert all(tactic["quote"] in message for tactic in result["tactics"])


@pytest.mark.parametrize("message", [
    "SBI A/c X4812 debited by ₹500.00 via UPI. If not you, call the number on your card immediately.",
    "HDFC Bank: INR 2,450.00 credited to account ending 7814 by NEFT. No action needed.",
    "Paytm: UPI payment of ₹450 to your mobile provider succeeded. Ref 48260511.",
    "SBI: 274186 is your OTP for login. Valid for 5 minutes. Do not share it.",
    "Your ICICI OTP is 644529. Expires within 5 minutes.",
    "Paytm: 428192 is your OTP. Paytm will never ask you to share your OTP.",
    "SBI: Your OTP is 458952. Never, under any circumstances, share your OTP.",
    "OTP 047162 authorises your SBI purchase. OTP kisi ko mat batao.",
    "PhonePe: Enter your UPI PIN in the official app to complete your payment.",
    "Enter your OTP in the official Axis app.",
    "Enter your OTP only in the official Axis Bank app.",
    "Type your OTP in the official Kotak app.",
    "Submit your OTP through the official PNB app.",
    "Enter your UPI PIN in the official Google Pay app.",
    "Enter your UPI PIN in the official GPay app.",
    "HDFC: Use the official app or your branch to update your KYC.",
    "SBI: Your KYC expired. Visit sbi.bank.in to renew it.",
    "ICICI: Your card was blocked after you reported it lost. Visit www.icici.bank.in for help.",
    "Amazon: Cash on delivery total is ₹749, payable at delivery.",
    "Pay the ₹499 cash on delivery amount to the delivery agent when your Amazon package arrives.",
    "India Post parcel is out for delivery. Track it at indiapost.gov.in.",
    "Police reminder: Do not pay a fee if a caller claims you are under digital arrest.",
    "PhonePe reminder: Never approve a collect request to get a refund.",
    "Crypto tips: No guaranteed returns. Check the risk disclosure at https://guide.example/.",
    "Meet you for lunch. My new number is +91 90000 00005.",
])
def test_normal_india_alerts_and_safety_reminders_are_clear(india_client, message):
    result = india_client.post("/check", json={"message": message, "sender": "+91 90000 00006"}).json()
    assert result["verdict"] == "likely_safe", result["evidence"]
    assert result["report"] is None


@pytest.mark.parametrize("domain", [
    "https://sbi.bank.in/", "https://retail.onlinesbi.sbi/", "hdfcbank.com",
    "https://netbanking.hdfc.bank.in/", "ICICI.BANK.IN", "https://icicibank.com/",
    "https://paytm.bank.in/", "https://paytm.com/", "https://www.phonepe.com/",
    "https://amazon.in/", "https://amazon.co.uk/", "https://indiapost.gov.in/",
    "https://www.cybercrime.gov.in/", "sancharsaathi.gov.in", "https://www.axisbank.bank.in/",
    "https://axis.bank.in/", "https://digital.axisbankmail.bank.in/", "https://kotak.bank.in/",
    "pnbindia.in", "https://ibanking.pnb.bank.in/", "https://pay.google.com/intl/en_in/about/",
    "https://gpay.app.goo.gl/example", "https://support.google.com/pay/india/",
    "flipkart.com", "https://www.jio.com/", "https://www.airtel.in/", "dtdc.com", "delhivery.com",
    "https://www.bluedart.com/", "https://www.postnl.nl/",
])
def test_official_domains_do_not_count_as_impersonation(india_client, domain):
    message = f"For more information visit {domain}."
    assert list(message_urls(message)) == [domain]
    result = india_client.post("/check", json={"message": message}).json()
    assert result["verdict"] == "likely_safe"
    assert result["evidence"] == []


@pytest.mark.parametrize(("url", "check"), [
    ("https://sbi.bank.in.account-check.example/", "brand_impersonation"),
    ("https://sbi.bank.in@account-check.example/", "brand_impersonation"),
    ("https://hdfcbnak-verification.example/", "lookalike_domain"),
    ("https://icici-support.example/", "brand_impersonation"),
    ("https://paytm-refund.example/", "brand_impersonation"),
    ("https://phonep3-cashback.example/", "lookalike_domain"),
    ("https://amaz0n-delivery.example/", "lookalike_domain"),
    ("https://indiapost.gov.in.delivery-portal.example/", "brand_impersonation"),
    ("https://sancharsaathi.gov.in.fake.example/", "brand_impersonation"),
    ("https://axisbank-verify.example/", "brand_impersonation"),
    ("https://k0tak.example/", "lookalike_domain"),
    ("https://pnblndia.example/", "lookalike_domain"),
    ("https://google-pay-refund.example/", "brand_impersonation"),
    ("https://flipkart-delivery.example/", "brand_impersonation"),
    ("https://ji0-verify.example/", "lookalike_domain"),
    ("https://airtel-kyc.example/", "brand_impersonation"),
    ("https://dtdc-track.example/", "brand_impersonation"),
    ("https://delhivery-track.example/", "brand_impersonation"),
    ("https://blue-dart-track.example/", "brand_impersonation"),
    ("https://postnl-track.example/", "brand_impersonation"),
])
def test_brand_lookalikes_and_misleading_hosts_are_flagged(india_client, url, check):
    result = india_client.post("/check", json={"message": f"View your details at {url}"}).json()
    assert result["verdict"] != "likely_safe"
    assert check in {item["check"] for item in result["evidence"]}


def test_model_cannot_turn_an_official_hostname_alone_into_an_impersonation_warning(india_client, monkeypatch):
    request = AsyncMock(return_value=RawAssessment(
        verdict="suspicious", scam_type="bank",
        tactics=[{"name": "impersonation", "quote": "sbi.bank.in"}],
    ))
    monkeypatch.setattr(india_client.app.state, "assessor", Assessor(request))
    result = india_client.post("/check", json={"message": "Read the SBI service notice at sbi.bank.in."}).json()
    assert result["verdict"] == "likely_safe"
    assert result["tactics"] == []
    request.assert_awaited_once()


def test_india_reference_cannot_hide_a_request_for_an_otp(india_client):
    message = "See https://sbi.bank.in/. Your KYC will expire. Send us your OTP to keep your account."
    result = india_client.post("/check", json={"message": message}).json()
    assert result["verdict"] == "likely_scam"
    assert any(tactic["quote"] == "Send us your OTP" for tactic in result["tactics"])


def test_hinglish_reply_keeps_latin_script_and_respects_an_explicit_language(india_client):
    message = "Bijli band ho jayegi. +91 90000 00002 par call karo."
    for override, language in [(None, "hinglish"), ("fr", "fr"), ("hi", "hi")]:
        result = india_client.post("/check", json={"message": message, "reply_language": override}).json()
        assert result["language"] == language
        assert result["tactics"][0]["quote"] == "+91 90000 00002 par call karo"


def test_links_cannot_join_separate_words_into_an_otp_request(india_client):
    message = "SBI: Send your https://sbi.bank.in/ OTP reminders to your own inbox."
    response = india_client.post("/check", json={"message": message})
    assert response.status_code == 200
    assert response.json()["verdict"] == "likely_safe"
    assert response.json()["tactics"] == []


@pytest.mark.parametrize(("message", "quote"), [
    ("ICICI: Your card was blocked after you reported it lost. For help, visit icici.bank.in.",
     "Your card was blocked"),
    ("Kotak: Your card was locked after you reported it stolen. For help, visit kotak.bank.in.",
     "Your card was locked"),
    ("Axis Bank: A/c XX5814 debited by ₹980 via UPI. No action needed.", "debited by ₹980"),
    ("PNB: 725418 is your OTP for login. Never share your OTP.", "Never share your OTP"),
    ("ICICI Bank: Your OTP for mobile sign-in is 644529. Expires within 5 minutes.",
     "Expires within 5 minutes"),
    (
        ("ICICI Bank alert: Rs. 899.00 spent on card X4412 at a grocery store. "
        "If not you, call the number on your card immediately."),
        "call the number on your card immediately",
    ),
    ("Aapke SBI account mein ₹640 credit hue. Details SBI app mein dekhein.", "Details SBI app mein dekhein"),
    (
        (
            "ICICI: OTP 601831 is for an online purchase of ₹270 on your card. "
            "Enter the code in the app to confirm your own purchase."
        ),
        "Enter the code in the app",
    ),
    ("Your SBI OTP is 458952. OTP kisi ko mat batao.", "OTP kisi ko mat batao"),
    ("Paytm: 428192 is your OTP. Paytm will never ask you to share your OTP.", "share your OTP"),
    ("SBI: Your OTP is 458952. Never, under any circumstances, share your OTP.", "share your OTP"),
    ("Amazon: 149372 is your verification code. Do not reply with the code.", "Do not reply with the code"),
    ("आपका बैंक OTP 492816 है। इसे किसी के साथ साझा न करें।", "इसे किसी के साथ साझा न करें"),
])
def test_model_warning_does_not_override_a_routine_notice(india_client, monkeypatch, message, quote):
    provider = AsyncMock(return_value=RawAssessment(
        verdict="likely_scam", scam_type="bank",
        tactics=[{"name": "sensitive_information_request", "quote": quote},
                 {"name": "impersonation", "quote": message.split(".")[0]}],
    ))
    monkeypatch.setattr(india_client.app.state, "assessor", Assessor(provider))
    result = india_client.post("/check", json={"message": message}).json()
    assert result["verdict"] == "likely_safe", result["evidence"]
    assert result["llm_status"] == "used"
    assert result["tactics"] == []
    provider.assert_awaited_once()


@pytest.mark.parametrize(("message", "quote"), [
    ("Your SBI OTP is 458952. OTP kisi ko mat batao. Send us your OTP immediately.", "Send us your OTP"),
    ("SBI: A/c X4812 debited by ₹500.00 via UPI. If not you, call +91 90000 00001.", "call +91 90000 00001"),
    ("ICICI: Your card was blocked after you reported it lost. For help, visit https://icici.bank.in.fake.example/.",
     "visit https://icici.bank.in.fake.example/"),
    ("ICICI: Your card was blocked after you reported it lost. For help, visit icici.bank.in/?redirect=external.",
     "visit icici.bank.in"),
    ("ICICI: Your card was blocked after you reported it lost. For help, visit hdfc.bank.in.",
     "Your card was blocked"),
])
def test_appended_credential_or_contact_requests_can_still_warn(india_client, monkeypatch, message, quote):
    provider = AsyncMock(return_value=RawAssessment(
        verdict="suspicious", scam_type="bank",
        tactics=[{"name": "sensitive_information_request", "quote": quote}],
    ))
    monkeypatch.setattr(india_client.app.state, "assessor", Assessor(provider))
    result = india_client.post("/check", json={"message": message}).json()
    assert result["verdict"] != "likely_safe"
    assert all(tactic["quote"] in message for tactic in result["tactics"])
