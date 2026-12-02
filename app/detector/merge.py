import asyncio
from collections.abc import Sequence

from pydantic import Field

from app.detector.contract import (
    CheckRequest,
    CheckResponse,
    Evidence,
    LLMStatus,
    ScamType,
    Tactic,
    Verdict,
)
from app.detector.language import select_language, translate
from app.detector.links import LinkInspector
from app.detector.llm import Assessment, Assessor
from app.detector.rules import (
    PARCEL,
    STRONG_SIGNAL_WEIGHT,
    corroborating_findings,
    phone_finding,
    sender_finding,
    text_findings,
    url_findings,
)

WEIGHTS = {"likely_scam": 0.80, "suspicious": 0.50, "likely_safe": 0.00}
EXPLANATIONS = {
    "impersonation": "The message uses a claimed identity to gain your trust.",
    "urgency": "This wording pressures you to act quickly.",
    "reward": "A promised reward can make the request seem worth pursuing.",
    "trust_building": "This wording makes the sender or offer seem more trustworthy.",
    "payment_request": "The message asks you to send money.",
    "sensitive_information_request": "The message asks for private information.",
    "channel_switch": "The message asks you to use a contact chosen by the sender.",
}
AFTERMATH_FIRST = {
    "parcel": "If you entered card details or paid, call your card provider using the number on your card.",
    "bank": "If you shared banking details or a code, call your bank using the number on your card.",
    "family": "If you sent money, ask your bank about stopping the transfer. Call your relative on their saved number.",
    "job": "If you paid a fee or deposit, contact your bank or payment provider about the payment.",
    "crypto": "If you sent crypto, contact the exchange you used through its official app or website.",
    "unknown": "If you shared payment details or sent money, contact your bank or payment provider.",
}


class DetectionResult(CheckResponse):
    scam_type: ScamType = Field(exclude=True)


def next_steps_for(verdict: Verdict, language: str = "en") -> list[str]:
    if verdict == "likely_safe":
        return [translate(language, "Check independently before sending money or sharing private information.")]
    return [translate(language, step) for step in (
        "Pause before replying, opening links, paying, or sharing details.",
        "Check the claim using an official app or a number you already know.",
    )]


def aftermath_for(scam_type: ScamType, language: str = "en") -> list[str]:
    return [translate(language, step) for step in (
        AFTERMATH_FIRST[scam_type],
        "If you entered a password, change it using the official app or website.",
        "If you only opened the page, close it.",
    )]


async def detect(
    payload: CheckRequest, assessor: Assessor, inspector: LinkInspector | None = None,
) -> DetectionResult:
    language, message = select_language(payload.message, payload.reply_language, payload.conversation_language)
    if inspector is None:
        assessment, llm_status = await assessor.assess(message, language)
        return merge(message, assessment, payload.sender, llm_status=llm_status, language=language)
    (assessment, llm_status), links = await asyncio.gather(
        assessor.assess(message, language), inspector.inspect(message, language),
    )
    return merge(message, assessment, payload.sender, llm_status=llm_status, links=links, language=language)


def merge(
    message: str, assessment: Assessment | None, sender: str | None = None, *, llm_status: LLMStatus,
    links: Sequence[tuple[Evidence, float]] = (), language: str = "en",
) -> DetectionResult:
    findings = text_findings(message, language) + url_findings(message, language)
    # These patterns can corroborate an LLM warning without lowering the fallback threshold.
    corroboration = corroborating_findings(message, language) if assessment and assessment.verdict == "suspicious" else []
    advance_fee_quotes = {tactic.quote for evidence, _, tactic in findings if evidence.check == "advance_fee"}
    findings.extend(
        (evidence, weight, tactic)
        for evidence, weight, tactic in corroboration
        if evidence.check != "advance_fee" or tactic.quote not in advance_fee_quotes
    )
    evidence = {
        (weight, finding.check, finding.detail): finding for finding, weight, _ in findings
    }
    evidence.update({(weight, finding.check, finding.detail): finding for finding, weight in links})
    for signal in (sender_finding(sender, language), phone_finding(message, sender, language)):
        if signal:
            finding, weight = signal
            evidence[weight, finding.check, finding.detail] = finding
    strong_checks = {check for weight, check, _ in evidence if weight >= STRONG_SIGNAL_WEIGHT}
    rule_score = max((weight for weight, _, _ in evidence), default=0.0)
    if corroboration or len(strong_checks) >= 3:
        rule_score = max(rule_score, WEIGHTS["likely_scam"])
    score = max(rule_score, WEIGHTS[assessment.verdict]) if assessment else rule_score
    verdict: Verdict = "likely_safe"
    if score >= 0.80:
        verdict = "likely_scam"
    elif score >= 0.40:
        verdict = "suspicious"

    tactics = {}
    for _, _, tactic in findings:
        tactics.setdefault((tactic.name, tactic.quote), tactic)
    if assessment:
        for span in assessment.spans:
            quote = message[span.start:span.end]
            if any(
                tactic.name == span.name and (quote in tactic.quote or tactic.quote in quote)
                for _, _, tactic in findings
            ):
                continue
            tactics[span.name, quote] = Tactic(
                name=span.name, quote=quote, why=span.why or translate(language, EXPLANATIONS[span.name]),
            )

    scam_type = assessment.scam_type if assessment else "unknown"
    if scam_type == "unknown" and PARCEL.search(message):
        scam_type = "parcel"
    return DetectionResult(
        language=language,
        verdict=verdict,
        score=score,
        analysis_source="llm" if assessment else "rules_only",
        llm_status=llm_status,
        scam_type=scam_type,
        tactics=sorted(tactics.values(), key=lambda tactic: (message.index(tactic.quote), tactic.name)),
        evidence=[evidence[key] for key in sorted(evidence, key=lambda key: (-key[0], key[1], key[2]))],
        next_steps=next_steps_for(verdict, language),
        aftermath=aftermath_for(scam_type, language),
    )
