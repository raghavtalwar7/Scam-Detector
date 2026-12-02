from typing import Literal

from pydantic import BaseModel, Field, field_validator

Verdict = Literal["likely_scam", "suspicious", "likely_safe"]
LLMStatus = Literal[
    "used", "not_configured", "unsupported_provider", "rate_limited",
    "timeout", "provider_error", "invalid_response",
]
TextTactic = Literal[
    "impersonation", "urgency", "reward", "trust_building", "payment_request",
    "sensitive_information_request", "channel_switch",
]
TacticName = TextTactic | Literal["lookalike_link", "obscured_link", "suspicious_link"]
ScamType = Literal["parcel", "bank", "family", "job", "crypto", "unknown"]


class CheckRequest(BaseModel):
    message: str = Field(max_length=8000)
    sender: str | None = Field(default=None, max_length=256)
    reply_language: str | None = Field(default=None, max_length=32)
    conversation_language: str | None = Field(default=None, max_length=32)

    @field_validator("message")
    @classmethod
    def require_text(cls, message: str) -> str:
        if not message.strip():
            raise ValueError("Enter a message to check.")
        message.encode("utf-8")
        return message


class Tactic(BaseModel):
    name: TacticName
    quote: str
    why: str


EvidenceCheck = Literal[
    "flagged_url", "safe_browsing_clear", "lookalike_domain", "sender_mismatch",
    "obscured_url", "link_destination", "domain_age", "phone_pattern", "sender_pattern",
    "payment_request", "urgency", "brand_impersonation", "suspicious_tld",
    "account_lure", "reward_lure", "secret_handoff", "diverted_payment", "advance_fee", "guaranteed_return",
    "upi_collect", "kyc_threat", "digital_arrest", "courier_fee", "electricity_threat",
    "task_scam", "investment_tip",
]


class Evidence(BaseModel):
    check: EvidenceCheck
    detail: str


class CheckResponse(BaseModel):
    language: str = "en"
    verdict: Verdict
    score: float = Field(ge=0, le=1)
    analysis_source: Literal["llm", "rules_only"]
    llm_status: LLMStatus
    tactics: list[Tactic]
    evidence: list[Evidence]
    next_steps: list[str] = Field(min_length=1)
    aftermath: list[str] = Field(min_length=1)
