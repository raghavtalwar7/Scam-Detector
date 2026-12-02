from html import escape
from typing import Literal

from pydantic import BaseModel

from app.detector.contract import CheckResponse, ScamType, TacticName, Verdict
from app.detector.language import supported_language, translate
from app.detector.merge import aftermath_for, next_steps_for
from app.feedback import FEEDBACK_SHARE
from app.guardians import Vote
from app.report import REPORT_COPY, ScamReport

VERDICTS: dict[Verdict, str] = {
    "likely_scam": "🔴 Likely a scam",
    "suspicious": "🟠 Suspicious message",
    "likely_safe": "🟢 Likely safe",
}
TACTICS: dict[TacticName, str] = {
    "impersonation": "Claims to be someone you trust",
    "urgency": "Pushes you to act fast",
    "reward": "Promises a reward",
    "trust_building": "Tries to win your trust",
    "payment_request": "Asks you to pay",
    "sensitive_information_request": "Asks for private information",
    "channel_switch": "Asks you to use a link or contact",
    "lookalike_link": "Uses a link that looks like a real website",
    "obscured_link": "Hides where a link goes",
    "suspicious_link": "Uses an unusual link",
}
LINK_ORDER = ("link_destination", "domain_age", "flagged_url", "safe_browsing_clear")
NO_PREVIEWS = {"is_disabled": True}
SUMMARY_LIMIT = 2450  # Leave room for the report, feedback prompt and expanded guidance.

View = Literal["summary", "steps", "aftermath"]


class ReplyAction(BaseModel):
    action: View | Vote | Literal["share"]
    view: View
    verdict: Verdict
    scam_type: ScamType
    voted: bool
    language: str = "en"
    offer: str = ""

    @classmethod
    def decode(cls, data: str) -> "ReplyAction | None":
        try:
            prefix, action, view, verdict, scam_type, voted, *locale = data.split(":")
            if prefix != "sl" or len(locale) > 2:
                return None
            language = supported_language(locale[0]) if locale else "en"
            if language:
                return cls.model_validate({
                    "action": action, "view": view, "verdict": verdict, "scam_type": scam_type, "voted": voted,
                    "language": language, "offer": locale[1] if len(locale) == 2 else "",
                })
        except ValueError:
            pass
        return None


def keyboard(
    verdict: Verdict, scam_type: ScamType, view: View = "summary", voted: bool = False, *, language: str = "en",
    offer: str = "", can_share: bool = False, report_text: str = "",
) -> dict:
    def button(label: str, action: View | Vote | Literal["share"]) -> dict[str, str]:
        callback = f"sl:{action}:{view}:{verdict}:{scam_type}:{int(voted)}"
        if language != "en" or offer:
            callback += f":{language}"
        if offer:
            callback += f":{offer}"
        return {"text": translate(language, label), "callback_data": callback}

    rows = [
        [button("What to do", "steps")] if view != "steps" else [button("Close tips", "summary")],
        [button("I already clicked or paid", "aftermath")] if view != "aftermath" else [
            button("Close tips", "summary"),
        ],
    ]
    if not voted:
        rows.append([button("👍 Right", "right"), button("👎 Wrong", "wrong")])
    elif can_share:
        rows.append([button(FEEDBACK_SHARE, "share")])
    if 1 <= units(report_text) <= 256 and verdict != "likely_safe":
        rows.append([{"text": translate(language, REPORT_COPY), "copy_text": {"text": report_text}}])
    return {"inline_keyboard": rows}


def units(text: str) -> int:
    return len(text.encode("utf-16-le")) // 2


def format_reply(result: CheckResponse) -> str:
    language = result.language
    percent = round(result.score * 100)
    filled = (percent + 10) // 20
    icon, label = VERDICTS[result.verdict].split(" ", 1)
    header = f"<b>{icon} {translate(language, label)}</b>\n{'▰' * filled}{'▱' * (5 - filled)} {percent}%"
    if result.analysis_source == "rules_only":
        header += "\n" + translate(language, "Only basic checks ran.")

    link_details: dict[str, str] = {}
    for item in result.evidence:
        if item.check in LINK_ORDER:
            link_details.setdefault(item.check, item.detail)
    link_notes = [f"• {escape(link_details[check], quote=False)}" for check in LINK_ORDER if check in link_details]
    links = f"\n\n<b>{translate(language, 'Link checks')}</b>\n" + "\n".join(link_notes) if link_notes else ""

    text = f"{header}\n\n<b>{translate(language, 'What stood out')}</b>"
    length = units(text + links)
    omitted = False
    for tactic in result.tactics:
        clue = (
            f"\n• <b>{translate(language, TACTICS[tactic.name])}</b>\n"
            f"“<code>{escape(tactic.quote, quote=False)}</code>”\n{escape(tactic.why, quote=False)}"
        )
        length += units(clue)
        if length > SUMMARY_LIMIT:
            omitted = True
            break
        text += clue
    if omitted:
        text += "\n" + translate(language, "Some details were left out to fit this reply.")
    elif not result.tactics:
        notice = "See the link checks below." if link_notes and result.verdict != "likely_safe" else (
            "No clear warning signs found."
        )
        text += "\n" + translate(language, notice)
    return text + links


def format_report(report: ScamReport) -> str:
    links = "\n".join(
        f'• {escape(link.instruction)} <a href="{link.url}">{escape(link.label)}</a>.'
        for link in report.links
    )
    return (
        f"\n\n<b>{escape(report.title)}</b>\n<pre>{escape(report.text)}</pre>"
        f"\n<b>{escape(report.places)}</b>\n{links}\n• {escape(report.bank)}\n• {escape(report.upi)}"
    )


def report_from_entities(text: str, entities: list[dict]) -> str:
    for entity in entities:
        if entity["type"] == "pre":
            start = entity["offset"] * 2
            end = start + entity["length"] * 2
            return text.encode("utf-16-le")[start:end].decode("utf-16-le", errors="ignore")
    return ""


def guidance(view: View, verdict: Verdict, scam_type: ScamType, language: str = "en") -> tuple[str, str]:
    if view == "steps":
        return translate(language, "What to do"), "\n".join(f"• {step}" for step in next_steps_for(verdict, language))
    if view == "aftermath":
        return translate(language, "I already clicked or paid"), "\n".join(f"• {step}" for step in aftermath_for(scam_type, language))
    return "", ""


def edit_guidance(text: str, entities: list[dict], action: ReplyAction, view: View) -> dict:
    if action.view != "summary":
        title, body = guidance(action.view, action.verdict, action.scam_type, action.language)
        text = text.removesuffix(f"\n\n{title}\n{body}")
    end = units(text)
    entities = [entity for entity in entities if entity["offset"] + entity["length"] <= end]
    if view != "summary":
        title, body = guidance(view, action.verdict, action.scam_type, action.language)
        entities.append({"type": "bold", "offset": end + 2, "length": units(title)})
        text += f"\n\n{title}\n{body}"
    return {"text": text, "entities": entities, "link_preview_options": NO_PREVIEWS}
