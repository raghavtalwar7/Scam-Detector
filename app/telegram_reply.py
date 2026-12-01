from html import escape
from typing import Literal

from pydantic import BaseModel

from app.detector.contract import CheckResponse, ScamType, TacticName, Verdict
from app.detector.language import supported_language, translate
from app.detector.merge import aftermath_for, next_steps_for
from app.guardians import Vote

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
SUMMARY_LIMIT = 3400  # Leave room for guidance when editing the same Telegram message.

View = Literal["summary", "steps", "aftermath"]


class ReplyAction(BaseModel):
    action: View | Vote
    view: View
    verdict: Verdict
    scam_type: ScamType
    voted: bool
    language: str = "en"

    @classmethod
    def decode(cls, data: str) -> "ReplyAction | None":
        try:
            prefix, action, view, verdict, scam_type, voted, *locale = data.split(":")
            if prefix != "sl" or len(locale) > 1:
                return None
            language = supported_language(locale[0]) if locale else "en"
            if language:
                return cls.model_validate({
                    "action": action, "view": view, "verdict": verdict, "scam_type": scam_type, "voted": voted,
                    "language": language,
                })
        except ValueError:
            pass
        return None


def keyboard(
    verdict: Verdict, scam_type: ScamType, view: View = "summary", voted: bool = False, *, language: str = "en",
) -> dict:
    def button(label: str, action: View | Vote) -> dict[str, str]:
        callback = f"sl:{action}:{view}:{verdict}:{scam_type}:{int(voted)}"
        if language != "en":
            callback += f":{language}"
        return {"text": translate(language, label), "callback_data": callback}

    rows = [
        [button("What to do", "steps")] if view != "steps" else [button("Close tips", "summary")],
        [button("I already clicked or paid", "aftermath")] if view != "aftermath" else [
            button("Close tips", "summary"),
        ],
    ]
    if not voted:
        rows.append([button("👍 Right", "right"), button("👎 Wrong", "wrong")])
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
