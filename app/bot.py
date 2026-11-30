from hmac import compare_digest

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, StrictInt, ValidationError

from app.detector.contract import CheckRequest, CheckResponse, TacticName, Verdict
from app.detector.llm import Assessor
from app.detector.merge import detect

router = APIRouter()

VERDICTS: dict[Verdict, str] = {
    "likely_scam": "Likely a scam",
    "suspicious": "Suspicious message",
    "likely_safe": "Likely safe",
}
TACTICS: dict[TacticName, str] = {
    "impersonation": "Claims to be someone you trust",
    "urgency": "Pushes you to act fast",
    "reward": "Promises a reward",
    "trust_building": "Tries to win your trust",
    "payment_request": "Asks you to pay",
    "sensitive_information_request": "Asks for private information",
    "channel_switch": "Asks you to move to another contact or app",
    "lookalike_link": "Uses a link that looks like a real website",
    "obscured_link": "Hides where a link goes",
    "suspicious_link": "Uses an unusual link",
}
HELP = (
    "Forward a text message or paste the words you want checked. "
    "Second Look does not save your text. If an AI check is set up, it sees the text. "
    "Remove private details before sharing."
)


class Chat(BaseModel):
    id: StrictInt


class Sender(BaseModel):
    username: str | None = None
    first_name: str = ""
    last_name: str = ""
    title: str = ""


class ForwardOrigin(BaseModel):
    type: str
    sender_user: Sender | None = None
    sender_chat: Sender | None = None
    chat: Sender | None = None

    def original_sender(self) -> str | None:
        sender = {"user": self.sender_user, "chat": self.sender_chat, "channel": self.chat}.get(self.type)
        if sender is None:
            return None
        return (sender.username or "").strip() or sender.title.strip() or (
            f"{sender.first_name} {sender.last_name}".strip() or None
        )


class Message(BaseModel):
    chat: Chat
    text: str | None = None
    forward_origin: ForwardOrigin | None = None


class Update(BaseModel):
    message: Message | None = None


def format_reply(result: CheckResponse) -> str:
    names = list(dict.fromkeys(tactic.name for tactic in result.tactics))[:3]
    signs = "\n".join(f"• {TACTICS[name]}" for name in names) or "No clear warning signs found."
    steps = "\n".join(f"• {step}" for step in result.next_steps[:3])
    return f"{VERDICTS[result.verdict]}\n\nWhat stood out\n{signs}\n\nWhat to do next\n{steps}"


async def reply_to(message: Message, assessor: Assessor) -> str:
    if message.text is None or (message.forward_origin is None and message.text == "/start"):
        return HELP
    sender = message.forward_origin.original_sender() if message.forward_origin else None
    try:
        payload = CheckRequest(message=message.text, sender=sender)
    except ValidationError:
        return "Send a text message with 1 to 8,000 characters."
    try:
        result = await detect(payload, assessor)
    except Exception:  # noqa: BLE001 - detector errors can contain submitted text.
        return (
            "I couldn't check this message. Try again later. "
            "For now, avoid its links and check with the sender another way."
        )
    return format_reply(result)


@router.post("/telegram/webhook", include_in_schema=False)
async def telegram_webhook(request: Request) -> Response:
    secret = request.app.state.telegram_webhook_secret
    if not secret:
        raise HTTPException(status_code=503, detail="Telegram webhook is disabled.")
    supplied = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not compare_digest(supplied.encode(), secret.encode()):
        raise HTTPException(status_code=403, detail="Invalid webhook secret.")

    try:
        update = Update.model_validate(await request.json())
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid Telegram update.") from None
    if update.message is None:
        return Response(status_code=200)

    text = await reply_to(update.message, request.app.state.assessor)
    # Telegram can run a Bot API method directly from the webhook response.
    return JSONResponse(
        {"method": "sendMessage", "chat_id": update.message.chat.id, "text": text},
        headers={"Cache-Control": "no-store"},
    )
