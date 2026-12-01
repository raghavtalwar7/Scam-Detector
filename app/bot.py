import json
import logging
import re
from collections import OrderedDict
from hmac import compare_digest
from http.client import HTTPException as HTTPClientError
from sqlite3 import Error as SQLiteError
from urllib.request import Request as TelegramRequest
from urllib.request import urlopen

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, StrictInt, ValidationError
from starlette.background import BackgroundTask

from app.detector.contract import (
    CheckRequest,
    CheckResponse,
    ScamType,
    TacticName,
    Verdict,
)
from app.detector.links import LINK_CHECKS, LinkInspector
from app.detector.llm import Assessor
from app.detector.merge import DetectionResult, detect
from app.guardians import GuardianStore
from app.vision import MAX_IMAGE_BYTES, ScreenshotError, ScreenshotReader

router = APIRouter()
logger = logging.getLogger(__name__)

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
    "channel_switch": "Asks you to use a link or contact",
    "lookalike_link": "Uses a link that looks like a real website",
    "obscured_link": "Hides where a link goes",
    "suspicious_link": "Uses an unusual link",
}
HELP = (
    "Forward a text message or paste the words you want checked. You can also send a screenshot as a photo or file up to 2 MB. "
    "Second Look does not save your text or image. An AI service may receive your image or message text. "
    "Public links may be contacted and checked with a safety service. "
    "Remove private details before sharing. Send /guardian to set up guardian alerts."
)
SCAM_TYPES: dict[ScamType, str] = {
    "parcel": "parcel delivery",
    "bank": "bank",
    "family": "family impersonation",
    "job": "job offer",
    "crypto": "cryptocurrency",
    "unknown": "unknown type",
}


class Chat(BaseModel):
    id: StrictInt
    type: str = ""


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


class TelegramFile(BaseModel):
    file_id: str
    file_size: int | None = None


class Document(TelegramFile):
    mime_type: str | None = None


class PhotoSize(TelegramFile):
    width: int = 0
    height: int = 0


class Message(BaseModel):
    chat: Chat
    sender: Sender | None = Field(default=None, alias="from")
    text: str | None = None
    forward_origin: ForwardOrigin | None = None
    photo: list[PhotoSize] = Field(default_factory=list)
    document: Document | None = None


class Update(BaseModel):
    update_id: StrictInt | None = None
    message: Message | None = None


def format_reply(result: CheckResponse) -> str:
    names = list(dict.fromkeys(tactic.name for tactic in result.tactics))[:3]
    signs = "\n".join(f"• {TACTICS[name]}" for name in names) or "No clear warning signs found."
    steps = "\n".join(f"• {step}" for step in result.next_steps[:3])
    heading = VERDICTS[result.verdict]
    if result.analysis_source == "rules_only":
        heading += "\nOnly basic checks ran."
    notes = [item.detail for item in result.evidence if item.check in LINK_CHECKS]
    links = "\n\nLink checks\n" + "\n".join(f"• {note}" for note in notes[:4]) if notes else ""
    return f"{heading}\n\nWhat stood out\n{signs}{links}\n\nWhat to do next\n{steps}"


def download_photo(token: str, photo: TelegramFile) -> bytes:
    if photo.file_size is not None and photo.file_size > MAX_IMAGE_BYTES:
        raise ScreenshotError(413, "Send a screenshot up to 2 MB.")
    # Keep the Telegram token and file path out of HTTP client logs.
    request = TelegramRequest(
        f"https://api.telegram.org/bot{token}/getFile",
        data=json.dumps({"file_id": photo.file_id}).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=5) as response:
            metadata = json.loads(response.read(16 * 1024))
        if metadata["ok"] is not True:
            raise ValueError("Telegram file unavailable")
        path = metadata["result"]["file_path"]
        if not re.fullmatch(r"(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.[A-Za-z0-9]+", path):
            raise ValueError("Invalid Telegram file path")
        with urlopen(f"https://api.telegram.org/file/bot{token}/{path}", timeout=5) as response:
            image = response.read(MAX_IMAGE_BYTES + 1)
    except (OSError, HTTPClientError, ValueError, LookupError, TypeError):
        raise ScreenshotError(503, "Couldn't get the photo from Telegram. Try again or paste its text.") from None
    if len(image) > MAX_IMAGE_BYTES:
        raise ScreenshotError(413, "Send a screenshot up to 2 MB.")
    return image


async def check_message(
    message: Message, assessor: Assessor, token: str, screenshots: ScreenshotReader,
    inspector: LinkInspector | None,
) -> DetectionResult | str:
    sender = message.forward_origin.original_sender() if message.forward_origin else None
    document = message.document
    image_file: TelegramFile | None = None
    if message.photo:
        image_file = max(message.photo, key=lambda size: size.width * size.height)
    elif document and (document.mime_type or "").lower().startswith("image/"):
        image_file = document
    if image_file is not None:
        if not token:
            return "Screenshot reading isn't set up. Paste the message text instead."
        try:
            image = await run_in_threadpool(download_photo, token, image_file)
            payload = await screenshots.read(image, sender)
        except ScreenshotError as error:
            return str(error)
    else:
        if message.text is None or (message.forward_origin is None and message.text == "/start"):
            return HELP
        try:
            payload = CheckRequest(message=message.text, sender=sender)
        except ValidationError:
            return "Send a text message with 1 to 8,000 characters."
    try:
        return await detect(payload, assessor, inspector)
    except Exception:  # noqa: BLE001 - detector errors can contain submitted text.
        return (
            "I couldn't check this message. Try again later. "
            "For now, avoid its links and check with the sender another way."
        )


def guardian_command(message: Message, store: GuardianStore, enabled: bool) -> str | None:
    if not message.text:
        return None
    parts = message.text.split(maxsplit=1)
    if not parts or parts[0] not in {"/guardian", "/link", "/unlink"}:
        return None
    if message.chat.type != "private":
        return "Open a private chat with this bot to manage your guardian."
    if message.forward_origin is not None:
        return "Type the guardian command directly in this chat."
    if not enabled:
        return "Guardian alerts aren't available right now."
    command = parts[0]
    if command != "/link" and len(parts) != 1:
        return f"Send {command} on its own."
    chat_id = message.chat.id
    try:
        if command == "/link":
            if len(parts) == 1:
                return "Send /link followed by the code you were given."
            if store.link(parts[1].strip(), chat_id):
                return "You're linked as a guardian. You'll get an alert for likely scams."
            return "That code can't be used. Check the code and make sure you're not already linked."
        if command == "/unlink":
            if store.unlink(chat_id):
                return "Guardian link or invite removed."
            return "You don't have a guardian link or invite."
        code = store.issue_code(chat_id)
        if code is None:
            return "You're already linked. Send /unlink to remove the link first."
        return (
            f"Ask someone you trust to send /link {code} to this bot in a private chat. "
            "Share the code only with them. They'll get a short alert for likely scams."
        )
    except SQLiteError:
        logger.warning("Guardian storage unavailable.")
        return "I couldn't update your guardian link. Try again later."


def send_alert(token: str, guardian_id: int, text: str) -> None:
    # The API token is part of the URL. Keep HTTP request details out of logs.
    request = TelegramRequest(
        f"https://api.telegram.org/bot{token}/sendMessage",
        data=json.dumps({
            "chat_id": guardian_id, "text": text, "link_preview_options": {"is_disabled": True},
        }).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=3) as response:
            if json.load(response)["ok"] is True:
                return
    except (OSError, ValueError, LookupError, TypeError):
        pass
    logger.warning("Telegram guardian alert could not be sent.")


async def alert_guardian(
    store: GuardianStore, token: str, user_id: int, text: str,
    update_id: int | None, alerted_updates: OrderedDict[int, None],
) -> None:
    try:
        guardian_id = await run_in_threadpool(store.guardian_for, user_id)
    except SQLiteError:
        logger.warning("Guardian storage unavailable.")
        return
    if guardian_id is None or update_id in alerted_updates:
        return
    if update_id is not None:
        alerted_updates[update_id] = None
        if len(alerted_updates) > 1024:
            alerted_updates.popitem(last=False)
    await run_in_threadpool(send_alert, token, guardian_id, text)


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
    message = update.message
    if message is None:
        return Response(status_code=200)

    state = request.app.state
    token = state.telegram_bot_token
    text = await run_in_threadpool(guardian_command, message, state.guardians, bool(token))
    background = None
    reply_options = {}
    if text is None:
        result = await check_message(message, state.assessor, token, state.screenshots, state.links)
        if isinstance(result, str):
            text = result
        else:
            text = format_reply(result)
            if any(item.check in LINK_CHECKS for item in result.evidence):
                reply_options["link_preview_options"] = {"is_disabled": True}
            if token and message.chat.type == "private" and result.verdict == "likely_scam":
                name = message.sender.first_name.strip() if message.sender else ""
                name = name or "Someone you look out for"
                alert = f"{name} received a likely scam ({SCAM_TYPES[result.scam_type]}). You may want to check in."
                background = BackgroundTask(
                    alert_guardian, state.guardians, token, message.chat.id, alert,
                    update.update_id, state.alerted_updates,
                )
    # Telegram can run a Bot API method directly from the webhook response.
    return JSONResponse(
        {"method": "sendMessage", "chat_id": message.chat.id, "text": text, **reply_options},
        headers={"Cache-Control": "no-store"},
        background=background,
    )
