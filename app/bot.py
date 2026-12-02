import asyncio
import json
import logging
import re
from collections import OrderedDict
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from hmac import compare_digest, digest
from html import escape
from http.client import HTTPException as HTTPClientError
from sqlite3 import Error as SQLiteError
from urllib.request import Request as TelegramRequest
from urllib.request import urlopen

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, StrictInt, ValidationError
from starlette.background import BackgroundTask
from starlette.datastructures import State

from app.detector.contract import CheckRequest, ScamType
from app.detector.language import reply_directive, translate
from app.detector.links import LinkInspector
from app.detector.llm import Assessor
from app.detector.merge import DetectionResult, detect
from app.feedback import (
    FEEDBACK_EXPIRED,
    FEEDBACK_FAILED,
    FEEDBACK_PRIVACY,
    FEEDBACK_PROMPT,
    FEEDBACK_SHARED,
)
from app.guardians import GuardianStore
from app.report import scam_report
from app.telegram_reply import (
    NO_PREVIEWS,
    ReplyAction,
    edit_guidance,
    format_reply,
    format_report,
    guidance,
    keyboard,
    report_from_entities,
)
from app.vision import MAX_IMAGE_BYTES, ScreenshotError, ScreenshotReader

router = APIRouter()
logger = logging.getLogger(__name__)

HELP = (
    "Hi, I'm Second Look. I can help you spot signs of a scam.\n\n"
    "Forward a text message, paste it here, or send a screenshot up to 2 MB.\n"
    "Try this example: India Post says your parcel is on hold. Pay ₹49 to release it.\n\n"
    "Remove private details before sharing. An AI service may receive your text or image. "
    "Public links may be checked with a safety service.\n\n"
    "We keep message text out of our logs. A vote saves the verdict and your vote. In a private chat, "
    "we hold a scrubbed copy in memory for up to 10 minutes so you can choose to share it after voting. "
    "Only if you tap Yes, share message do we save the text with the verdict, vote and reply language, "
    "without your Telegram ID. We remove phone numbers and emails. Other private details may remain. "
    "Telegram keeps its own chat history.\n\n"
    "Send /guardian to set up alerts for someone you trust."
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
    id: StrictInt | None = None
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
    caption: str | None = None
    forward_origin: ForwardOrigin | None = None
    photo: list[PhotoSize] = Field(default_factory=list)
    document: Document | None = None


class TelegramEntity(BaseModel, extra="allow"):
    type: str
    offset: int = Field(ge=0)
    length: int = Field(gt=0)


class CallbackMessage(BaseModel):
    chat: Chat
    message_id: StrictInt
    text: str | None = None
    entities: list[TelegramEntity] = Field(default_factory=list)


class CallbackQuery(BaseModel):
    id: str
    message: CallbackMessage | None = None
    data: str = ""


class Update(BaseModel):
    update_id: StrictInt | None = None
    message: Message | None = None
    callback_query: CallbackQuery | None = None


def telegram_request(token: str, method: str, data: dict) -> bool:
    # The API token is part of the URL. Keep request and exception details out of logs.
    request = TelegramRequest(
        f"https://api.telegram.org/bot{token}/{method}",
        data=json.dumps(data).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urlopen(request, timeout=3) as response:
            return json.load(response)["ok"] is True
    except (OSError, HTTPClientError, ValueError, LookupError, TypeError):
        return False


async def refresh_typing(token: str, data: dict) -> None:
    while True:
        await asyncio.sleep(4)
        await run_in_threadpool(telegram_request, token, "sendChatAction", data)


@asynccontextmanager
async def checking_status(token: str, chat_id: int) -> AsyncIterator[None]:
    if not token:
        yield
        return
    data = {"chat_id": chat_id, "action": "typing"}
    await run_in_threadpool(telegram_request, token, "sendChatAction", data)
    typing = asyncio.create_task(refresh_typing(token, data))
    try:
        yield
    finally:
        typing.cancel()
        with suppress(asyncio.CancelledError):
            await typing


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
    inspector: LinkInspector | None, conversation_language: str | None = None,
) -> tuple[DetectionResult, str] | str:
    sender = message.forward_origin.original_sender() if message.forward_origin else None
    document = message.document
    image_file: TelegramFile | None = None
    if message.photo:
        image_file = max(message.photo, key=lambda size: size.width * size.height)
    elif document and (document.mime_type or "").lower().startswith("image/"):
        image_file = document
    if image_file is None:
        if message.text is None or (
            message.forward_origin is None and re.fullmatch(r"/start(?:@\w+)?(?:\s+.*)?", message.text)
        ):
            return HELP
        try:
            payload = CheckRequest(message=message.text, sender=sender, conversation_language=conversation_language)
        except ValidationError:
            return "Send a text message with 1 to 8,000 characters."
    elif not token:
        return "Screenshot reading isn't set up. Paste the message text instead."
    async with checking_status(token, message.chat.id):
        if image_file is not None:
            try:
                image = await run_in_threadpool(download_photo, token, image_file)
                payload = await screenshots.read(image, sender)
                payload.conversation_language = conversation_language
                if message.caption:
                    payload.reply_language, _ = reply_directive(message.caption)
            except ScreenshotError as error:
                return str(error)
        try:
            return await detect(payload, assessor, inspector), payload.message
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
    if not telegram_request(token, "sendMessage", {
        "chat_id": guardian_id, "text": text, "link_preview_options": NO_PREVIEWS,
    }):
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


async def handle_callback(query: CallbackQuery, state: State) -> dict:
    answer = {"callback_query_id": query.id}
    action = ReplyAction.decode(query.data)
    message = query.message
    if action is None or message is None or not message.text:
        return {"method": "answerCallbackQuery", **answer, "text": "Please check the message again first."}

    target = {"chat_id": message.chat.id, "message_id": message.message_id}
    entities = [entity.model_dump() for entity in message.entities]
    report_text = report_from_entities(message.text, entities)
    # Keep bounded, opaque retry keys in memory for ordinary votes.
    key = digest(state.telegram_webhook_secret.encode(), f"{message.chat.id}:{message.message_id}".encode(), "sha256")
    voted = action.voted or key in state.recent_votes
    offer = state.feedback_offers.get(action.offer, message.chat.id)
    if action.action == "share":
        async with state.vote_lock:
            offer = state.feedback_offers.get(action.offer, message.chat.id)
            if not action.voted or not offer or offer.vote is None or offer.voted_message_id != message.message_id:
                return {"method": "answerCallbackQuery", **answer, "text": translate(action.language, FEEDBACK_EXPIRED)}
            try:
                await run_in_threadpool(
                    state.feedback.record, action.offer, offer.verdict, offer.vote, offer.language,
                    offer.message, channel="telegram",
                )
            except SQLiteError:
                logger.warning("Telegram shared feedback storage unavailable.")
                return {"method": "answerCallbackQuery", **answer, "text": translate(action.language, FEEDBACK_FAILED)}
            state.feedback_offers.discard(action.offer)
        edit = {"method": "editMessageReplyMarkup", **target, "reply_markup": keyboard(
            action.verdict, action.scam_type, action.view, voted=True, language=action.language, report_text=report_text,
        )}
        answer["text"] = translate(action.language, FEEDBACK_SHARED)
    elif action.action in {"right", "wrong"}:
        async with state.vote_lock:
            if not voted and key not in state.recent_votes:
                try:
                    await run_in_threadpool(state.guardians.record_vote, action.verdict, action.action)
                except SQLiteError:
                    logger.warning("Telegram feedback storage unavailable.")
                    return {"method": "answerCallbackQuery", **answer, "text": translate(
                        action.language, "Couldn't save your vote. Try again.",
                    )}
                state.recent_votes[key] = None
                if len(state.recent_votes) > 1024:
                    state.recent_votes.popitem(last=False)
                if offer and offer.verdict == action.verdict and offer.language == action.language:
                    offer.vote = action.action
                    offer.voted_message_id = message.message_id
        edit = {
            "method": "editMessageReplyMarkup", **target,
            "reply_markup": keyboard(
                action.verdict, action.scam_type, action.view, voted=True, language=action.language,
                offer=action.offer if offer else "", can_share=bool(offer and offer.vote),
                report_text=report_text,
            ),
        }
        answer["text"] = translate(action.language, "Thanks for your feedback.")
    else:
        if action.action == action.view:
            return {"method": "answerCallbackQuery", **answer}
        edit = {
            "method": "editMessageText", **target,
            **edit_guidance(message.text, entities, action, action.action),
            "reply_markup": keyboard(
                action.verdict, action.scam_type, action.action, voted, language=action.language,
                offer=action.offer if offer else "", can_share=bool(offer and offer.vote),
                report_text=report_text,
            ),
        }
    if state.telegram_bot_token:
        await run_in_threadpool(telegram_request, state.telegram_bot_token, "answerCallbackQuery", answer)
    return edit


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
    state = request.app.state
    if update.callback_query is not None:
        return JSONResponse(await handle_callback(update.callback_query, state), headers={"Cache-Control": "no-store"})
    message = update.message
    if message is None:
        return Response(status_code=200)

    token = state.telegram_bot_token
    text = await run_in_threadpool(guardian_command, message, state.guardians, bool(token))
    background = None
    reply_options = {}
    if text is None:
        user_id = message.sender.id if message.sender else None
        key = digest(secret.encode(), f"language:{message.chat.id}:{user_id}".encode(), "sha256")
        previous_language = state.reply_languages.get(key)
        checked = await check_message(
            message, state.assessor, token, state.screenshots, state.links, previous_language,
        )
        if isinstance(checked, str):
            text = checked
        else:
            result, original = checked
            state.reply_languages[key] = result.language
            state.reply_languages.move_to_end(key)
            if len(state.reply_languages) > 1024:
                state.reply_languages.popitem(last=False)
            text = format_reply(result)
            if report := scam_report(result, original):
                text += format_report(report)
            reply_options = {"parse_mode": "HTML", "link_preview_options": NO_PREVIEWS}
            if token:
                offer = ""
                if message.chat.type == "private":
                    offer = state.feedback_offers.offer(message.chat.id, original, result.verdict, result.language)
                    prompt = escape(translate(result.language, FEEDBACK_PROMPT))
                    privacy = escape(translate(result.language, FEEDBACK_PRIVACY))
                    text += f"\n\n<b>{prompt}</b>\n{privacy}"
                reply_options["reply_markup"] = keyboard(
                    result.verdict, result.scam_type, language=result.language, offer=offer,
                    report_text=report.text if report else "",
                )
            else:
                title, body = guidance("steps", result.verdict, result.scam_type, result.language)
                text += f"\n\n<b>{title}</b>\n{body}"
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
