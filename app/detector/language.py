"""Reply language selection and offline translation of detector copy."""

import re
from functools import lru_cache

from lingua import Language, LanguageDetector, LanguageDetectorBuilder

from app.detector.translations import TRANSLATIONS

LANGUAGES = {
    "en": (Language.ENGLISH, "English", "anglais", "inglés", "inglês", "Englisch", "अंग्रेज़ी", "अंग्रेजी"),
    "es": (Language.SPANISH, "Spanish", "español", "espagnol", "espanhol", "Spanisch", "स्पेनिश"),
    "fr": (Language.FRENCH, "French", "français", "francés", "francês", "Französisch", "फ़्रेंच", "फ्रेंच"),
    "de": (Language.GERMAN, "German", "Deutsch", "allemand", "alemán", "alemão", "जर्मन"),
    "pt": (Language.PORTUGUESE, "Portuguese", "português", "portugués", "portugais", "Portugiesisch", "पुर्तगाली"),
    "hi": (Language.HINDI, "Hindi", "हिंदी", "हिन्दी"),
    "nl": (Language.DUTCH, "Dutch", "Nederlands", "néerlandais", "neerlandés", "Niederländisch"),
}
ALIASES = {name.casefold(): code for code, (_, *names) in LANGUAGES.items() for name in (code, *names)}
NAMES = "|".join(map(re.escape, sorted(ALIASES, key=len, reverse=True)))
DIRECTIVE = re.compile(
    r"(?:^|(?<=[.!?।\n]))[ \t]*(?:(?:can|could|would) you\s+)?"
    r"(?:(?:please|por favor|bitte|कृपया)\s+)?(?:"
    r"(?:(?:reply|respond|answer)(?:\s+to\s+me)?\s+in|"
    r"(?:responde|responda|contesta|conteste|responder|responda-me)\s+en|"
    r"(?:responda|responde|responder)\s+em|"
    r"(?:réponds|répondez|répondre)(?:-moi)?\s+en|(?:antworte|antworten Sie)\s+auf|antwoord\s+in(?:\s+het)?)"
    rf"\s+(?P<language>{NAMES})"
    rf"|(?P<hindi_language>{NAMES})\s+(?:में\s+(?:जवाब|उत्तर)\s+(?:दीजिए|दें|दो)"
    r"|(?:mein|me)\s+(?:jawab|javaab)\s+(?:dijiye|dein|do)))"
    r"(?:\s*,?\s*(?:please|por favor|s'il vous plaît|bitte))?"
    r"(?:[.!?।](?=\s|$)|(?=[ \t]*[:\n]|\s*$))",
    re.IGNORECASE,
)
REQUEST = re.compile(
    r"\b(?:check|scam|analyse|analyze|vérifi(?:e[rz]?|er)|arnaque|estafa|revis(?:a|ar|e)|analiz(?:a|ar|e)|"
    r"prüf\w*|betrug|golpe|verific\w*|controleer|oplichting)\b"
    r"|(?:जाँच|जांच)\s+(?:कर|की)|(?:यह|ये|क्या).*?(?:धोखा|धोखाधड़ी|स्कैम|फ़र्ज़ी|फर्जी)",
    re.IGNORECASE,
)
HINGLISH = re.compile(
    r"\b(?:ke liye|ho jaye(?:ga|gi)|ho jae(?:ga|gi)|kar diya jayega|aapke naam|"
    r"yeh? (?:scam|fraud|asli|nakli)|kya (?:yeh?|karu|hai)|"
    r"(?:approve|verify|update|join|pay|click|call) (?:karo|karein?)|"
    r"(?:PIN|OTP|paise) (?:daalo|batao|bhejo|mat)|(?:paane|pane) ke liye)\b",
    re.IGNORECASE,
)
GREETINGS = {
    "hello": "en", "hola": "es", "bonjour": "fr", "hallo": "de", "olá": "pt", "नमस्ते": "hi", "नमस्कार": "hi", "hoi": "nl",
}
DEVANAGARI_LETTERS = re.compile(r"[अ-हक़-ॡॲ-ॿ]")
LINK_OR_EMAIL = re.compile(r"(?:https?://)?[\w@-]+(?:\.[\w-]+)+(?:/[^\s]*)?", re.IGNORECASE)


@lru_cache(maxsize=1)
def language_detector() -> LanguageDetector:
    return (
        LanguageDetectorBuilder.from_languages(*(entry[0] for entry in LANGUAGES.values()))
        .with_minimum_relative_distance(0.12)
        .build()
    )


def supported_language(value: str | None) -> str | None:
    if value:
        return ALIASES.get(value.strip().casefold().replace("_", "-").split("-")[0])


def reply_directive(message: str) -> tuple[str | None, str]:
    for directive in reversed(list(DIRECTIVE.finditer(message))):
        before = message[:directive.start()].strip()
        after = message[directive.end():].lstrip(": \t\r\n")
        if not before or not after:
            requested = directive["language"] or directive["hindi_language"]
            return ALIASES[requested.casefold()], before or after or message
    return None, message


def select_language(
    message: str, explicit: str | None = None, conversation: str | None = None,
) -> tuple[str, str]:
    directive, message = reply_directive(message)
    if language := supported_language(explicit) or directive:
        return language, message

    sample = LINK_OR_EMAIL.sub(" ", message).strip()
    # A request introducing pasted evidence takes precedence over that evidence's language.
    framing = re.split(r"[:\n“«\"]|(?<=[?!।])\s+", sample, maxsplit=1)[0].strip()
    if framing != sample and REQUEST.search(framing):
        sample = framing
    greeting = sample.casefold().strip("!?.¡¿। ")
    if greeting in GREETINGS:
        return GREETINGS[greeting], message
    if HINGLISH.search(sample):
        return "hi", message
    # Devanagari letters distinguish Hindi from the other supported languages.
    # Vowel marks do not count as letters, so short Hindi requests need a lower cutoff.
    enough_text = sum(map(str.isalpha, sample)) >= 8 or len(DEVANAGARI_LETTERS.findall(sample)) >= 2
    detected = language_detector().detect_language_of(sample) if enough_text else None
    language = next((code for code, (candidate, *_) in LANGUAGES.items() if candidate == detected), None)
    return language or supported_language(conversation) or "en", message


def translate(language: str, text: str, **values: str | int) -> str:
    template = TRANSLATIONS.get(language, {}).get(text, text)
    return template.format(**values) if values else template
