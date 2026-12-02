"""Reply language selection and offline translation of detector copy."""

import re
from collections import Counter
from functools import lru_cache

from lingua import Language, LanguageDetector, LanguageDetectorBuilder

from app.detector.translations import TRANSLATIONS

LANGUAGES = {
    "en": ("English", "anglais", "inglés", "inglês", "Englisch", "अंग्रेज़ी", "अंग्रेजी"),
    "es": ("Spanish", "español", "espagnol", "espanhol", "Spanisch", "स्पेनिश"),
    "fr": ("French", "français", "francés", "francês", "Französisch", "फ़्रेंच", "फ्रेंच"),
    "de": ("German", "Deutsch", "allemand", "alemán", "alemão", "जर्मन"),
    "pt": ("Portuguese", "português", "portugués", "portugais", "Portugiesisch", "पुर्तगाली"),
    "hi": ("Hindi", "हिंदी", "हिन्दी"),
    "nl": ("Dutch", "Nederlands", "néerlandais", "neerlandés", "Niederländisch"),
    "ta": ("Tamil", "தமிழ்"),
    "te": ("Telugu", "తెలుగు"),
    "bn": ("Bengali", "Bangla", "বাংলা"),
    "mr": ("Marathi", "मराठी"),
    "gu": ("Gujarati", "ગુજરાતી"),
    "kn": ("Kannada", "ಕನ್ನಡ"),
    "ml": ("Malayalam", "മലയാളം"),
    "pa": ("Punjabi", "Panjabi", "ਪੰਜਾਬੀ"),
    "hinglish": ("Hinglish", "Roman Hindi", "Hindi in Latin script"),
}
LATIN_MODELS = {
    Language.ENGLISH: "en", Language.SPANISH: "es", Language.FRENCH: "fr",
    Language.GERMAN: "de", Language.PORTUGUESE: "pt", Language.DUTCH: "nl",
}
ALIASES = {name.casefold(): code for code, names in LANGUAGES.items() for name in (code, *names)}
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
    r"(?:ye|yeh|yah) (?:scam|fraud|asli|nakli|safe hai)|kya (?:ye|yeh|yah|karu|hai)|"
    r"(?:scam|fraud|asli|nakli) (?:hai|lagta hai)|aapka|aapki|aapke|(?:apna|apni|mera|meri|mere) "
    r"(?:account|khata|parcel|bank|card|OTP|KYC|UPI|number|paise|payment|order)|"
    r"(?:approve|verify|update|join|pay|click|call) (?:karo|karein?)|"
    r"(?:PIN|OTP|paise) (?:daalo|batao|bhejo|mat)|(?:paane|pane) ke liye|"
    r"(?:mat|nahi) (?:karo|karna|dena|bhejna)|kripya|kaise (?:pata|karu)|namaste)\b",
    re.IGNORECASE,
)
GREETINGS = {
    "hello": "en", "hola": "es", "bonjour": "fr", "hallo": "de", "olá": "pt", "नमस्ते": "hi", "नमस्कार": "hi", "hoi": "nl",
}
INDIC_BLOCKS = {
    0x0900: "hi", 0x0980: "bn", 0x0A00: "pa", 0x0A80: "gu", 0x0B80: "ta",
    0x0C00: "te", 0x0C80: "kn", 0x0D00: "ml",
}
MARATHI = re.compile(
    r"(?:^|\s)(?:आहे|आहेत|नाही|तुमचा|तुमची|तुमचे|तुम्हाला|तुमच्या|म्हणून|करण्यासाठी|करा|पाठवा)"
    r"(?=$|[\s.!?।,])"
)
HINDI = re.compile(
    r"(?:^|\s)(?:है|हैं|नहीं|करें|आपका|आपकी|आपके|आपको|लिए|बताएं|बताएँ)"
    r"(?=$|[\s.!?।,])"
)
LINK_OR_EMAIL = re.compile(r"(?:https?://)?[\w@-]+(?:\.[\w-]+)+(?:/[^\s]*)?", re.IGNORECASE)


@lru_cache(maxsize=1)
def latin_detector() -> LanguageDetector:
    return (
        LanguageDetectorBuilder.from_languages(*LATIN_MODELS)
        .with_minimum_relative_distance(0.12)
        .build()
    )


@lru_cache(maxsize=1)
def devanagari_detector() -> LanguageDetector:
    return LanguageDetectorBuilder.from_languages(Language.HINDI, Language.MARATHI).with_minimum_relative_distance(0.12).build()


def indic_script(text: str) -> str | None:
    counts = Counter(
        INDIC_BLOCKS[block] for char in text if char.isalpha()
        and (block := ord(char) & ~0x7F) in INDIC_BLOCKS
    )
    return counts.most_common(1)[0][0] if counts else None


def supported_language(value: str | None) -> str | None:
    if value:
        locale = value.strip().casefold().replace("_", "-")
        if locale == "hi-latn" or locale.startswith("hi-latn-"):
            return "hinglish"
        return ALIASES.get(locale.split("-")[0])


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
    if script := indic_script(sample):
        if script == "hi":
            marathi, hindi = len(MARATHI.findall(sample)), len(HINDI.findall(sample))
            if marathi != hindi:
                return ("mr" if marathi > hindi else "hi"), message
            detected = devanagari_detector().detect_language_of(sample)
            if detected == Language.MARATHI:
                return "mr", message
        return script, message
    if HINGLISH.search(sample):
        return "hinglish", message
    detected = latin_detector().detect_language_of(sample) if sum(map(str.isalpha, sample)) >= 8 else None
    language = LATIN_MODELS.get(detected) if detected is not None else None
    return language or supported_language(conversation) or "en", message


def reply_language_name(language: str) -> str:
    if language == "hinglish":
        return "Hinglish (Hindi written in Latin script)"
    return LANGUAGES[language][0]


def translate(language: str, text: str, **values: str | int) -> str:
    template = TRANSLATIONS.get(language, {}).get(text, text)
    return template.format(**values) if values else template
