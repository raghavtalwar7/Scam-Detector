import re
from collections.abc import Iterator
from urllib.parse import urlsplit

from app.detector.contract import Evidence, Tactic
from app.detector.india import (
    INDIA_BANK_NAMES,
    INDIA_BRAND_NAMES,
    INDIA_BRANDS,
    INDIA_LOOKALIKES,
    PAY_AT_DELIVERY,
    PHONE_ROUTE,
    RUPEES,
    india_findings,
    routine_otp_or_transaction_notice,
)
from app.detector.language import translate

# Match bare India brand and official namespace URLs without treating emails as links.
BARE_INDIA_DOMAIN = (
    r"(?<![\w@./-])(?:[\w-]+\.)*(?:[\w-]+\.(?:gov|bank)\.in|"
    + "|".join(re.escape(domain) for domains in INDIA_BRANDS.values() for domain in domains)
    + r")(?![\w@-]|\.[\w-])(?::[0-9]+)?(?:[/?#][^\s<>\x22\x27]*)?"
)
URL = re.compile(r"(?:https?://|(?<![\w@./-])www\.)[^\s<>\x22\x27]+|" + BARE_INDIA_DOMAIN, re.IGNORECASE)
LOOKALIKES = {"paypa1.com": "paypal.com", "northw1nd.example": "northwind.example"}
BRAND_DOMAINS = {
    "PostNL": ("postnl.nl", "postnl.be", "postnl.com"),
    "PayPal": ("paypal.com", "paypal.me", "paypalobjects.com"),
    "Bank of Tanzania": ("bot.go.tz",),
    **INDIA_BRANDS,
}
BANK_HOST_NAMES = ("bankoftanzania", "bank-of-tanzania", "bot.go.tz")
SUSPICIOUS_TLDS = {"top", "xyz", "click", "icu"}
DECEPTIVE_INDIA_SUFFIX = re.compile(r"(?:^|\.)(?:gov|bank)\.in(?=\.)")
SENDER_LOOKALIKES = {"paypa1": "PayPal"}
# Require an explicit country code to avoid interpreting a local number as NANP.
PREMIUM_PHONE = re.compile(r"(?<![\w+])\+1[ -]?(?:900|\(900\))[ -]?[0-9]{3}[ -]?[0-9]{4}(?!\w|[ -][0-9])")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co"}
PAYMENT = re.compile(
    r"(?:^\s*|[.!?;:\n]\s*|\b(?:please|must|need to|required to)\s+)"
    r"(pay\s+(?:(?:the|an?|your)\s+)?"
    rf"(?:(?:{RUPEES}|[€£$]\s*\d+(?:[.,]\d{{1,2}})?)(?:\s+(?:[a-z-]+\s+){{0,3}}fee\b)?"
    r"|(?:[a-z-]+\s+){0,3}(?:fee|charge|deposit|invoice|balance)\b))"
    r"|(?<!\bno )\b((?:payment|fee|deposit)\s+is\s+(?:due|required))\b",
    re.IGNORECASE,
)
URGENCY = re.compile(
    r"\b(?:within\s+\d+\s*(?:minutes?|mins?|hours?|hrs?|days?)"
    r"|immediately|right now|act now|last chance|final notice)\b",
    re.IGNORECASE,
)
# Match common direct requests in each supported language with the same weights.
LOCAL_PAYMENT = re.compile(
    r"(?:^|[.!?;:।\n])\s*(?:(?:por favor|bitte|कृपया)\s*,?\s*)?"
    r"(?:(?:तुरंत|तत्काल|अभी)\s+)?(?P<request>(?:pag(?:a|ue|uen) (?:la|el|una|un|a|o|uma|um) (?:tasa|factura|depósito|tarifa|taxa|fatura)"
    r"|payez (?:les|des|la|une|le|un) (?:frais|facture|dépôt|acompte)"
    r"|zahlen sie (?:die|eine|den|einen) (?:gebühr|rechnung|anzahlung|betrag))\b"
    r"|(?:शुल्क|बिल|जमा राशि) (?:(?:का )?भुगतान करें|चुकाएँ|चुकाएं))(?![\w\u0900-\u0963])",
    re.IGNORECASE,
)
LOCAL_URGENCY = re.compile(
    r"\b(?:de inmediato|ahora mismo|último aviso|en (?:menos de )?\d+ (?:minutos?|horas?|días?)"
    r"|immédiatement|tout de suite|dernier avis|dans les \d+ (?:minutes?|heures?|jours?)"
    r"|sofort|letzte mahnung|innerhalb von \d+ (?:minuten?|stunden?|tagen?)"
    r"|imediatamente|agora mesmo|último aviso|em até \d+ (?:minutos?|horas?|dias?))\b"
    r"|(?<![\w\u0900-\u0963])(?:तुरंत|तत्काल|अभी|आखिरी चेतावनी|\d+ (?:मिनट|घंटे|दिन) के भीतर)"
    r"(?![\w\u0900-\u0963])",
    re.IGNORECASE,
)
PARCEL = re.compile(r"\b(?:parcel|redelivery|paquete|colis|paket|encomenda|पार्सल)\b", re.IGNORECASE)
SUPPLIED_ROUTE = re.compile(
    r"\b(?:click|tap|follow|open|use|visit|go to|call|dial|ring|contact|reply|text|log[ -]?in|sign[ -]?in)\b"
    rf"[^.!?\n]{{0,42}}?(?:{URL.pattern}|\b(?:this|following) (?:link|number)\b"
    r"|\b(?:link|number) below\b|\+?\d(?:[ ()-]*\d){6,}\b)",
    re.IGNORECASE,
)
ACCOUNT_LURE = re.compile(
    r"\b(?:unusual|suspicious|unauthori[sz]ed|unrecogni[sz]ed) "
    r"(?:(?:online|card|account|banking) )*(?:activity|transactions?|payments?|purchases?)\b"
    r"|\b(?:account|card|access) (?:has been|will be|may be|is|was) "
    r"(?:blocked|disabled|frozen|locked|restricted|suspended)\b",
    re.IGNORECASE,
)
ACCOUNT_ACTION = re.compile(
    r"\b(?:verify|confirm|reactivate|unlock|restore) (?:your|the) (?:account|card|access)\b",
    re.IGNORECASE,
)
REWARD_LURE = re.compile(
    r"\b(?:claim (?:(?:your|the|this) )?(?:cash )?(?:prize|winnings|grant|reward|(?:tax )?refund)"
    rf"|(?:you have|you've|you) won (?:a |the )?(?:prize|{RUPEES}|[€£$]\s*\d+(?:[.,]\d+)*))\b",
    re.IGNORECASE,
)
# Look for a risky instruction and a separate cue that explains why it is risky.
FAMILY_GREETING = r"(?:hi|hey|hello)\s*,?\s*(?:mum|mom|dad|gran(?:dma|dpa)?|nan)"
FAMILY_CLAIM = re.compile(
    rf"\b{FAMILY_GREETING}\b"
    r"|^\s*(?:mum|mom|dad|gran(?:dma|dpa)?|nan)[,!.]"
    r"|\b(?:it(?:['’]s| is)|this is) your (?:son|daughter|grandson|granddaughter)\b",
    re.IGNORECASE,
)
FINANCIAL_PRETEXT = re.compile(
    r"\b(?:crypto(?:currency)?|bitcoin|coins?|tokens?|wallet|exchange|investment|investing|"
    r"trading|shares|stocks?|fund|profits?|returns?|withdrawals?|dividends?)\b",
    re.IGNORECASE,
)
EXCHANGE_PRETEXT = re.compile(r"\b(?:wallet|exchange|withdrawals?)\b", re.IGNORECASE)
# Consume the negation with the request, including common emphasis phrases.
DIRECT_REQUEST = (
    r"\b(?:(?P<negated>never|not|cannot|\w+n['’]t)\b"
    r"(?:[\s,()–—-]+(?:ever|even|just|directly|under\s+any\s+circumstances|for\s+any\s+reason|at\s+any\s+time))*"
    r"[\s,()–—-]+)?"
)
RECIPIENT_REQUEST_PREFIX = re.compile(
    r"(?:^|[.!?;:\n])\s*"
    rf"(?:(?:{FAMILY_GREETING}|(?:to|if you)\s+[^.!?;:\n,]{{1,65}}),\s*)?"
    r"(?:(?:first|then|now|next),?\s+)?\Z"
    r"|\b(?:please|(?:can|could|would|will|should|must|if)\s+you"
    r"|you\s+(?:must|should|can|need to|have to|will need to|are required to)"
    r"|(?:i|we|they)\s+(?:ask(?:ed)?|told|need|want)\s+you\s+to)\s+\Z",
    re.IGNORECASE,
)
SECRET_REQUEST = re.compile(
    DIRECT_REQUEST
    + r"(?:enter|import|paste|type|submit|send|share|tell|give|provide|forward|read)\s+"
    r"(?:(?:me|us) )?(?:(?:the|your|my) )?(?:"
    r"(?P<wallet>(?:wallet )?(?:seed|recovery|backup) (?:phrase|words)|wallet words|private key)"
    r"|(?P<code>(?:(?:one[- ]time|login|verification|security) code|(?:six|6) digits))"
    r"|(?P<card>(?:bank |credit |debit )?card (?:details|number)|(?:numbers?|codes?) on the (?:gift )?cards?))\b",
    re.IGNORECASE,
)
ADVANCE_FEE = re.compile(
    r"\b(?:upfront|advance|recovery|release|withdrawal|activation|compliance|allocation) "
    r"(?:tax(?: payment)?|fees?|charges?|deposits?|payments?)\b",
    re.IGNORECASE,
)
PAYMENT_ACTION = re.compile(
    DIRECT_REQUEST
    + r"(?:pay|send|wire|transfer|move|deposit|cover)\s+(?:(?:[\w'’-]+) ){0,5}?"
    r"(?:money|cash|coins?|funds|fees?|charges?|deposits?|invoices?|payments?|balances?|"
    rf"(?:{RUPEES}|[€£$]\s*\d+(?:[.,]\d{{3}})*(?:[.,]\d{{1,2}})?(?![.,]\d))"
    rf"(?:\s+(?:(?:as|for|toward|to cover)\s+)?(?:(?:the|an?|your)\s+)?{ADVANCE_FEE.pattern})?)(?!\w)",
    re.IGNORECASE,
)
OFFER_AMOUNT = rf"(?:{RUPEES}|[€£$]\s*\d+(?:[.,]\d+)*)(?!\w|[.,]\d)"
OFFER_BENEFIT = (
    r"(?:(?:your|the|this|an?)\s+)?"
    rf"(?:(?:{OFFER_AMOUNT})\s+)?(?:(?:cash|lottery|raffle|approved)\s+)?"
    r"(?:prize|winnings|jackpot|inheritance|estate funds|loan(?: (?:funds|proceeds))?)\b"
)
OFFER_RELEASE = rf"(?:claim|collect|get|receive|release|unlock|disburse|access|send)\s+{OFFER_BENEFIT}"
OFFER_CONDITION = (
    rf"(?:to\s+{OFFER_RELEASE}"
    rf"|before\s+(?:(?:(?:we|you)\s+(?:can\s+)?)?{OFFER_RELEASE}"
    rf"|{OFFER_BENEFIT}\s+(?:is|are|can be)\s+(?:released|paid|funded|disbursed|sent)\b))"
)
OFFER_FEE = (
    r"(?:(?:advance|up[- ]?front|processing|handling|registration|administrative|clearance|"
    r"release|transfer|insurance|origination|verification|shipping|delivery|refundable)\s+){0,2}"
    r"(?:fees?|tax(?:es)?|charges?|deposits?)\b"
)
OFFER_PAYMENT = re.compile(
    DIRECT_REQUEST + r"(?:pay|send|wire|transfer|cover|deposit)\s+"
    r"(?:(?:us|me)\s+)?(?:(?:the|an?|your)\s+)?"
    rf"(?:{OFFER_AMOUNT}(?:\s+(?:(?:as|for|to cover)\s+)?(?:(?:the|an?|your)\s+)?{OFFER_FEE})?|{OFFER_FEE})",
    re.IGNORECASE,
)
# Keep this high-confidence signal tied to an instruction in the current clause.
OFFER_CLAUSE_START = r"(?:^|[.!?;\n])\s*"
OFFER_CLAUSE_END = r"(?=[ \t]*(?:[.!?;\r\n]|\Z))"
OFFER_DIRECTIVE = (
    r"(?:(?:first|then|now|next),?\s+)?"
    r"(?:(?:please|(?:can|could|would)\s+you(?:\s+please)?"
    r"|you\s+(?:must|need to|have to|will need to|are required to)),?\s+)?"
)
OFFER_REQUEST_PREFIX = re.compile(rf"{OFFER_CLAUSE_START}{OFFER_DIRECTIVE}\Z", re.IGNORECASE)
OFFER_PURPOSE_PREFIX = re.compile(
    rf"{OFFER_CLAUSE_START}{OFFER_CONDITION}\s*,\s*{OFFER_DIRECTIVE}\Z", re.IGNORECASE,
)
OFFER_PAYMENT_CONDITION = re.compile(
    rf"\s+(?:(?:first|up[- ]?front)\s+)?{OFFER_CONDITION}{OFFER_CLAUSE_END}", re.IGNORECASE,
)
OFFER_PAYMENT_END = re.compile(OFFER_CLAUSE_END)
OFFER_REQUIRED_FEE = re.compile(
    rf"{OFFER_CLAUSE_START}(?P<request>(?:(?:the|an?|your)\s+)?(?:{OFFER_AMOUNT}\s+)?{OFFER_FEE}"
    rf"\s+(?:is (?:required|due)|must be paid))(?=\s+{OFFER_CONDITION}{OFFER_CLAUSE_END})",
    re.IGNORECASE,
)
OFFER_PROMISE_PREFIX = re.compile(
    rf"{OFFER_CLAUSE_START}(?:you(?: have|['’]ve)? won (?:{OFFER_BENEFIT}|{OFFER_AMOUNT})"
    r"|your (?:loan|inheritance) (?:has been|is|was) (?:approved|ready))"
    rf"[.!]\s*{OFFER_DIRECTIVE}\Z",
    re.IGNORECASE,
)
OFFER_PROMISE_CONDITION = re.compile(
    rf"\s+(?:first|up[- ]?front|in advance|to (?:claim|collect|receive|release|unlock) it){OFFER_CLAUSE_END}",
    re.IGNORECASE,
)
DIVERTED_PAYMENT = re.compile(
    r"\s+(?:directly\s+)?(?:to|into)\s+(?:(?:the|this|these|that|my|our|your|an?)\s+)?"
    r"(?P<destination>(?:new|different|private|personal|(?:friend|organiser|organizer)['’]s)\s+"
    r"(?:accounts?|payees?|recipients?|(?:crypto )?(?:wallets?|address(?:es)?)|names?)"
    r"|(?:account|address)(?: (?:i|we)(?:['’]ll| will) (?:send|text|message)"
    r"| (?:in this chat|our support (?:team|message) provides)))\b"
    r"|\s+(?P<gift_cards>in gift cards)\b",
    re.IGNORECASE,
)
OFFER_LINK = re.compile(
    DIRECT_REQUEST + rf"(?:join|connect to|sign up|register|invest)\b[^.!?;\n]{{0,80}}?{URL.pattern}",
    re.IGNORECASE,
)
GUARANTEED_RETURN = re.compile(
    r"\b(?:(?P<negated>no(?:\s+such\s+thing\s+as|\s+promise\s+of)?"
    r"|(?:not|never|cannot|\w+n['’]t)(?:\s+(?:offer|promise|claim))?)(?:\s+any)?\s+)?"
    r"(?P<promise>guaranteed (?:returns?|profits?|gains?)|(?:returns?|profits?|gains?)"
    r" (?:are|is) guaranteed|(?:we['’]ll|we will|we can) (?:double|triple) (?:it|your money))\b",
    re.IGNORECASE,
)
STRONG_SIGNAL_WEIGHT = 0.40

Finding = tuple[Evidence, float, Tactic]

# Bypass urllib's LRU so submitted URLs do not survive the request.
split_url = getattr(urlsplit, "__wrapped__", urlsplit)


# Ordinary alerts sometimes include a deadline or an instruction to secure the account.
ALERT = re.compile(
    r"\b(?:OTP|one[- ]time (?:code|password))\b[^.!?\n]{0,40}\b\d{4,8}\b"
    r"|\b\d{4,8}\b[^.!?\n]{0,40}\b(?:OTP|one[- ]time (?:code|password))\b"
    r"|\b(?:debited|credited|spent|withdrawn)\b[^.!?\n]{0,60}\b(?:a/c|acct|account|card|UPI|IMPS|NEFT)\b"
    r"|\b(?:a/c|acct|account|card|UPI|IMPS|NEFT)\b[^.!?\n]{0,60}\b(?:debited|credited|spent|withdrawn)\b",
    re.IGNORECASE,
)
ALERT_EXPIRY = re.compile(r"\b(?:valid|expires?)\s+(?:for|in|within)\s+\d+\s*(?:minutes?|mins?)\b", re.IGNORECASE)
ALERT_SAFETY = re.compile(
    r"\b(?:do not|don['’]t|never) share\b|\bif (?:this )?(?:was|is)?\s*not (?:you|authori[sz]ed|done by you)\b"
    r"|\b(?:official (?:app|website)|number on your card)\b",
    re.IGNORECASE,
)
ALERT_URGENCY = re.compile(
    r"\b(?:(?:valid|expires?)\s+(?:for|in|within)\s+\d+\s*(?:minutes?|mins?)"
    r"|(?:if [^.!?\n]{0,85}(?:not (?:you|done by you)|wasn['’]t you|did not|didn['’]t|unrecogni[sz]ed|unauthori[sz]ed))"
    r"[^.!?\n]{0,85}(?:immediately|right now))\b",
    re.IGNORECASE,
)


def text_findings(message: str, language: str = "en") -> list[Finding]:
    text_parts = URL.split(message)
    narrative = " ".join(text_parts)
    findings = india_findings(message, text_parts, language, is_official_route)
    routine_alert = bool(ALERT.search(narrative) and (ALERT_SAFETY.search(narrative) or ALERT_EXPIRY.search(narrative)))
    if advance_fee := offer_advance_fee(text_parts, language):
        findings.append(advance_fee)
    route = next((
        match for match in SUPPLIED_ROUTE.finditer(message) if not is_official_route(match[0])
    ), None)
    has_link = len(text_parts) > 1
    if route or has_link:
        action = route or next((match for text in text_parts if (match := ACCOUNT_ACTION.search(text))), None)
        supplied_contact = route or (has_link and not all(is_official_route(url) for url in message_urls(message)))
        if action and supplied_contact and any(ACCOUNT_LURE.search(text) for text in text_parts):
            why = translate(language, "The message points you to its own contact to resolve an unexpected account problem.")
            findings.append((
                Evidence(check="account_lure", detail=why), STRONG_SIGNAL_WEIGHT,
                Tactic(name="channel_switch", quote=action[0].rstrip(".,;!?)]}"), why=why),
            ))
        if reward := next((match for text in text_parts if (match := REWARD_LURE.search(text))), None):
            why = translate(language, "The message points you to its own contact to claim a possible reward.")
            findings.append((
                Evidence(check="reward_lure", detail=why), STRONG_SIGNAL_WEIGHT,
                Tactic(name="reward", quote=reward[0], why=why),
            ))
    for text in text_parts:
        payment_quote = None
        payment = next((match for match in PAYMENT.finditer(text)
                        if not PAY_AT_DELIVERY.match(text, match.end())), None)
        if payment:
            payment_quote = payment[1] or payment[2]
        elif payment := LOCAL_PAYMENT.search(text):
            payment_quote = payment["request"]
        if payment_quote and (not advance_fee or payment_quote not in advance_fee[2].quote):
            why = translate(language, "This wording asks you to send money.")
            findings.append((
                Evidence(check="payment_request", detail=why),
                STRONG_SIGNAL_WEIGHT,
                Tactic(name="payment_request", quote=payment_quote, why=why),
            ))
        urgency = next((
            match for match in URGENCY.finditer(text)
            if not (routine_alert and any(
                safe.start() <= match.start() < safe.end() for safe in ALERT_URGENCY.finditer(text)
            ))
        ), None) or LOCAL_URGENCY.search(text)
        if urgency:
            why = translate(language, "This wording pressures you to act quickly.")
            findings.append((
                Evidence(check="urgency", detail=why),
                STRONG_SIGNAL_WEIGHT,
                Tactic(name="urgency", quote=urgency[0], why=why),
            ))
    return findings


def affirmative_matches(pattern: re.Pattern[str], text_parts: list[str]) -> Iterator[re.Match[str]]:
    for text in text_parts:
        for match in pattern.finditer(text):
            if not match["negated"]:
                yield match


def recipient_requests(pattern: re.Pattern[str], text_parts: list[str]) -> Iterator[re.Match[str]]:
    for match in affirmative_matches(pattern, text_parts):
        # A bare verb inside a statement can describe someone else's action.
        if RECIPIENT_REQUEST_PREFIX.search(match.string, 0, match.start()):
            yield match


def offer_advance_fee(text_parts: list[str], language: str) -> Finding | None:
    quote = next((
        payment[0] for payment in affirmative_matches(OFFER_PAYMENT, text_parts)
        if (
            OFFER_REQUEST_PREFIX.search(payment.string, 0, payment.start())
            and OFFER_PAYMENT_CONDITION.match(payment.string, payment.end())
        ) or (
            OFFER_PURPOSE_PREFIX.search(payment.string, 0, payment.start())
            and OFFER_PAYMENT_END.match(payment.string, payment.end())
        ) or (
            OFFER_PROMISE_PREFIX.search(payment.string, 0, payment.start())
            and OFFER_PROMISE_CONDITION.match(payment.string, payment.end())
        )
    ), None)
    if quote is None:
        quote = next((match["request"] for text in text_parts if (match := OFFER_REQUIRED_FEE.search(text))), None)
    if quote is None:
        return None
    why = translate(language, "The sender asks for money before you can get the promised prize or funds.")
    return Evidence(check="advance_fee", detail=why), 0.80, Tactic(name="payment_request", quote=quote, why=why)


def corroborating_findings(message: str, language: str = "en") -> list[Finding]:
    text_parts = URL.split(message)
    family = any(FAMILY_CLAIM.search(text) for text in text_parts)
    exchange = any(EXCHANGE_PRETEXT.search(text) for text in text_parts)
    financial = any(FINANCIAL_PRETEXT.search(text) for text in text_parts)
    findings = []
    for match in recipient_requests(SECRET_REQUEST, text_parts):
        if match["wallet"] or (match["code"] and (family or exchange)) or (match["card"] and family):
            why = translate(language, "The sender asks for private details that can give them access to money or an account.")
            findings.append((
                Evidence(check="secret_handoff", detail=why), STRONG_SIGNAL_WEIGHT,
                Tactic(name="sensitive_information_request", quote=match[0], why=why),
            ))
    payments = list(recipient_requests(PAYMENT_ACTION, text_parts))
    # A destination must follow the matching payment amount or object.
    destination = next((
        route for payment in payments if (route := DIVERTED_PAYMENT.match(payment.string, payment.end()))
    ), None)
    if destination and (family or financial):
        why = translate(language, "The sender asks you to pay using new or unusual payment details.")
        findings.append((
            Evidence(check="diverted_payment", detail=why), STRONG_SIGNAL_WEIGHT,
            Tactic(name="channel_switch", quote=destination["destination"] or destination["gift_cards"], why=why),
        ))
    advance_payment = next((payment[0] for payment in payments if ADVANCE_FEE.search(payment[0])), None)
    if advance_payment and financial:
        why = translate(language, "The sender asks you to pay a fee to get money or take up an investment offer.")
        findings.append((
            Evidence(check="advance_fee", detail=why), STRONG_SIGNAL_WEIGHT,
            Tactic(name="payment_request", quote=advance_payment, why=why),
        ))
    if financial and (payments or next(recipient_requests(OFFER_LINK, [message]), None)):
        promise = next(affirmative_matches(GUARANTEED_RETURN, text_parts), None)
        if promise:
            why = translate(language, "The sender promises certain profits and gives you a way to take up the offer.")
            findings.append((
                Evidence(check="guaranteed_return", detail=why), STRONG_SIGNAL_WEIGHT,
                Tactic(name="reward", quote=promise["promise"], why=why),
            ))
    return findings


def message_urls(message: str) -> Iterator[str]:
    return (match.group().rstrip(".,;!?)]}") for match in URL.finditer(message))


def with_url_scheme(url: str) -> str:
    return url if url.lower().startswith(("http://", "https://")) else f"https://{url}"


def matches_domain(host: str, domain: str) -> bool:
    return host == domain or host.endswith(f".{domain}")


def is_official_india_host(host: str) -> bool:
    if any(matches_domain(host, domain) for domain in ("amazonaws.com", "amzn.to", "gpay.app.goo.gl")):
        return False  # These hosts can route to content chosen by other people.
    return host.endswith((".gov.in", ".bank.in")) or any(
        matches_domain(host, domain) for domains in INDIA_BRANDS.values() for domain in domains
    )


def is_official_route(text: str) -> bool:
    urls = list(message_urls(text))
    if not urls:
        return False
    for url in urls:
        try:
            parsed = split_url(with_url_scheme(url))
            host = (parsed.hostname or "").rstrip(".")
        except ValueError:
            return False
        if not is_official_india_host(host) or parsed.netloc.lower().rstrip(".") != host:
            return False
    return True


CARD_BLOCK_NOTICE = re.compile(
    rf"(?P<bank>{INDIA_BANK_NAMES})(?: Bank)?:\s*Your (?:credit |debit )?card "
    r"(?:was|has been) (?:blocked|locked) (?:after|because) you reported it (?:lost|stolen)"
    r"(?:\.\s*For help, visit (?P<link>\S+))?\.?",
    re.IGNORECASE,
)


def routine_india_bank_notice(message: str) -> bool:
    if routine_otp_or_transaction_notice(message):
        return True
    notice = CARD_BLOCK_NOTICE.fullmatch(message.strip())
    if not notice:
        return False
    if not notice["link"]:
        return True
    if not is_official_route(notice["link"]):
        return False
    address = next(message_urls(notice["link"]))
    if address != notice["link"].rstrip("."):
        return False
    parsed = split_url(with_url_scheme(address))
    host = (parsed.hostname or "").rstrip(".")
    official = next(domains for brand, domains in INDIA_BRANDS.items() if brand.casefold() == notice["bank"].casefold())
    return not (parsed.query or parsed.fragment) and any(matches_domain(host, domain) for domain in official)


def official_address_reference(message: str, start: int, end: int) -> bool:
    for link in URL.finditer(message):
        raw = link[0].rstrip(".,;!?)]}")
        if not (link.start() <= start < end <= link.start() + len(raw)):
            continue
        url = with_url_scheme(raw)
        try:
            parsed = split_url(url)
            host = (parsed.hostname or "").rstrip(".")
        except ValueError:
            return False
        # Compare with the whole address or hostname in the message, including any suffix.
        if parsed.netloc.lower().rstrip(".") != host or not host:
            return False
        host_start = link.start() + len(parsed.scheme) + 3 - (len(url) - len(raw))
        if (start, end) not in {
            (link.start(), link.start() + len(raw)), (host_start, host_start + len(host)),
        }:
            return False
        return is_official_india_host(host) or host.endswith(".go.tz") or any(
            matches_domain(host, domain)
            for brand, domains in BRAND_DOMAINS.items() if brand not in INDIA_BRANDS
            for domain in domains
        )
    return False


def url_findings(message: str, language: str = "en") -> list[Finding]:
    findings = []
    for url in message_urls(message):
        try:
            parsed = split_url(with_url_scheme(url))
            host = (parsed.hostname or "").rstrip(".")
        except ValueError:
            continue
        lookalike = next(
            (domain for domain in LOOKALIKES if matches_domain(host, domain)),
            None,
        )
        original_host = parsed.netloc.rsplit("@", 1)[-1].split(":", 1)[0].rstrip(".")
        official = LOOKALIKES.get(lookalike or "")
        if not official and not is_official_india_host(host):
            official = next((domain for alias, domain in INDIA_LOOKALIKES.items()
                             if re.search(rf"(?:^|[.-]){alias}(?:[.-]|$)", host)), None)
        if official:
            findings.append((
                Evidence(check="lookalike_domain", detail=translate(language, "{host} resembles {official}.", host=original_host, official=official)),
                0.80,
                Tactic(name="lookalike_link", quote=original_host, why=translate(language, "This address resembles {official}.", official=official)),
            ))
        suffix = DECEPTIVE_INDIA_SUFFIX.search(host) if not host.endswith((".gov.in", ".bank.in")) else None
        if suffix:
            namespace = suffix[0].lstrip(".")
            why = translate(language, "This address uses the {brand} name outside its official domains.", brand=namespace)
            findings.append((
                Evidence(check="brand_impersonation", detail=why), STRONG_SIGNAL_WEIGHT,
                Tactic(name="impersonation", quote=original_host, why=why),
            ))
        if host in SHORTENERS:
            findings.append((
                Evidence(check="obscured_url", detail=translate(language, "{host} is a link shortener.", host=original_host)),
                0.25,
                Tactic(name="obscured_link", quote=original_host, why=translate(language, "This short link hides where it goes.")),
            ))
        for brand, official_domains in BRAND_DOMAINS.items():
            names = BANK_HOST_NAMES if brand == "Bank of Tanzania" else INDIA_BRAND_NAMES.get(brand, (brand.lower(),))
            if brand in INDIA_BRANDS:
                # Match brand tokens and common concatenated lures, keeping short names like
                # SBI out of unrelated hostnames. Include a brand hidden in URL user info.
                address = parsed.netloc.lower().split(":", 1)[0] if parsed.username else host
                brand_present = any(re.search(
                    rf"(?:^|[.-]){name}(?:[.-]|$|(?:bank|kyc|support|verify|pay|login|reward|track|delivery))",
                    address,
                ) or (address != host and re.search(rf"(?:^|[.-]){name}(?:[.-]|$)", host)) for name in names)
            else:
                brand_present = any(name in host for name in names)
            if brand_present and not suffix and not any(
                matches_domain(host, domain) for domain in official_domains
            ):
                why = translate(language, "This address uses the {brand} name outside its official domains.", brand=brand)
                findings.append((
                    Evidence(check="brand_impersonation", detail=why),
                    STRONG_SIGNAL_WEIGHT,
                    Tactic(name="impersonation", quote=original_host, why=why),
                ))
        _, dot, tld = host.rpartition(".")
        if dot and tld in SUSPICIOUS_TLDS:
            why = translate(language, "This address uses .{tld}, a low-cost ending that can be used for throwaway sites.", tld=tld)
            findings.append((
                Evidence(check="suspicious_tld", detail=why),
                STRONG_SIGNAL_WEIGHT,
                Tactic(name="suspicious_link", quote=original_host, why=why),
            ))
    return findings


def phone_finding(message: str, sender: str | None, language: str = "en") -> tuple[Evidence, float] | None:
    if PREMIUM_PHONE.search(URL.sub("\n", message)) or PREMIUM_PHONE.fullmatch((sender or "").strip()):
        return Evidence(
            check="phone_pattern",
            detail=translate(language, "A +1 900 number can charge extra for calls."),
        ), 0.20
    if PHONE_ROUTE.search(URL.sub(" ", message)):
        return Evidence(
            check="phone_pattern",
            detail=translate(language, "This message asks you to contact a +91 mobile number."),
        ), 0.20
    return None


def sender_finding(sender: str | None, language: str = "en") -> tuple[Evidence, float] | None:
    official = SENDER_LOOKALIKES.get((sender or "").strip().casefold())
    if official:
        return Evidence(
            check="sender_pattern", detail=translate(language, "The sender name resembles {official}.", official=official),
        ), 0.20
    return None
