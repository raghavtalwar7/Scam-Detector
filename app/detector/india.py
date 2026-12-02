"""India-specific scam signals that combine a pretext with a risky request."""

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from app.detector.contract import Evidence, EvidenceCheck, Tactic, TacticName
from app.detector.language import translate

INDIA_BRANDS = {
    "SBI": ("sbi.bank.in", "sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbicard.com"),
    "HDFC": ("hdfc.bank.in", "hdfcbank.com", "hdfc.com", "hdfcsec.com", "hdfclife.com"),
    "ICICI": ("icici.bank.in", "icicibank.com", "icicidirect.com", "iciciprulife.com", "icicilombard.com"),
    "Axis": ("axis.bank.in", "axisbank.bank.in", "axisbank.com", "axisbank.co.in", "digital.axisbankmail.bank.in"),
    "Kotak": ("kotak.bank.in", "kotak.com", "kotaksecurities.com"),
    "PNB": ("pnb.bank.in", "pnbindia.in"),
    "Paytm": ("paytm.com", "paytm.bank.in", "paytmbank.com", "paytmmoney.com"),
    "PhonePe": ("phonepe.com",),
    "Google Pay": ("pay.google.com", "support.google.com", "gpay.app.goo.gl"),
    "Amazon": (
        "amazon.in", "amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.es", "amazon.nl",
        "amazon.com.br", "amazon.ca", "amazon.com.au", "amazon.it", "amazon.co.jp", "amazon.ae",
        "amazon.sa", "amazon.sg", "amazon.com.mx", "amazon.pl", "amazon.se", "amazon.com.tr",
        "amazon.eg", "amazon.com.be", "amazon.ie", "amazon.co.za", "amazon.co.nz",
        "amzn.to", "amzn.in", "amazonaws.com", "amazonpay.com", "amazon.jobs",
    ),
    "Flipkart": ("flipkart.com", "flixcart.com"),
    "Jio": ("jio.com",),
    "Airtel": ("airtel.in", "airtel.com"),
    "India Post": ("indiapost.gov.in", "ippbonline.bank.in", "ippbonline.com"),
    "DTDC": ("dtdc.com",),
    "Delhivery": ("delhivery.com",),
    "Blue Dart": ("bluedart.com",),
}
INDIA_BRAND_NAMES = {
    "Axis": ("axisbank", "axis-bank"),
    "Blue Dart": ("bluedart", "blue-dart"),
    "Google Pay": ("googlepay", "google-pay", "gpay"),
    "India Post": ("indiapost", "india-post"),
    "Kotak": ("kotak", "kotakmahindra"),
    "PNB": ("pnb", "pnbindia", "punjabnationalbank", "punjab-national-bank"),
    "SBI": ("sbi", "onlinesbi", "statebankofindia"),
}
INDIA_LOOKALIKES = {
    "sb1": "sbi.bank.in",
    "hdfcbnak": "hdfc.bank.in",
    "icic1": "icici.bank.in",
    "ax1sbank": "axis.bank.in",
    "k0tak": "kotak.bank.in",
    "pnblndia": "pnb.bank.in",
    "paytrn": "paytm.com",
    "phonep3": "phonepe.com",
    "g00glepay": "pay.google.com",
    "amaz0n": "amazon.in",
    "f1ipkart": "flipkart.com",
    "ji0": "jio.com",
    "airte1": "airtel.in",
    "indiap0st": "indiapost.gov.in",
    "dtdc-tr4ck": "dtdc.com",
    "delh1very": "delhivery.com",
    "b1uedart": "bluedart.com",
}
INDIA_BANK_NAMES = r"SBI|HDFC|ICICI|Axis|Kotak|PNB"
PAYMENT_APP_NAMES = r"Paytm|PhonePe|Google Pay|GPay"
INDIA_MOBILE = r"\+91[ -]?[6-9][0-9]{4}[ -]?[0-9]{5}"
RUPEES = r"(?:₹\s*|(?:INR|Rs\.?)\s*)(?:\d{1,2}(?:,\d{2})+,\d{3}|\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?(?!\d|[.,]\d)"
INDIA_PHONE = re.compile(rf"(?<![\w+]){INDIA_MOBILE}(?!\w|[ -]\d)")
PHONE_ROUTE = re.compile(
    rf"\b(?:call|dial|whatsapp|contact|message|phone)\s*(?:us\s+on\s+|on\s+)?{INDIA_PHONE.pattern}"
    rf"|{INDIA_PHONE.pattern}\s+(?:par|pe)\s+(?:call|phone|whatsapp)\s+(?:karo|karein?)",
    re.IGNORECASE,
)

# Keep the verbs tied to the action and reject common warnings about that action.
NEGATED = re.compile(
    r"(?:\b(?:never|don['’]t|do not|not|cannot|can['’]t|mat|nahi|nahin)\b|मत|नहीं)"
    r"(?:[\s,()–—-]+(?:ever|please|under any circumstances|for any reason|"
    r"ask (?:you|anyone|customers) to))*[\s,()–—-]+$",
    re.IGNORECASE,
)
PIN = r"(?:UPI[ -]?PIN|OTP|CVV|one[- ]time (?:code|password)|card details|bank details)"
PIN_ACTION = (
    rf"\b(?:share|send|tell|read out|reply with|provide|enter|type|submit)\s+(?:(?:us|me|your|the)\s+){{0,2}}{PIN}\b"
    rf"|\b{PIN}\s+(?:share|send|forward|enter|submit)?\s*(?:karo|karein?|bhej(?:o|iye)|bata(?:o|iye)|daal(?:o|iye))\b"
    r"|(?:ओटीपी|यूपीआई पिन|OTP|UPI PIN) (?:बताएं|बताएँ|भेजें|दर्ज करें)"
)
APPROVE = (
    r"\b(?:approve|accept|confirm|authori[sz]e)\s+(?:(?:the|this|your|my|UPI|payment|pending)\s+){0,4}"
    r"(?:collect(?: request)?|request|payment|mandate)\b"
    r"|\b(?:collect request|payment request|mandate|request)\s+(?:ko\s+)?(?:approve|accept|confirm)\s+(?:karo|karein?)\b"
    r"|\b(?:UPI )?collect request is (?:waiting|pending) for your approval\b"
    r"|(?:कलेक्ट रिक्वेस्ट|भुगतान अनुरोध) (?:मंज़ूर|मंजूर|स्वीकार) करें"
)
RECEIVE = r"\b(?:receive|get|credit|claim|refund|cashback|reward|payout|paise|paane|pane|lene|buyer)\b|पैसे|रिफंड|कैशबैक"
PAY = (
    rf"\b(?:pay|send|deposit|transfer|recharge|top[ -]?up)\s+(?:us\s+|me\s+)?(?:{RUPEES}"
    r"|(?:(?:the|a|an|your|this|upfront|refundable|security|customs|clearance|delivery|"
    r"redelivery|handling|registration|activation|verification|holding|release|reconnection|"
    r"processing|training|task|merchant)\s+){0,4}(?:fee|charge|deposit|amount|money|balance)\b)"
    rf"|(?:{RUPEES}\s+)?\b(?:fee|charge|deposit|payment|recharge|paise|paisa)\s+"
    r"(?:pay\s+(?:karo|karein?)|jama\s+(?:karo|karein?)|bhej(?:o|iye)|bharo)\b"
    rf"|\b(?:fee|charge|deposit)\s+of\s+{RUPEES}\s+is\s+(?:required|due)\b"
    r"|(?:शुल्क|राशि|पैसे|जुर्माना) (?:जमा करें|भेजें|चुकाएँ|चुकाएं|का भुगतान करें)"
)
ROUTE = (
    r"\b(?:click|tap|open|visit|use|follow|go to|complete the form|log[ -]?in (?:at|via))\s+"
    r"(?:(?:the|this|below|given|following|link|here|at|on)\s+){0,4}(?:https?://[^\s<>]+|www\.[^\s<>]+|[\w-]+(?:\.[\w-]+)+(?:/[^\s<>]*)?)"
    r"|\b(?:click|tap|open|use) (?:the |this |given )?link\b"
    r"|\b(?:call|speak with|contact) (?:the |our )?(?:agent|team) (?:on|at) (?:the |this )?number\b"
    r"|\blink (?:par|pe) (?:click|tap) (?:karo|karein?)\b|लिंक (?:पर )?(?:क्लिक करें|खोलें)"
)
AUTHORITY = r"\b(?:CBI|NCB|TRAI|(?:Mumbai |Delhi |cyber )?police|(?:Indian )?customs)\b|पुलिस|सीबीआई|कस्टम्स"
COURT = (
    r"\b(?:digital arrest|online arrest|arrest warrant|money laundering|criminal case|case filed|"
    r"narcotics|illegal parcel|seized parcel|court summons|FIR|case aapke naam)\b"
    r"|डिजिटल गिरफ्तारी|गिरफ्तारी वारंट|मनी लॉन्ड्रिंग"
)
ARREST_ACTION = (
    r"\b(?:join|stay on|remain on|come on|keep (?:your )?)\s+(?:(?:the|a|this|our|your)\s+)?"
    r"(?:video call|WhatsApp call|Skype call|camera on)\b"
    r"|\b(?:transfer|move|send)\s+(?:[^.!?\n]{1,45} )?(?:safe|secure|verification|RBI|escrow) account\b"
    r"|\b(?:video call|Skype|WhatsApp call) (?:pe|par) (?:aao|raho|join karo)\b"
    r"|\b(?:demands?|asks for) (?:a )?(?:private settlement|security deposit)\b"
    r"|वीडियो कॉल (?:पर रहें|में जुड़ें)"
)
KYC = r"\b(?:KYC|know your customer|PAN[- ]?(?:Aadhaar|update)|Aadhaar[- ]?linking)\b|केवाईसी"
ACCOUNT_THREAT = (
    r"\b(?:block(?:ed)?|freez(?:e|ing)|frozen|deactivat\w*|suspend\w*|expir\w*|stop working|"
    r"band ho (?:jayega|jaega|jayegi|jaegi)|band kar diya jayega|band hoga)\b|बंद|ब्लॉक|निलंबित|समाप्त"
)
KYC_ACTION = r"\b(?:(?:update|verify|complete|renew|re.?do)\s+(?:your\s+)?KYC|KYC (?:update|verify|renew) (?:karo|karein?))\b|केवाईसी (?:अपडेट करें|पूरी करें)"
PARCEL = r"\b(?:parcel|customs|courier|shipment|India Post|DTDC|Delhivery|Blue ?Dart|package|AWB)\b|पार्सल|कूरियर"
HOLD = (
    r"\b(?:hold|held|release[ds]?|clearance|seized|stuck|redelivery|undeliver\w*|"
    r"return(?:ed)? to sender|couldn['’]t deliver|missed delivery|ruk gaya|rok diya|delivery missed)\b|रोका|अटका|छुड़ाने"
)
SUPPLY = r"\b(?:electricity|power supply|electric connection|power connection|power meter|bijli|light ka bill)\b|बिजली"
CUTOFF = r"\b(?:disconnect\w*|cut off|cut tonight|cut today|cutoff|(?:meter|connection) will be disabled|band ho (?:jayegi|jaegi)|kaat di jayegi|kat jayegi|kat jaegi)\b|काट दी जाएगी|कनेक्शन कट"
JOB = r"\b(?:part[ -]time|online job|work from home|tasks?|prepaid tasks?|rating job|review job|data entry|merchant tasks?)\b|पार्ट टाइम|टास्क"
JOB_REWARD = (
    rf"{RUPEES}\s*(?:per (?:day|task|review)|daily|roz)"
    r"|\b(?:earn|earning|income|commission|daily payout|withdrawal|salary|kamai|roz)\b|कमाई|कमीशन"
)
JOB_ACTION = (
    r"\b(?:join|message|dm|contact)\s+(?:(?:our|the|us on|this)\s+)?(?:Telegram|WhatsApp)\b"
    r"|\b(?:like|rate|review)\s+(?:(?:our|the|a|these)\s+)?(?:videos?|hotels?|products?|listings?)\b"
    r"|\b(?:Telegram|WhatsApp) (?:pe|par) (?:join|message|DM) (?:karo|karein?)\b"
)
INVEST = r"\b(?:stock|share market|trading|crypto|bitcoin|investment|IPO|intraday|shares?|coin tips?)\b|शेयर|क्रिप्टो|निवेश"
PROFIT = (
    r"\b(?:(?:guaranteed|assured|fixed|sure[- ]shot|risk[- ]free|pakka|pukka) "
    r"(?:returns?|profits?|gains?|income|tips?|munafa)|profit (?:pakka|pukka)|double (?:your money|in \d+ days)"
    r"|[1-9]\d*%\s*(?:daily|weekly|every day) (?:returns?|profits?|gains?))\b|पक्का मुनाफा|गारंटीड रिटर्न"
)
INVEST_ACTION = (
    r"\b(?:join|message|dm|contact)\s+(?:(?:our|the|us on|this|my)\s+)?(?:VIP |private )?(?:Telegram|WhatsApp)\b"
    r"|\b(?:buy|invest in|subscribe to)\s+(?:(?:our|this|the|my)\s+)?(?:VIP tips|signal group|recommended stock|coin)\b"
    r"|\b(?:Telegram|WhatsApp) (?:pe|par) (?:join|message|DM) (?:karo|karein?)\b"
)


@dataclass(frozen=True)
class Pattern:
    check: EvidenceCheck
    context: re.Pattern[str]
    cue: re.Pattern[str]
    action: re.Pattern[str]
    tactic: TacticName
    explanation: str
    weight: float = 0.80


def pattern(
    check: EvidenceCheck, context: str, cue: str, action: str, tactic: TacticName, explanation: str, weight: float = 0.80,
) -> Pattern:
    return Pattern(check, *(re.compile(part, re.IGNORECASE) for part in (context, cue, action)), tactic, explanation, weight)


PATTERNS = (
    pattern("upi_collect", r"\b(?:UPI|PhonePe|Paytm|Google Pay|GPay|BHIM|collect request)\b|यूपीआई", RECEIVE,
            rf"{APPROVE}|{PIN_ACTION}", "payment_request", "This asks you to approve a payment or use a PIN to receive money."),
    pattern("kyc_threat", KYC, ACCOUNT_THREAT, rf"{PIN_ACTION}|{PHONE_ROUTE.pattern}|{ROUTE}",
            "sensitive_information_request", "The sender uses a KYC or account threat to get you to act."),
    pattern("kyc_threat", KYC, ACCOUNT_THREAT, KYC_ACTION,
            "channel_switch", "The sender uses a KYC or account threat to get you to act.", 0.40),
    pattern("kyc_threat", KYC, r"\b(?:due|refresh|renew|update|verify)\b", ROUTE,
            "channel_switch", "The sender uses a KYC or account threat to get you to act.", 0.40),
    pattern("digital_arrest", rf"{AUTHORITY}|\bdigital arrest\b|डिजिटल गिरफ्तारी", COURT,
            rf"{ARREST_ACTION}|{PAY}|{PHONE_ROUTE.pattern}", "impersonation",
            "The sender uses a police or court threat to demand money or contact."),
    pattern("digital_arrest", r"\b(?:digital arrest|online arrest)\b|डिजिटल गिरफ्तारी",
            r"\b(?:you are|you['’]re|aap|tum)\b|आप",
            rf"(?:^|[.!?।:\n])\s*(?:{AUTHORITY}[: ,]+)?\s*"
            r"(?:you (?:are|have been)|you['’]re) (?:now )?(?:under|placed under) (?:a )?(?:digital|online) arrest\b",
            "impersonation", "The message uses a claimed identity to gain your trust.", 0.40),
    pattern("courier_fee", PARCEL, HOLD, PAY, "payment_request", "The sender asks for money to release a parcel.", 0.40),
    pattern("electricity_threat", SUPPLY, CUTOFF, rf"{PAY}|{PHONE_ROUTE.pattern}|{ROUTE}",
            "urgency", "The sender threatens to cut your power to get you to act."),
    pattern("task_scam", JOB, JOB_REWARD, PAY, "payment_request", "The job offer asks you to pay to start or get your earnings."),
    pattern("task_scam", JOB, JOB_REWARD, JOB_ACTION, "reward", "The offer promises easy money for simple tasks.", 0.40),
    pattern("investment_tip", INVEST, PROFIT, rf"{PAY}|{INVEST_ACTION}",
            "reward", "The investment offer promises a sure profit to get you to act."),
)
SECRET = re.compile(PIN_ACTION, re.IGNORECASE)
BANK_CONTEXT = re.compile(rf"{KYC}|\b(?:UPI|bank|{INDIA_BANK_NAMES}|{PAYMENT_APP_NAMES})\b|बैंक", re.IGNORECASE)
OWN_APP = re.compile(
    r"^(?:\s+(?:only\s+)?(?:in|on|through)\s+(?:(?:your|the|our)\s+)?(?:official\s+)?"
    rf"(?:(?:(?:{INDIA_BANK_NAMES})(?: Bank)?|{PAYMENT_APP_NAMES}|bank|UPI)\s+)?app)\b",
    re.IGNORECASE,
)
DIRECT_SHARING = re.compile(
    r"\b(?:share|send|tell|read out|reply with|forward|bhej(?:o|iye)|bata(?:o|iye))\b|बताएं|बताएँ|भेजें",
    re.IGNORECASE,
)
PAY_AT_DELIVERY = re.compile(
    r"\s+(?:(?:cash on delivery|COD)(?:\s+amount)?\s+)?(?:at delivery|on delivery|"
    r"to (?:the|your) delivery agent|when (?:the|your) (?:parcel|package|order) arrives)\b",
    re.IGNORECASE,
)


OTP_BRAND = (
    rf"(?:(?:{INDIA_BANK_NAMES})(?: Bank)?|State Bank of India|Punjab National Bank|"
    r"PhonePe|Paytm|Google Pay|Amazon(?: India)?|Flipkart|IPPB)"
)
OTP_TERM = r"(?:OTP|one[- ]time (?:code|password)|login code|verification code)"
OTP_PURPOSE = (
    rf"(?:for\s+(?:(?:your|a|an)\s+)?(?:login|(?:mobile |online )?sign[- ]?in|device verification|"
    rf"(?:online |card )?purchase)(?:\s+of\s+{RUPEES})?(?: on your card)?)"
)
OTP_NOTICE = re.compile(
    rf"(?:{OTP_BRAND}:\s*)?(?:"
    rf"\d{{4,8}}\s+is your\s+{OTP_TERM}(?:\s+{OTP_PURPOSE})?"
    rf"|(?:your\s+)?(?:{OTP_BRAND}\s+)?{OTP_TERM}(?:\s+{OTP_PURPOSE})?"
    rf"(?:\s+is)?\s*:?\s+\d{{4,8}}(?:\s+(?:is\s+)?{OTP_PURPOSE})?"
    r"|(?:आपका )?(?:बैंक |एसबीआई )?(?:OTP|ओटीपी)\s+\d{4,8}\s+है"
    r")",
    re.IGNORECASE,
)
OTP_FOLLOWUP = re.compile(
    rf"(?:valid|expires?)\s+(?:for|in|within)\s+\d+\s*(?:minutes?|mins?)"
    rf"|(?:{OTP_BRAND}\s+will never ask you to share (?:it|your {OTP_TERM}))"
    r"|(?:do not|don['’]t|never)[\s,()–—-]+"
    r"(?:(?:ever|under any circumstances|for any reason)[\s,()–—-]+)?(?:share|disclose|reply with|forward)\s+"
    r"(?:it|(?:(?:the|this|your)\s+)?(?:OTP|(?:login |verification )?code))(?:\s+with anyone)?"
    r"|if you did not request this,? ignore (?:this|the) (?:SMS|message)"
    r"|(?:enter the code in the (?:official )?app to confirm your own purchase)"
    r"|(?:OTP|code)\s+kisi ko (?:mat bata(?:o|na)|nahi dena)"
    r"|इसे किसी (?:के साथ|को) साझा न करें",
    re.IGNORECASE,
)


NOTICE_BREAK = re.compile(r"(?<!\bRs\.)(?<=[.!?।])\s+|[\r\n]+", re.IGNORECASE)
ACCOUNT_END = r"(?:ending\s+)?[X*•]{0,6}\d{3,6}"
TRANSFER_RAIL = r"(?:(?:via|by) (?:UPI|IMPS|NEFT|RTGS))"
TRANSACTION_NOTICE = re.compile(
    rf"(?P<bank>{INDIA_BANK_NAMES})(?: Bank)?(?: alert)?:\s*(?:"
    rf"(?:a/c|acct|account)\s+{ACCOUNT_END}\s+(?:debited|credited)(?: (?:by|with))?\s+{RUPEES}"
    rf"|{RUPEES}\s+(?:debited|credited|spent)\s+(?:from|to|on)\s+(?:card|account)\s+{ACCOUNT_END}"
    r"(?: at (?:a |the )?(?:grocery store|supermarket|restaurant|shop|fuel station|(?-i:[A-Z0-9][A-Z0-9 &-]{0,28})))?"
    rf")(?:\s+{TRANSFER_RAIL})?",
    re.IGNORECASE,
)
HINGLISH_NOTICE = re.compile(
    rf"Aapke (?P<bank>{INDIA_BANK_NAMES}) account (?:mein|me) {RUPEES} (?:credit|debit) (?:hue|hua|hui)",
    re.IGNORECASE,
)
TRANSACTION_FOLLOWUP = re.compile(
    r"No action needed"
    r"|Check your statement in the official app"
    r"|If (?:this )?(?:was )?not you, call the number on your card(?: immediately)?"
    r"|If unauthori[sz]ed, block your card in the official app(?: immediately)?",
    re.IGNORECASE,
)


def routine_otp_or_transaction_notice(message: str) -> bool:
    # Every sentence must match an ordinary notice. Extra requests and routes stay eligible for a warning.
    first, *followups = (section.strip(" .!?।") for section in NOTICE_BREAK.split(message.strip()))
    if OTP_NOTICE.fullmatch(first):
        return all(OTP_FOLLOWUP.fullmatch(text) for text in followups)
    notice = TRANSACTION_NOTICE.fullmatch(first) or HINGLISH_NOTICE.fullmatch(first)
    if not notice:
        return False
    bank = notice["bank"].casefold()
    return all(
        TRANSACTION_FOLLOWUP.fullmatch(text)
        or text.casefold() in {
            f"details {bank} app mein dekhein",
            f"if this wasn’t you, contact {bank} through its official app",
            f"if this wasn't you, contact {bank} through its official app",
        }
        for text in followups
    )


def positive_matches(pattern: re.Pattern[str], text: str) -> Iterator[re.Match[str]]:
    for match in pattern.finditer(text):
        if not NEGATED.search(text[max(0, match.start() - 40):match.start()]):
            yield match


def india_findings(
    message: str, text_parts: list[str], language: str, official_route: Callable[[str], bool],
) -> list[tuple[Evidence, float, Tactic]]:
    narrative = " ".join(text_parts)
    findings = []
    matched = set()
    for rule in PATTERNS:
        if rule.check in matched or not rule.context.search(narrative) or not any(positive_matches(rule.cue, narrative)):
            continue
        # The route can contain a URL, but wording inside the URL cannot create a pretext or cue.
        action = next((
            match for match in positive_matches(rule.action, message)
            if not official_route(match[0]) and not (
                rule.check == "courier_fee" and PAY_AT_DELIVERY.match(message, match.end())
            )
        ), None)
        if action is None:
            continue
        why = translate(language, rule.explanation)
        findings.append((Evidence(check=rule.check, detail=why), rule.weight, Tactic(
            name=rule.tactic, quote=action[0].strip(), why=why,
        )))
        matched.add(rule.check)
    secret = next((
        match for text in text_parts for match in positive_matches(SECRET, text)
        if DIRECT_SHARING.search(match[0]) or not OWN_APP.match(text[match.end():])
    ), None)
    if secret and BANK_CONTEXT.search(narrative):
        why = translate(language, "The sender asks for private details that can give them access to money or an account.")
        findings.append((Evidence(check="secret_handoff", detail=why), 0.40, Tactic(
            name="sensitive_information_request", quote=secret[0], why=why,
        )))
    return findings
