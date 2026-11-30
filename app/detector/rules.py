import re
from urllib.parse import urlsplit

from app.detector.contract import Evidence, Tactic

URL = re.compile(r"https?://[^\s<>\x22\x27]+", re.IGNORECASE)
LOOKALIKES = {"paypa1.com": "paypal.com", "northw1nd.example": "northwind.example"}
SENDER_LOOKALIKES = {"paypa1": "PayPal"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co"}

# Bypass urllib's LRU so submitted URLs do not survive the request.
split_url = getattr(urlsplit, "__wrapped__", urlsplit)


def url_findings(message: str) -> list[tuple[Evidence, float, Tactic]]:
    findings = []
    for match in URL.finditer(message):
        url = match.group().rstrip(".,;!?)]}")
        try:
            parsed = split_url(url)
            host = (parsed.hostname or "").rstrip(".")
        except ValueError:
            continue
        lookalike = next(
            (domain for domain in LOOKALIKES if host == domain or host.endswith(f".{domain}")),
            None,
        )
        if lookalike is None and host not in SHORTENERS:
            continue
        original_host = parsed.netloc.rsplit("@", 1)[-1].split(":", 1)[0].rstrip(".")
        if lookalike is not None:
            official = LOOKALIKES[lookalike]
            findings.append((
                Evidence(check="lookalike_domain", detail=f"{lookalike} resembles {official}."),
                0.80,
                Tactic(name="lookalike_link", quote=original_host, why=f"This address resembles {official}."),
            ))
        if host in SHORTENERS:
            findings.append((
                Evidence(check="obscured_url", detail=f"{host} is a link shortener."),
                0.25,
                Tactic(name="obscured_link", quote=original_host, why="This short link hides where it goes."),
            ))
    return findings


def sender_finding(sender: str | None) -> tuple[Evidence, float] | None:
    official = SENDER_LOOKALIKES.get((sender or "").strip().casefold())
    if official:
        return Evidence(
            check="sender_pattern", detail=f"The sender name resembles {official}.",
        ), 0.20
    return None
