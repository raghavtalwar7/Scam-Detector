import asyncio
import ipaddress
import json
import logging
import re
import socket
import ssl
from datetime import UTC, datetime

import httpcore
import httpx
import tldextract

from app.detector.contract import Evidence
from app.detector.language import translate
from app.detector.rules import (
    SHORTENERS,
    is_official_india_host,
    message_urls,
    with_url_scheme,
)

logger = logging.getLogger(__name__)
TIMEOUT = 5
MAX_REDIRECTS = 5
REDIRECTS = {301, 302, 303, 307, 308}
NETWORK_ERRORS = (OSError, ValueError, TimeoutError, httpcore.NetworkError, httpcore.TimeoutException,
                  httpcore.ProtocolError, httpx.HTTPError, httpx.InvalidURL)
SUFFIXES = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
IPV6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
HOST = re.compile(r"[a-z0-9.-]+", re.IGNORECASE | re.ASCII)


def eligible_url(raw: str) -> httpx.URL:
    url = httpx.URL(raw)
    host = url.raw_host.decode("ascii")
    if (
        url.scheme not in {"https", "http"}
        or not HOST.fullmatch(host)
        or url.userinfo
        or "@" in raw.split("/", 3)[2]
        or url.port is not None
        or any(ord(char) < 32 or ord(char) == 127 for char in raw)
        or any(char in raw for char in "?#\\")
    ):
        raise ValueError("Ineligible URL")
    return url


async def public_address(host: str, port: int) -> str:
    records = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = [ipaddress.ip_address(record[4][0]) for record in records]
    if not addresses or any(
        not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_loopback or ip.is_link_local
        or (isinstance(ip, ipaddress.IPv6Address) and (
            ip not in IPV6_GLOBAL_UNICAST or ip.sixtofour is not None or ip.teredo is not None
        ))
        for ip in addresses
    ):
        raise ValueError("Address is not public")
    # Prefer IPv4 where IPv6 egress is unavailable.
    return str(min(addresses, key=lambda ip: ip.version))


class LinkInspector:
    def __init__(self, client: httpx.AsyncClient, safe_browsing_key: str = "") -> None:
        self.client = client
        self.safe_browsing_key = safe_browsing_key
        self.slots = asyncio.Semaphore(8)
        self.tls = ssl.create_default_context()
        self.registries: dict[str, str] | None = None
        self.registry_lock = asyncio.Lock()

    async def head(self, url: httpx.URL, address: str) -> tuple[int, str | None]:
        host = url.raw_host.decode("ascii")
        pinned = url.copy_with(host=address)
        # Each hop owns its connection. Host and TLS validation use the original hostname.
        async with (
            httpcore.AsyncConnectionPool(ssl_context=self.tls) as pool,
            pool.stream(
                "HEAD", str(pinned), headers={"Host": host},
                extensions={"sni_hostname": host},
            ) as response,
        ):
            location = next((value for name, value in response.headers if name.lower() == b"location"), None)
            return response.status, location.decode("ascii") if location else None

    async def trace(self, url: httpx.URL) -> tuple[list[httpx.URL], bool]:
        visited = []
        try:
            async with asyncio.timeout(TIMEOUT), self.slots:
                for _ in range(MAX_REDIRECTS + 1):
                    port = 443 if url.scheme == "https" else 80
                    address = await public_address(url.raw_host.decode("ascii"), port)
                    visited.append(url)
                    status, location = await self.head(url, address)
                    if status not in REDIRECTS:
                        if status in {405, 501}:
                            logger.warning("Link destination check unavailable (HTTP %s).", status)
                            return visited, False
                        return visited, True
                    if not location or len(visited) > MAX_REDIRECTS:
                        break
                    url = eligible_url(str(url.join(location)))
                    if url in visited:
                        break
        except NETWORK_ERRORS as error:
            logger.warning("Link destination check unavailable (%s).", type(error).__name__)
            return visited, False
        logger.warning("Link destination check unavailable (incomplete redirect).")
        return visited, False

    async def rdap_registries(self) -> dict[str, str]:
        async with self.registry_lock:
            if self.registries is None:
                response = await self.client.get("https://data.iana.org/rdap/dns.json")
                response.raise_for_status()
                self.registries = {
                    suffix: base for suffixes, bases in response.json()["services"]
                    if (base := next((url for url in bases if url.startswith("https://")), None))
                    for suffix in suffixes
                }
            return self.registries

    async def registry_record(self, url: str) -> dict:
        original = eligible_url(url)
        host = original.raw_host.decode("ascii")
        address = await public_address(host, 443)
        pinned = original.copy_with(host=address)
        async with (
            httpcore.AsyncConnectionPool(ssl_context=self.tls) as pool,
            pool.stream(
                "GET", str(pinned), headers={"Host": host, "Accept": "application/rdap+json"},
                extensions={"sni_hostname": host},
            ) as response,
        ):
            data = bytearray()
            if response.status != 200:
                logger.warning("Domain age check unavailable (HTTP %s).", response.status)
                return {}
            async for chunk in response.aiter_stream():
                if len(data) + len(chunk) > 256 * 1024:
                    logger.warning("Domain age check unavailable (registry response too large).")
                    return {}
                data.extend(chunk)
            return json.loads(data)

    async def domain_age(self, domain: str, suffix: str) -> int | None:
        try:
            async with asyncio.timeout(TIMEOUT), self.slots:
                registries = await self.rdap_registries()
                base = registries.get(suffix) or registries.get(suffix.rsplit(".", 1)[-1])
                if base is None:
                    return None
                record = await self.registry_record(f"{base.rstrip('/')}/domain/{domain}")
                dates = [
                    datetime.fromisoformat(event["eventDate"])
                    for event in record.get("events", [])
                    if event.get("eventAction") == "registration"
                ]
                if dates:
                    days = (datetime.now(UTC) - min(dates)).days
                    return days if days >= 0 else None
        except (*NETWORK_ERRORS, LookupError, TypeError, AttributeError) as error:
            logger.warning("Domain age check unavailable (%s).", type(error).__name__)
        return None

    async def flagged(self, urls: list[str]) -> set[str] | None:
        if not self.safe_browsing_key or not urls:
            return None
        try:
            async with asyncio.timeout(TIMEOUT), self.slots:
                flagged = set()
                for offset in range(0, len(urls), 500):
                    response = await self.client.post(
                        "https://safebrowsing.googleapis.com/v4/threatMatches:find",
                        headers={"X-Goog-Api-Key": self.safe_browsing_key},
                        json={
                            "client": {"clientId": "second-look", "clientVersion": "1"},
                            "threatInfo": {
                                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                                "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"],
                                "threatEntries": [{"url": url} for url in urls[offset:offset + 500]],
                            },
                        },
                    )
                    response.raise_for_status()
                    flagged.update(match["threat"]["url"] for match in response.json().get("matches", []))
                return flagged
        except (*NETWORK_ERRORS, LookupError, TypeError, AttributeError) as error:
            logger.warning("Safe Browsing check unavailable (%s).", type(error).__name__)
            return None

    async def inspect(self, message: str, language: str = "en") -> list[tuple[Evidence, float]]:
        eligible = {}
        display_hosts = {}
        evidence = []
        for raw in dict.fromkeys(message_urls(message)):
            try:
                address = with_url_scheme(raw)
                url = eligible_url(address)
            except (ValueError, httpx.InvalidURL, IndexError):
                continue
            host = url.raw_host.decode("ascii")
            written_host = address.split("/", 3)[2].split(":", 1)[0]
            eligible[url] = written_host
            display_hosts.setdefault(host, written_host)
        traces = await asyncio.gather(*(self.trace(url) for url in eligible))
        domains = {}
        display_domains = {}
        for original, (hops, complete) in zip(eligible, traces, strict=True):
            host = (hops[-1] if complete else original).raw_host.decode("ascii")
            suffix = SUFFIXES(host)
            if hops and suffix.top_domain_under_public_suffix:
                domain = suffix.top_domain_under_public_suffix
                domains[domain] = suffix.suffix
                written_labels = display_hosts.get(host, host).rstrip(".").split(".")
                display_domains.setdefault(domain, ".".join(written_labels[-(domain.count(".") + 1):]))
        # The original link and each eligible redirect can be checked for reputation.
        urls = list(dict.fromkeys(str(url) for hops, _ in traces for url in hops))
        flagged, *ages = await asyncio.gather(
            self.flagged(urls), *(self.domain_age(domain, suffix) for domain, suffix in domains.items()),
        )
        for original, (hops, complete) in zip(eligible, traces, strict=True):
            if not complete:
                continue
            first = original.raw_host.decode("ascii")
            last_host = hops[-1].raw_host.decode("ascii")
            last = display_hosts.get(last_host, last_host)
            if len(hops) > 1:
                template = "Short link from {first} goes to {last}." if first in SHORTENERS else (
                    "Link from {first} goes to {last}."
                )
                detail = translate(language, template, first=eligible[original], last=last)
            else:
                detail = translate(language, "Link goes to {last}.", last=last)
            evidence.append((Evidence(check="link_destination", detail=detail), 0.0))
        for domain, age in zip(domains, ages, strict=True):
            if age is not None:
                if age >= 365:
                    count = age // 365
                    template = "{domain} was registered over 1 year ago." if count == 1 else (
                        "{domain} was registered over {age} years ago."
                    )
                else:
                    count = age
                    template = {
                        0: "{domain} was registered today.",
                        1: "{domain} was registered 1 day ago.",
                    }.get(age, "{domain} was registered {age} days ago.")
                evidence.append((
                    Evidence(check="domain_age", detail=translate(
                        language, template, domain=display_domains[domain], age=count,
                    )),
                    0.45 if age < 30 and not is_official_india_host(domain) else 0.0,
                ))
        if flagged is not None:
            hosts = {url: httpx.URL(url).raw_host.decode("ascii") for url in urls}
            flagged_hosts = {hosts[url] for url in flagged if url in hosts}
            for host in sorted(set(hosts.values())):
                written_host = display_hosts.get(host, host)
                if host in flagged_hosts:
                    evidence.append((Evidence(
                        check="flagged_url", detail=translate(
                            language, "Google Safe Browsing flagged a link to {host}.", host=written_host,
                        ),
                    ), 0.85))
                else:
                    evidence.append((Evidence(
                        check="safe_browsing_clear", detail=translate(
                            language, "Google Safe Browsing found no known threats for the checked links to {host}.",
                            host=written_host,
                        ),
                    ), 0.0))
        return evidence
