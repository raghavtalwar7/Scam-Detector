import asyncio
import json
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpcore
import httpx
import pytest
from fastapi.testclient import TestClient

from app import api
from app.detector import links
from app.detector.llm import Assessor

PUBLIC_IP = "93.184.216.34"


@pytest.mark.parametrize(("language", "destination", "age", "clear", "flagged"), [
    ("en", "Short link from BiT.Ly goes to shop.postnl-pay.top.", "postnl-pay.top was registered 3 days ago.",
     "no known threats", "Google Safe Browsing flagged"),
    ("es", "El enlace acortado de BiT.Ly lleva a shop.postnl-pay.top.", "postnl-pay.top se registró hace 3 días.",
     "no encontró amenazas conocidas", "Google Safe Browsing marcó"),
])
def test_web_detector_expands_shortener_and_scores_age_and_reputation(
    monkeypatch, tmp_path, language, destination, age, clear, flagged,
):
    started = datetime.now(UTC) - timedelta(days=3, hours=1)
    head = AsyncMock(side_effect=[(302, "https://shop.postnl-pay.top/parcel"), (200, None)])
    resolve = AsyncMock(return_value=PUBLIC_IP)
    monkeypatch.setattr(links, "public_address", resolve)
    monkeypatch.setattr(links.LinkInspector, "head", head)
    registry = AsyncMock(return_value={
        "events": [{"eventAction": "registration", "eventDate": started.isoformat()}],
    })
    monkeypatch.setattr(links.LinkInspector, "registry_record", registry)
    bootstrap = AsyncMock(return_value=httpx.Response(
        200, json={"services": [[["top"], ["https://rdap.example/"]]]},
        request=httpx.Request("GET", "https://data.iana.org/rdap/dns.json"),
    ))
    monkeypatch.setattr(httpx.AsyncClient, "get", bootstrap)
    safe_browsing = AsyncMock(side_effect=[
        httpx.Response(200, json={}, request=httpx.Request("POST", "https://safebrowsing.googleapis.com/")),
        httpx.Response(
            200, json={"matches": [{"threat": {"url": "https://shop.postnl-pay.top/parcel"}}]},
            request=httpx.Request("POST", "https://safebrowsing.googleapis.com/"),
        ),
    ])
    monkeypatch.setattr(httpx.AsyncClient, "post", safe_browsing)
    monkeypatch.setattr(api, "configured_link_inspector", lambda client: links.LinkInspector(client, "fake-key"))
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(None))
    monkeypatch.setenv("GUARDIAN_DB_PATH", str(tmp_path / "guardians.sqlite3"))

    with TestClient(api.app) as client:
        for score, verdict in [(0.45, "suspicious"), (0.85, "likely_scam")]:
            head.side_effect = [(302, "https://shop.postnl-pay.top/parcel"), (200, None)]
            response = client.post("/check", json={"message": "See https://BiT.Ly/parcel.", "reply_language": language})
            assert response.status_code == 200
            result = response.json()
            assert (result["score"], result["verdict"]) == (score, verdict)
            evidence = {item["check"]: item["detail"] for item in result["evidence"]}
            assert evidence["link_destination"] == destination
            assert evidence["domain_age"] == age
            assert clear in evidence["safe_browsing_clear"]
    assert flagged in evidence["flagged_url"]
    assert resolve.await_count == 4
    bootstrap.assert_awaited_once()
    assert registry.await_args.args[0] == "https://rdap.example/domain/postnl-pay.top"
    assert safe_browsing.await_args.kwargs["headers"] == {"X-Goog-Api-Key": "fake-key"}
    assert safe_browsing.await_args.kwargs["json"]["threatInfo"]["threatEntries"] == [
        {"url": "https://bit.ly/parcel"}, {"url": "https://shop.postnl-pay.top/parcel"},
    ]


@pytest.mark.parametrize("target", [
    "https://public.example/path?token=private",
    "https://someone:password@public.example/",
    "https://public.example:8080/action",
    "https://public.example/path#private",
])
def test_ineligible_targets_are_skipped_without_network(monkeypatch, target):
    resolve = AsyncMock(side_effect=AssertionError("Unexpected DNS request"))
    monkeypatch.setattr(links, "public_address", resolve)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda _: pytest.fail("Unexpected HTTP"))) as client:
            evidence = await links.LinkInspector(client, "fake-key").inspect(target)
            assert evidence == []

    asyncio.run(run())
    resolve.assert_not_awaited()


def test_bank_of_tanzania_bare_link_uses_https_and_tz_registry(monkeypatch):
    resolve = AsyncMock(return_value=PUBLIC_IP)
    monkeypatch.setattr(links, "public_address", resolve)

    async def run():
        async with httpx.AsyncClient() as client:
            inspector = links.LinkInspector(client)
            head = AsyncMock(return_value=(404, None))  # The homepage sends no redirect in response to HEAD.
            monkeypatch.setattr(inspector, "head", head)
            monkeypatch.setattr(inspector, "rdap_registries", AsyncMock(return_value={
                "tz": "https://rdap.tznic.or.tz/",
            }))
            record = AsyncMock(return_value={
                "events": [{"eventAction": "registration", "eventDate": "2009-07-24T09:51:49+02:00"}],
            })
            monkeypatch.setattr(inspector, "registry_record", record)
            findings = await inspector.inspect("See www.bot.go.tz.")
            assert {item.check for item, _ in findings} == {"link_destination", "domain_age"}
            assert all(weight == 0 for _, weight in findings)
            assert any(item.detail == "Link goes to www.bot.go.tz." for item, _ in findings)
            assert any("bot.go.tz was registered over " in item.detail for item, _ in findings)
            resolve.assert_awaited_once_with("www.bot.go.tz", 443)
            head.assert_awaited_once_with(httpx.URL("https://www.bot.go.tz"), PUBLIC_IP)
            record.assert_awaited_once_with("https://rdap.tznic.or.tz/domain/bot.go.tz")

    asyncio.run(run())


def test_network_failures_are_logged_without_link_details_and_omitted(monkeypatch, caplog):
    caplog.set_level("INFO", logger=links.__name__)
    monkeypatch.setattr(links, "public_address", AsyncMock(return_value=PUBLIC_IP))

    async def run():
        async with httpx.AsyncClient() as client:
            inspector = links.LinkInspector(client, "fake-key")
            monkeypatch.setattr(inspector, "head", AsyncMock(side_effect=TimeoutError("private path")))
            monkeypatch.setattr(inspector, "rdap_registries", AsyncMock(side_effect=httpx.ConnectError("private URL")))
            monkeypatch.setattr(client, "post", AsyncMock(side_effect=httpx.ReadTimeout("fake-key")))
            assert await inspector.inspect("See http://www.bot.go.tz/private-path.") == []

    asyncio.run(run())
    assert {record.getMessage() for record in caplog.records} == {
        "Link destination check unavailable (TimeoutError).",
        "Domain age check unavailable (ConnectError).",
        "Safe Browsing check unavailable (ReadTimeout).",
    }


def test_head_pins_validated_address_and_blocks_private_redirect(monkeypatch):
    async def resolve(host, _port):
        if host == "private.example":
            raise ValueError("Address is not public")
        return PUBLIC_IP

    requests = []

    @asynccontextmanager
    async def stream(_pool, method, url, **kwargs):
        requests.append((method, url, kwargs))
        yield SimpleNamespace(status=302, headers=[(b"Location", b"https://private.example/internal")])

    monkeypatch.setattr(links, "public_address", resolve)
    monkeypatch.setattr(httpcore.AsyncConnectionPool, "stream", stream)

    async def run():
        async with httpx.AsyncClient() as client:
            visited, complete = await links.LinkInspector(client).trace(httpx.URL("https://public.example/start"))
            assert not complete
            assert visited == [httpx.URL("https://public.example/start")]

    asyncio.run(run())
    assert requests == [("HEAD", f"https://{PUBLIC_IP}/start", {
        "headers": {"Host": "public.example"}, "extensions": {"sni_hostname": "public.example"},
    })]


@pytest.mark.parametrize("blocked_address", ["127.0.0.1", "2002:7f00:1::", "64:ff9b::7f00:1"])
def test_dns_rejects_unsafe_answers_even_alongside_public_addresses(monkeypatch, blocked_address):
    async def run():
        lookup = AsyncMock(return_value=[
            (0, 0, 0, "", (PUBLIC_IP, 443)),
            (0, 0, 0, "", (blocked_address, 443)),
        ])
        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", lookup)
        with pytest.raises(ValueError, match="Address is not public"):
            await links.public_address("public.example", 443)

    asyncio.run(run())


def test_trace_stops_after_five_redirects_and_times_out(monkeypatch):
    async def run():
        async with httpx.AsyncClient() as client:
            inspector = links.LinkInspector(client)
            monkeypatch.setattr(links, "public_address", AsyncMock(return_value=PUBLIC_IP))
            head = AsyncMock(side_effect=[(302, f"/{n}") for n in range(1, 7)])
            monkeypatch.setattr(inspector, "head", head)
            visited, complete = await inspector.trace(httpx.URL("https://public.example/0"))
            assert len(visited) == head.await_count == 6
            assert not complete

            async def slow_head(*_args):
                await asyncio.sleep(10)

            monkeypatch.setattr(links, "TIMEOUT", 0.01)
            monkeypatch.setattr(inspector, "head", slow_head)
            assert (await inspector.trace(httpx.URL("https://public.example/0")))[1] is False

    asyncio.run(run())


def test_rdap_request_is_pinned_and_reads_only_registry_json(monkeypatch):
    async def chunks():
        yield json.dumps({"events": []}).encode()

    @asynccontextmanager
    async def stream(_pool, method, url, **kwargs):
        assert method == "GET"
        assert url == f"https://{PUBLIC_IP}/domain/example.com"
        assert kwargs["headers"]["Host"] == "registry.example"
        yield SimpleNamespace(status=200, aiter_stream=chunks)

    monkeypatch.setattr(links, "public_address", AsyncMock(return_value=PUBLIC_IP))
    monkeypatch.setattr(httpcore.AsyncConnectionPool, "stream", stream)

    async def run():
        async with httpx.AsyncClient() as client:
            record = await links.LinkInspector(client).registry_record("https://registry.example/domain/example.com")
            assert record == {"events": []}

    asyncio.run(run())


def test_official_indian_domain_age_is_informational_but_reputation_still_counts(monkeypatch):
    address = "https://indiapost.gov.in/"
    monkeypatch.setattr(links, "public_address", AsyncMock(return_value=PUBLIC_IP))
    monkeypatch.setattr(links.LinkInspector, "head", AsyncMock(return_value=(200, None)))
    monkeypatch.setattr(links.LinkInspector, "domain_age", AsyncMock(return_value=3))
    monkeypatch.setattr(links.LinkInspector, "flagged", AsyncMock(side_effect=[set(), {address}]))
    monkeypatch.setattr(api, "configured_link_inspector", lambda client: links.LinkInspector(client, "fake-key"))
    monkeypatch.setattr(api, "configured_assessor", lambda: Assessor(None))

    with TestClient(api.app) as client:
        for verdict in ("likely_safe", "likely_scam"):
            result = client.post("/check", json={"message": "Track your parcel at indiapost.gov.in/"}).json()
            assert result["verdict"] == verdict
            assert "domain_age" in {item["check"] for item in result["evidence"]}
