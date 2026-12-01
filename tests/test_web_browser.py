import os
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

WEB = Path(__file__).resolve().parents[1] / "web"
ASSETS = {
    "/": "index.html",
    "/static/style.css": "style.css",
    "/static/check.js": "check.js",
}
URL = "http://second-look.test/"
BOT = "https://t.me/Secondlook_scamcheck_bot"


@pytest.fixture(scope="module")
def web_browser():
    # Optional test-only tooling. The site and default CI use no browser libraries.
    api = pytest.importorskip("playwright.sync_api")
    with api.sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=os.getenv("SECOND_LOOK_BROWSER_CHANNEL"))
        yield SimpleNamespace(browser=browser, expect=api.expect)
        browser.close()


@pytest.fixture
def open_page(web_browser):
    pages = []

    def open(**options):
        page = web_browser.browser.new_page(**options)
        pages.append(page)

        def serve(route):
            url = urlsplit(route.request.url)
            asset = ASSETS.get(url.path)
            if url.netloc == "second-look.test" and asset:
                route.fulfill(path=WEB / asset)
            else:
                route.abort()

        page.route("**/*", serve)
        page.goto(URL)
        return page, web_browser.expect

    yield open
    for page in pages:
        page.close()


def result(verdict, *, tactics=(), evidence=()):
    return {
        "verdict": verdict,
        "analysis_source": "llm",
        "llm_status": "used",
        "tactics": list(tactics),
        "evidence": list(evidence),
        "next_steps": ["Check with a contact you trust."],
        "aftermath": ["If you sent money, call your bank."],
    }


def test_keyboard_check_announces_wait_and_renders_exact_phrases(open_page):
    page, expect = open_page(viewport={"width": 390, "height": 844}, color_scheme="light")
    checks = []
    page.route("**/check", lambda route: checks.append(route))
    message = "<img src=x> Pay right now. Pay right now. Pay RIGHT NOW."
    page.keyboard.press("Tab")
    expect(page.get_by_role("button", name="Dark mode")).to_be_focused()
    page.keyboard.press("Tab")
    expect(page.get_by_label("Paste the message")).to_be_focused()
    page.keyboard.insert_text(message)
    page.keyboard.press("Tab")
    expect(page.get_by_label("Sender")).to_be_focused()
    page.keyboard.insert_text("Unknown")
    page.keyboard.press("Tab")
    expect(page.get_by_label("Or choose a screenshot")).to_be_focused()
    page.keyboard.press("Tab")
    expect(page.get_by_role("link", name="How your message is used")).to_be_focused()
    page.keyboard.press("Tab")
    button = page.get_by_role("button", name="Check message")
    expect(button).to_be_focused()
    page.keyboard.press("Enter")
    pending = page.get_by_role("button", name="Checking…")
    expect(pending).to_be_disabled()
    expect(pending).to_be_focused()
    expect(page.get_by_role("status")).to_contain_text("about 30 seconds to wake up")
    page.keyboard.press("Enter")
    page.locator("#message").fill("A different draft")
    assert len(checks) == 1
    assert checks[0].request.post_data_json == {"message": message, "sender": "Unknown"}
    checks[0].fulfill(json=result(
        "likely_scam",
        tactics=[
            {"name": "payment_request", "quote": "Pay right now", "why": "It asks for money."},
            {"name": "urgency", "quote": "right now", "why": "It uses <b>pressure</b>."},
            {"name": "urgency", "quote": "right NOW", "why": "This was never in the message."},
        ],
        evidence=[{"detail": "It asks for money."}, {"detail": "The sender is unfamiliar."}],
    ))

    expect(page.get_by_role("heading", name="Likely a scam")).to_be_focused()
    expect(page.locator("#verdict-icon")).to_have_text("×")
    expect(page.get_by_role("status")).to_be_empty()
    expect(button).to_be_enabled()
    expect(page.locator("#preview")).to_have_text(message)
    expect(page.locator("#preview img, #clues b")).to_have_count(0)
    expect(page.locator("#preview mark")).to_have_text(["Pay right now", "Pay right now"])
    expect(page.locator(".clue-tag")).to_have_text(["Asks for money", "Pressure to act quickly"])
    expect(page.locator("#clues li")).to_have_count(3)
    expect(page.locator("#clues li").nth(2)).to_have_text("The sender is unfamiliar.")
    expect(page.locator("#next-steps li")).to_have_count(1)
    expect(page.locator("#aftermath li")).to_be_visible()
    page.keyboard.press("Tab")
    expect(page.get_by_text("I already clicked or paid")).to_be_focused()
    page.keyboard.press("Space")
    expect(page.locator("#aftermath li")).to_be_hidden()
    assert page.evaluate("Object.keys(localStorage)") == []


@pytest.mark.parametrize(
    ("verdict", "label", "icon", "recovery_open"),
    [("likely_safe", "Likely safe", "✓", False), ("suspicious", "Suspicious", "!", True)],
)
def test_verdict_without_clues(open_page, verdict, label, icon, recovery_open):
    page, expect = open_page(viewport={"width": 320, "height": 700}, color_scheme="dark")
    data = result(verdict)
    data.update(analysis_source="rules_only", llm_status="rate_limited")
    page.route("**/check", lambda route: route.fulfill(json=data))
    page.get_by_label("Paste the message").fill("https://example.test/" + "a" * 250)
    page.get_by_role("button", name="Check message").click()
    expect(page.get_by_role("heading", name=label)).to_be_visible()
    expect(page.locator("#verdict-icon")).to_have_text(icon)
    expect(page.locator("#analysis-source")).to_contain_text("Checked with rules only")
    expect(page.locator("#explanations")).to_be_hidden()
    assert page.locator("#uncertain").is_visible() == (verdict == "suspicious")
    assert page.locator("#recovery").evaluate("panel => panel.open") == recovery_open
    assert page.evaluate("document.documentElement.scrollWidth === innerWidth")


@pytest.mark.parametrize(
    ("message", "sender", "field", "warning"),
    [
        ("  ", "", "message", "Paste a message to check."),
        ("😀" * 8001, "", "message", "Shorten the message to 8,000 characters or fewer."),
        ("Message", "x" * 257, "sender", "Shorten the sender to 256 characters or fewer."),
    ],
)
def test_invalid_input_points_to_the_field(open_page, message, sender, field, warning):
    page, expect = open_page()
    checks = []
    page.route("**/check", lambda route: checks.append(route))
    page.locator("#message").fill(message)
    page.locator("#sender").fill(sender)
    page.get_by_role("button", name="Check message").click()
    expect(page.locator("#" + field)).to_be_focused()
    expect(page.locator("#" + field)).to_have_attribute("aria-invalid", "true")
    expect(page.locator("#" + field + "-error")).to_have_text(warning)
    assert not checks
    page.locator("#" + field).fill("Fixed")
    expect(page.locator("#" + field + "-error")).to_be_empty()


def test_failure_keeps_message_and_allows_retry(open_page):
    page, expect = open_page()
    message = "Dinner is at six."
    page.get_by_label("Paste the message").fill(message)
    button = page.get_by_role("button", name="Check message")
    page.route("**/check", lambda route: route.fulfill(status=503), times=1)
    button.click()
    expect(page.get_by_role("status")).to_contain_text("Please try again.")
    expect(page.locator("#result")).to_be_hidden()
    expect(page.get_by_label("Paste the message")).to_have_value(message)
    expect(button).to_be_enabled()

    page.route("**/check", lambda route: route.fulfill(json=result("likely_safe")))
    button.click()
    expect(page.get_by_role("heading", name="Likely safe")).to_be_focused()


def test_theme_follows_system_until_overridden(open_page):
    page, expect = open_page(color_scheme="light")
    root = page.locator("html")
    expect(root).to_have_attribute("data-theme", "light")
    page.emulate_media(color_scheme="dark")
    expect(root).to_have_attribute("data-theme", "dark")
    page.get_by_role("button", name="Light mode").press("Space")
    expect(root).to_have_attribute("data-theme", "light")
    page.reload()
    expect(root).to_have_attribute("data-theme", "light")
    expect(page.get_by_role("link", name="Open the Second Look Telegram bot")).to_have_attribute("href", BOT)
    page.get_by_role("link", name="How your message is used").press("Enter")
    expect(page.get_by_role("heading", name="Privacy")).to_be_focused()


def luminance(color):
    channels = [int(color[start:start + 2], 16) / 255 for start in (1, 3, 5)]
    linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in channels]
    return sum(value * weight for value, weight in zip(linear, (0.2126, 0.7152, 0.0722)))


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_contrast_and_text_resize(open_page, theme):
    page, expect = open_page(viewport={"width": 640, "height": 800}, color_scheme=theme)
    expect(page.locator("body")).to_have_css("font-size", "18px")
    colors = page.locator("html").evaluate("""root => Object.fromEntries(
        Array.from(getComputedStyle(root)).filter(key => key.startsWith('--'))
            .map(key => [key.slice(2), getComputedStyle(root).getPropertyValue(key).trim()])
    )""")
    text_pairs = [
        ("text", "page"), ("text", "surface"), ("text", "field"), ("text", "guide"), ("text", "inset"),
        ("heading", "page"), ("heading", "guide"), ("heading", "surface"),
        ("muted", "page"), ("muted", "surface"), ("muted", "field"),
        ("link", "page"), ("link", "surface"),
        ("action-text", "action"), ("action-text", "action-hover"), ("mark-text", "mark"),
        ("scam-text", "scam-bg"), ("scam-text", "surface"),
        ("suspicious-text", "suspicious-bg"), ("safe-text", "safe-bg"),
    ]
    control_pairs = [
        ("control", "page"), ("control", "field"), ("control", "inset"), ("control", "surface"),
        ("focus", "page"), ("focus", "surface"), ("focus", "inset"), ("focus", "guide"),
        ("focus", "scam-bg"), ("focus", "suspicious-bg"), ("focus", "safe-bg"),
    ]
    for pairs, minimum in [(text_pairs, 4.5), (control_pairs, 3.0)]:
        for foreground, background in pairs:
            low, high = sorted((luminance(colors[foreground]), luminance(colors[background])))
            ratio = (high + 0.05) / (low + 0.05)
            assert ratio >= minimum, (theme, foreground, background, ratio)

    page.locator("html").evaluate("root => root.style.fontSize = '225%'")
    expect(page.locator("body")).to_have_css("font-size", "36px")
    assert page.evaluate("document.documentElement.scrollWidth === innerWidth")


def test_screenshot_upload_uses_extracted_text_in_redesigned_result(open_page):
    page, expect = open_page(viewport={"width": 320, "height": 700})
    message = "Pay right now."
    data = result("likely_scam", tactics=[
        {"name": "urgency", "quote": "right now", "why": "It pressures you to act quickly."},
    ])
    data["message"] = message
    page.route("**/check/screenshot", lambda route: route.fulfill(json=data))
    page.get_by_label("Or choose a screenshot").set_input_files({
        "name": "screenshot.png", "mimeType": "image/png", "buffer": b"mock screenshot",
    })
    with page.expect_request("**/check/screenshot") as upload:
        page.get_by_role("button", name="Check message").click()
    assert upload.value.post_data_buffer == b"mock screenshot"
    expect(page.get_by_role("heading", name="Likely a scam")).to_be_focused()
    expect(page.locator("#preview")).to_have_text(message)
    expect(page.locator("#preview mark")).to_have_text("right now")
    assert page.evaluate("document.documentElement.scrollWidth === innerWidth")
