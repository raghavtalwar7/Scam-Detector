"""Record the README demo using the local app and a fixed parcel scam result."""

import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import Browser, Route, expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
MEDIA = ROOT / "docs" / "media"
VIEWPORT = {"width": 1280, "height": 800}
MAX_GIF_BYTES = 5_000_000
RESULT = {
    "verdict": "likely_scam",
    "score": 0.94,
    "analysis_source": "llm",
    "llm_status": "used",
    "tactics": [
        {
            "name": "payment_request",
            "quote": "Pay the fee",
            "why": "The message asks you to pay to receive a parcel.",
        },
        {
            "name": "urgency",
            "quote": "within 24 hours",
            "why": "The short deadline pressures you to act quickly.",
        },
        {
            "name": "suspicious_link",
            "quote": "https://postnl-redelivery.example/pay",
            "why": "The link uses a different domain from the delivery company.",
        },
    ],
    "evidence": [],
    "next_steps": [
        "Leave the link unopened and skip the payment.",
        "Check the delivery in the official PostNL app or on its website.",
        "Report the message as spam and delete it.",
    ],
    "aftermath": ["If you entered card details or paid, call your bank."],
}


@contextmanager
def local_app(work: Path) -> Iterator[str]:
    log_path = work / "uvicorn.log"
    env = {**os.environ, "PYTHON_DOTENV_DISABLED": "1", "GUARDIAN_DB_PATH": str(work / "guardians.sqlite3")}
    command = [sys.executable, "-m", "uvicorn", "app.api:app", "--host", "127.0.0.1", "--port", "0"]
    with log_path.open("wb") as log, subprocess.Popen(
        command, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT
    ) as server:
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and server.poll() is None:
                # Uvicorn reports the assigned port after it has started listening.
                started = re.search(
                    r"Uvicorn running on (http://127\.0\.0\.1:\d+)", log_path.read_text(encoding="utf-8")
                )
                if started:
                    yield started[1]
                    return
                time.sleep(0.05)
            raise RuntimeError(f"Local app did not start.\n{log_path.read_text(encoding='utf-8')}")
        finally:
            if server.poll() is None:
                server.terminate()


def record(browser: Browser, url: str, work: Path) -> Path:
    context = browser.new_context(
        viewport=VIEWPORT,
        record_video_size=VIEWPORT,
        record_video_dir=work,
        color_scheme="light",
        reduced_motion="no-preference",
        service_workers="block",
    )
    try:
        page = context.new_page()
        video = page.video
        assert video is not None
        submitted_messages: list[str] = []

        def intercept(route: Route) -> None:
            request = route.request
            if request.url == f"{url}/check" and request.method == "POST":
                submitted_messages.append(request.post_data_json["message"])
                route.fulfill(json=RESULT)
            elif request.method == "GET" and request.url.startswith(f"{url}/"):
                route.continue_()
            else:
                route.abort()

        context.route("**/*", intercept)
        page.goto(url)
        parcel = page.get_by_role("button", name="Parcel scam")
        parcel.hover()
        page.wait_for_timeout(650)
        parcel.click()
        expect(page.locator("#example-status")).to_have_text("Parcel scam example added.")
        page.wait_for_timeout(700)
        page.get_by_role("button", name="Check message").click()
        expect(page.get_by_role("heading", name="Likely a scam")).to_be_visible()
        assert len(submitted_messages) == 1
        assert all(tactic["quote"] in submitted_messages[0] for tactic in RESULT["tactics"])

        result = page.locator("#result")
        expect(result.locator("mark")).to_have_count(len(RESULT["tactics"]))
        result.evaluate(
            """card => Promise.all(card.getAnimations({subtree: true})
                .map(animation => animation.finished))"""
        )
        result.evaluate("card => card.scrollIntoView({block: 'start'})")
        page.wait_for_timeout(1450)
        result.screenshot(path=work / "result.png")

        advice = page.locator("#advice")
        advice.evaluate("el => el.scrollIntoView({block: 'center', behavior: 'smooth'})")
        expect(advice.get_by_text(RESULT["next_steps"][0])).to_be_in_viewport()
        page.wait_for_timeout(1450)
        screenshot_tab = page.get_by_role("tab", name="Screenshot", exact=True)
        screenshot_tab.evaluate("el => el.scrollIntoView({block: 'center', behavior: 'smooth'})")
        page.wait_for_timeout(650)
        screenshot_tab.click()
        expect(page.get_by_role("button", name="Choose a screenshot", exact=False)).to_be_in_viewport()
        page.wait_for_timeout(1250)
    finally:
        context.close()
    return video.path()


def main() -> None:
    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg is None:
        raise SystemExit("Install FFmpeg and add it to PATH. See docs/demo-recording.md.")
    with TemporaryDirectory(prefix="second-look-demo-") as directory:
        work = Path(directory)
        with (
            local_app(work) as url,
            sync_playwright() as playwright,
            playwright.chromium.launch() as browser,
        ):
            video = record(browser, url, work)

        gif = work / "demo.gif"
        subprocess.run(
            [
                ffmpeg, "-hide_banner", "-loglevel", "error", "-i", str(video),
                "-filter_complex",
                (
                    "fps=12,scale=1024:-2:flags=lanczos,split[frames][colors];"
                    "[colors]palettegen=max_colors=128[palette];"
                    "[frames][palette]paletteuse=dither=none:diff_mode=rectangle"
                ),
                "-loop", "0", str(gif),
            ],
            check=True,
        )
        gif_bytes = gif.stat().st_size
        if gif_bytes >= MAX_GIF_BYTES:
            raise SystemExit(f"Demo GIF is {gif_bytes:,} bytes. It must stay under 5 MB.")
        MEDIA.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(gif, MEDIA / "demo.gif")
        shutil.copyfile(work / "result.png", MEDIA / "result.png")
        print(f"Recorded docs/media/demo.gif ({gif_bytes:,} bytes) and docs/media/result.png")


if __name__ == "__main__":
    main()
