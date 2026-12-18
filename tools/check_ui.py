"""Optional end-to-end test. Requires Chromium, Python Playwright and the CLI on PATH."""

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright


def check(page, url, root):
    page.set_default_timeout(8000)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on(
        "request",
        lambda r: (
            errors.append("Off-origin request")
            if not r.url.startswith("http://127.0.0.1:8741/")
            else None
        ),
    )
    for _ in range(40):
        try:
            page.goto(url)
            break
        except Exception:
            time.sleep(0.1)

    def btn(name):
        return page.get_by_role("button", name=name, exact=True)

    btn("Data").click()
    page.get_by_text("Mean entropy").wait_for()
    before = page.locator(".forecast").inner_text()
    page.get_by_label("Secrets remediated").press("End")
    assert before != page.locator(".forecast").inner_text()
    btn("Zero-exposure proof").click()
    page.get_by_text("Ed25519 signature verified").wait_for()
    with page.expect_download() as d:
        btn("JSON").click()
    assert d.value.path().read_bytes() == (root / "dossier.json").read_bytes()
    page.keyboard.press("Escape")
    btn("Review findings").click()
    page.keyboard.press("j")
    page.keyboard.press("k")
    page.keyboard.press("a")
    page.get_by_text("1 of 74", exact=False).wait_for()
    page.get_by_label("asset", exact=True).select_option("Dataset")
    btn("Edit").click()
    page.get_by_label("Replacement strategy").select_option("tokenize_deterministic")
    page.get_by_role("checkbox").check()
    page.get_by_text("(8)", exact=False).first.wait_for()
    btn("Save replacement").click()
    page.get_by_text("9 of 74", exact=False).wait_for()
    page.locator("nav button").last.click()
    assert btn("Generate clean export & sign").is_disabled()
    page.get_by_role("checkbox").last.check()
    page.locator("textarea").fill("Reviewed during automated synthetic demo")
    btn("Generate clean export & sign").click()
    page.get_by_text("Release verified").wait_for()
    with page.expect_download() as d:
        btn("Signed attestation").click()
    assert d.value.suggested_filename == "SANITIZATION_ATTESTATION.json"
    for i in range(3):
        page.set_viewport_size({"width": 390, "height": 844})
        page.locator("nav button").nth(i).click()
        assert page.evaluate("document.documentElement.scrollWidth") <= 390
    assert not errors, errors


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        subprocess.run(["piedmont-scrub", "demo", "--workdir", tmp], check=True)
        server = subprocess.Popen(
            [
                "piedmont-scrub",
                "review",
                "--db",
                str(root / ".piedmont/state.duckdb"),
                "--sign-key",
                str(root / "demo.pem"),
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            url = server.stdout.readline().strip()
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(executable_path=shutil.which("chromium"))
                check(browser.new_page(viewport={"width": 1440, "height": 1080}), url, root)
                browser.close()
            subprocess.run(
                [
                    "piedmont-scrub",
                    "verify",
                    str(next(root.glob("clean-*/SANITIZATION_ATTESTATION.json"))),
                    "--pubkey",
                    str(root / "demo.pub"),
                ],
                check=True,
            )
        finally:
            server.terminate()
            server.wait(timeout=10)


if __name__ == "__main__":
    main()
