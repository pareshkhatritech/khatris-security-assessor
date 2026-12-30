"""Browser-level logout test for the authorized Enterprise-PenTest app."""
import os
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright


BASE_URL = os.environ.get(
    "ASSESSOR_TEST_URL",
    "http://3.142.222.99:5173",
).rstrip("/")


def test_logout_clears_token_and_redirects_to_login():
    parsed = urlparse(BASE_URL)
    assert parsed.scheme in ("http", "https") and parsed.netloc

    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path="/usr/bin/chromium",
            headless=True,
            args=["--no-sandbox"],
        )
        try:
            context = browser.new_context()
            page = context.new_page()
            page.goto(BASE_URL + "/", wait_until="domcontentloaded", timeout=30000)

            # Use a synthetic, unsigned JWT-shaped value only to expose the
            # frontend's logged-in UI. This is not a real account token.
            synthetic_payload = (
                '{"id":"browser-test","username":"Browser Test",'
                '"email":"browser-test@example.invalid","role":"user"}'
            )
            import base64
            payload = base64.urlsafe_b64encode(
                synthetic_payload.encode()
            ).decode().rstrip("=")
            synthetic_token = "test." + payload + ".synthetic"

            page.evaluate(
                "(token) => localStorage.setItem('token', token)",
                synthetic_token,
            )
            page.reload(wait_until="domcontentloaded", timeout=30000)

            logout = page.get_by_role("button", name="Logout")
            assert logout.is_visible(), "Logout button not visible for synthetic test session"

            logout.click()
            page.wait_for_url("**/login", timeout=10000)

            token_after_logout = page.evaluate(
                "() => localStorage.getItem('token')"
            )
            assert token_after_logout is None, "Token remains in localStorage after logout"
            assert urlparse(page.url).path.rstrip("/").endswith("/login")

            print("PASS: logout button clicked")
            print("PASS: browser redirected to /login")
            print("PASS: localStorage token removed")
        finally:
            browser.close()
