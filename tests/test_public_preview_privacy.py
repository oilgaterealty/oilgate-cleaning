"""Regression tests for static GitHub Pages preview privacy and safety wording."""
from pathlib import Path
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
PUBLIC_INDEX = REPO_ROOT / "public" / "index.html"


class PublicPreviewPrivacyTests(unittest.TestCase):
    def test_public_index_does_not_load_telemetry_or_ga4(self):
        html = PUBLIC_INDEX.read_text(encoding="utf-8")
        self.assertNotIn("oilgate-telemetry.js", html)
        self.assertNotIn("data-ga4", html)
        self.assertNotIn("googletagmanager.com", html)

    def test_public_index_preserves_preview_and_safety_notices(self):
        html = PUBLIC_INDEX.read_text(encoding="utf-8")
        expected_notices = [
            "LOCAL DESIGN PREVIEW",
            "Inquiries are not sent. Contact is not connected.",
            "This is a local design preview.",
            "Use sample details only. Nothing is sent or stored. Service area, availability, scope and pricing are not confirmed.",
            "Preview only &#183; No booking or submission",
            "This summary stays in this browser tab. It has not been sent.",
            "Local design preview &#183; Contact not connected",
        ]
        for notice in expected_notices:
            self.assertIn(notice, html)


if __name__ == "__main__":
    unittest.main()
