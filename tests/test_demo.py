import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WEB = ROOT / "web"


class DemoTest(unittest.TestCase):
    def setUp(self):
        self.html = (WEB / "index.html").read_text(encoding="utf-8")

    def test_files_exist(self):
        self.assertTrue((WEB / "index.html").is_file())

    def test_no_external_resources(self):
        # No external http/https resources (src/href/url/import).
        self.assertIsNone(re.search(r'(?:src|href)\s*=\s*["\']https?://', self.html))
        self.assertIsNone(re.search(r'url\(\s*["\']?https?://', self.html))
        self.assertNotIn("@import", self.html)
        # example.invalid fixture addresses are data, not resources.
        for url in re.findall(r"https?://[^\s\"'<>]+", self.html):
            self.fail(f"external URL in demo: {url}")

    def test_simulation_label_present(self):
        self.assertIn("in-browser simulation", self.html)
        self.assertIn("not byte-identical", self.html)

    def test_required_features_present(self):
        for needle in (
            "silent",
            "kintsugi",
            "corruptions",
            "seams laid",
            "provenance coverage",
            "false-clean",
            "prefers-reduced-motion",
            "Loading",
            "<svg",
        ):
            self.assertIn(needle, self.html, needle)

    def test_no_emoji_icons(self):
        self.assertIsNone(
            re.search(
                "[\U0001F300-\U0001FAFF\u2600-\u27BF]",
                self.html,
            )
        )


if __name__ == "__main__":
    unittest.main()
