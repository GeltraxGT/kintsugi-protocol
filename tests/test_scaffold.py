import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent


class ScaffoldTest(unittest.TestCase):
    def test_contract_exists(self):
        self.assertTrue((ROOT / "CONTRACT.md").exists())

    def test_license_mit(self):
        self.assertIn("MIT", (ROOT / "LICENSE").read_text())


if __name__ == "__main__":
    unittest.main()
