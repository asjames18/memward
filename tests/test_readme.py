import re
import unittest
from pathlib import Path


class ReadmePrivacyTests(unittest.TestCase):
    def test_readme_omits_internal_session_identifiers(self):
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(
            encoding="utf-8"
        )
        self.assertIsNone(re.search(
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
            readme,
            re.IGNORECASE,
        ))
        self.assertNotIn("session id", readme.casefold())
