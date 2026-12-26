import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from client import relay_files, relay_onboarding, relay_secrets


class Phase4And3Tests(unittest.TestCase):
    def test_parse_and_format_env_roundtrip(self):
        raw = "# comment\nexport DB_URL=postgres://u:p@h/db\nAPI_KEY=secret123\n"
        parsed = relay_secrets.parse_env(raw)
        self.assertEqual(parsed, {"DB_URL": "postgres://u:p@h/db", "API_KEY": "secret123"})
        self.assertEqual(relay_secrets.format_env_example(list(parsed)), "DB_URL=\nAPI_KEY=\n")

    def test_safe_filename_prevents_path_traversal(self):
        self.assertEqual(relay_files._safe_filename("../../etc/passwd"), "passwd")
        self.assertEqual(relay_files._safe_filename("..\\..\\evil.env"), "evil.env")

    def test_mcp_config_generates_opencode_and_generic_snippets(self):
        oc = relay_onboarding.mcp_config("https://relay.example", "opencode", write=False)
        self.assertIn("mcp", oc["config"])
        self.assertIn("relay", oc["config"]["mcp"])
        gen = relay_onboarding.mcp_config("https://relay.example", "generic", write=False)
        self.assertIn("mcpServers", gen["config"])

    def test_mcp_config_merges_existing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "mcp.json"
            cfg_path.write_text('{"mcpServers": {"other": {"command": "x"}}}\n', encoding="utf-8")
            with patch.object(relay_onboarding, "_client_config_path", return_value=cfg_path):
                res = relay_onboarding.mcp_config("https://relay.example", "cursor", write=True)
            self.assertTrue(res["written"])
            text = cfg_path.read_text(encoding="utf-8")
            self.assertIn('"other"', text)
            self.assertIn('"relay"', text)


if __name__ == "__main__":
    unittest.main()
