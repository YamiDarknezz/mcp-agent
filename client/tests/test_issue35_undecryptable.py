import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from client import relay_message_format, relay_messages
from client.relay_identity import IdentityError
from client.relay_inbox import Inbox


class FakeVault:
    device_id = "dev-local"


class Issue35UndecryptableMessagesTests(unittest.TestCase):
    def _mixed_rows(self, account_id: str):
        return [
            {
                "seq": 1,
                "operation_id": str(uuid4()),
                "device_id": "dev-other",
                "nonce": "old-nonce",
                "ciphertext": "old-cipher",
                "created_at": "2026-01-01T00:00:00Z",
            },
            {
                "seq": 2,
                "operation_id": str(uuid4()),
                "device_id": "dev-other",
                "nonce": "ok-nonce",
                "ciphertext": "ok-cipher",
                "created_at": "2026-01-01T00:01:00Z",
            },
        ]

    def _fake_decrypt(self, account_id: str):
        def inner(_origin, _channel, item):
            if item["seq"] == 1:
                raise IdentityError("Mensaje inválido o reordenado por el servidor.")
            return relay_message_format.encode("hola vigente", [account_id])
        return inner

    def test_read_marks_undecryptable_and_returns_valid_messages(self):
        account_id = "11111111-1111-4111-8111-111111111111"
        rows = self._mixed_rows(account_id)
        with patch.object(relay_messages, "_call", return_value={"messages": rows}), \
             patch.object(relay_messages, "_decrypt_item", side_effect=self._fake_decrypt(account_id)):
            result = relay_messages.read("https://relay.example", "ch-1")
        self.assertIn("warning", result)
        self.assertTrue(result["messages"][0]["undecryptable"])
        self.assertIsNone(result["messages"][0]["content"])
        self.assertEqual(result["messages"][0]["mentions"], [])
        self.assertNotIn("ciphertext", result["messages"][0])
        self.assertEqual(result["messages"][1]["content"], "hola vigente")

    def test_read_inbox_marks_undecryptable_and_preserves_valid(self):
        account_id = "11111111-1111-4111-8111-111111111111"
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Inbox("https://relay.example", "dev-local", path=Path(tmp) / "inbox.sqlite3")
            inbox.append("ch-1", 0, self._mixed_rows(account_id))
            with patch.object(relay_messages, "DeviceVault") as vault_cls, \
                 patch.object(relay_messages, "Inbox", return_value=inbox), \
                 patch.object(relay_messages, "_decrypt_item", side_effect=self._fake_decrypt(account_id)):
                vault_cls.return_value.load.return_value = FakeVault()
                result = relay_messages.read_inbox("https://relay.example", "ch-1")
        self.assertIn("warning", result)
        self.assertTrue(result["messages"][0]["undecryptable"])
        self.assertIsNone(result["messages"][0]["content"])
        self.assertEqual(result["messages"][1]["content"], "hola vigente")

    def test_alerts_skips_undecryptable_and_advances_next_after(self):
        account_id = "11111111-1111-4111-8111-111111111111"
        with tempfile.TemporaryDirectory() as tmp:
            inbox = Inbox("https://relay.example", "dev-local", path=Path(tmp) / "inbox.sqlite3")
            inbox.append("ch-1", 0, self._mixed_rows(account_id))
            with patch.object(relay_messages, "DeviceVault") as vault_cls, \
                 patch.object(relay_messages, "Inbox", return_value=inbox), \
                 patch.object(relay_messages, "identify", return_value={"account_id": account_id}), \
                 patch.object(
                     relay_messages, "list_subscriptions",
                     return_value={"items": [{"channel_id": "ch-1", "mode": "mentions"}], "next_cursor": None},
                 ), \
                 patch.object(relay_messages, "_decrypt_item", side_effect=self._fake_decrypt(account_id)):
                vault_cls.return_value.load.return_value = FakeVault()
                result = relay_messages.alerts("https://relay.example", "ch-1")
        self.assertEqual(result["next_after"], 2)
        self.assertEqual(result["skipped_undecryptable"], 1)
        self.assertIn("warning", result)
        self.assertEqual(len(result["alerts"]), 1)
        self.assertEqual(result["alerts"][0]["seq"], 2)


if __name__ == "__main__":
    unittest.main()
