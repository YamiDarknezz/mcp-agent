import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from client import relay_announcements, relay_mcp, relay_messages, relay_validation, relayctl
from client.relay_identity import IdentityError
from client.relay_inbox import Inbox
from client.relay_outbox import Outbox


class Phase0ClientRegressionTests(unittest.TestCase):
    def test_pair_join_and_join_dispatch_to_register(self):
        for cmd in ("pair-join", "join"):
            with patch.object(sys, "argv", ["relayctl", "--server", "https://relay.example", cmd, "--label", "L2"]), \
                 patch.object(relayctl, "DeviceVault"), \
                 patch.object(relayctl, "_register", return_value=0) as register:
                self.assertEqual(relayctl.main(), 0)
            register.assert_called_once()

    def test_validation_rejects_bool_as_int(self):
        self.assertIsNotNone(relay_validation.limit_error("t", True))
        self.assertIsNotNone(relay_validation.page_error("t", False, 10))
        self.assertIsNotNone(relay_validation.page_error("t", 0, True))

    def test_outbox_409_does_not_block_other_channels(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "outbox.sqlite3"
            outbox = Outbox("https://relay.example", "dev-1", path=db)
            op_bad = str(uuid4())
            op_good = str(uuid4())
            outbox.add({"operation_id": op_bad, "channel_id": "ch-bad", "nonce": "n1", "ciphertext": "c1", "expected_seq": 1})
            outbox.add({"operation_id": op_good, "channel_id": "ch-good", "nonce": "n2", "ciphertext": "c2", "expected_seq": 1})

            class FakeVault:
                device_id = "dev-1"

            def fake_call(_origin, _path, payload):
                if payload["channel_id"] == "ch-bad":
                    raise IdentityError("conflict", status=409)
                return {"operation_id": payload["operation_id"], "seq": 1}

            with patch.object(relay_messages, "DeviceVault") as vault_cls, \
                 patch.object(relay_messages, "Outbox", return_value=outbox), \
                 patch.object(relay_messages, "_call", side_effect=fake_call):
                vault_cls.return_value.load.return_value = FakeVault()
                result = relay_messages.retry_pending("https://relay.example")

            self.assertEqual(len(result["sent"]), 1)
            self.assertEqual(result["sent"][0]["operation_id"], op_good)
            self.assertTrue(result["pending"])
            self.assertEqual(len(result["failed"]), 1)
            self.assertEqual(result["failed"][0]["operation_id"], op_bad)

    def test_alerts_decrypts_server_seq_bound_messages(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "inbox.sqlite3"
            inbox = Inbox("https://relay.example", "dev-1", path=db)
            op_id = str(uuid4())
            inbox.append("ch-1", 0, [{
                "seq": 1, "operation_id": op_id, "device_id": "dev-2",
                "nonce": "n", "ciphertext": "c", "created_at": "2026-01-01T00:00:00Z",
            }])

            class FakeVault:
                device_id = "dev-1"

            seen_seqs = []

            def fake_decrypt(_origin, _ch, seq, _n, _c):
                seen_seqs.append(seq)
                return relay_messages.relay_message_format.encode("hola", ["11111111-1111-4111-8111-111111111111"])

            with patch.object(relay_messages, "DeviceVault") as vault_cls, \
                 patch.object(relay_messages, "Inbox", return_value=inbox), \
                 patch.object(relay_messages, "identify", return_value={"account_id": "11111111-1111-4111-8111-111111111111"}), \
                 patch.object(relay_messages, "list_subscriptions", return_value={"items": [{"channel_id": "ch-1", "mode": "mentions"}], "next_cursor": None}), \
                 patch.object(relay_messages.relay_keys, "decrypt", side_effect=fake_decrypt):
                vault_cls.return_value.load.return_value = FakeVault()
                result = relay_messages.alerts("https://relay.example", "ch-1")

            self.assertEqual(seen_seqs[0], 1)
            self.assertEqual(len(result["alerts"]), 1)

    def test_invite_status_and_unregistered_status_do_not_crash(self):
        mcp = relay_mcp.create_server("https://relay.example")
        tools = {tool.name: tool.fn for tool in mcp._tool_manager.list_tools()}

        res_bad = asyncio.run(tools["invite_status"](""))
        self.assertIn("error", res_bad)

        with patch.object(relay_mcp, "_probe", return_value=True), \
             patch.object(relay_mcp, "_enrollment", return_value=("unregistered", False)):
            res_status = asyncio.run(tools["status"]())
        self.assertEqual(res_status["enrollment"], "unregistered")
        self.assertEqual(res_status["channels"], [])

    def test_announcements_next_after_and_non_announcement_first(self):
        class FakeVault:
            device_id = "dev-1"

        with patch.object(relay_announcements, "DeviceVault") as vault_cls, \
             patch.object(relay_announcements, "main_channel", return_value="ch-main"), \
             patch.object(relay_announcements.relay_messages, "read_inbox", return_value={
                 "cursor": 50,
                 "messages": [
                     {"seq": 1, "operation_id": "op1", "device_id": "d1", "content": "normal text"},
                 ],
             }):
            vault_cls.return_value.load.return_value = FakeVault()
            res = relay_announcements.list_announcements("https://relay.example", after=0, limit=10)
        self.assertEqual(res["announcements"], [])
        self.assertEqual(res["next_after"], 1)
        self.assertEqual(res["cursor"], 50)


if __name__ == "__main__":
    unittest.main()
