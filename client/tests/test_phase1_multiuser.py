import unittest
from unittest.mock import patch

from client import relay_invites, relay_keys


class MemoryBackend:
    def __init__(self):
        self.data = {}

    def set_password(self, service, username, password):
        self.data[(service, username)] = password

    def get_password(self, service, username):
        return self.data.get((service, username))

    def delete_password(self, service, username):
        self.data.pop((service, username), None)


class Phase1MultiuserTests(unittest.TestCase):
    def test_channel_key_store_preserves_previous_epochs(self):
        store = relay_keys.ChannelKeyStore("https://relay.example", backend=MemoryBackend())
        k1 = b"\x01" * 32
        k2 = b"\x02" * 32
        store.save("ch-1", k1, "key-1")
        store.save("ch-1", k2, "key-2")
        self.assertEqual(store.load("ch-1"), k2)
        self.assertEqual(store.active_key_id("ch-1"), "key-2")
        self.assertEqual(store.load("ch-1", "key-1"), k1)
        self.assertEqual(store.load("ch-1", "key-2"), k2)

    def test_format_fingerprint_groups_by_four(self):
        fp = "a" * 64
        formatted = relay_keys.format_fingerprint(fp)
        self.assertEqual(len(formatted.split("-")), 16)
        self.assertTrue(all(len(part) == 4 for part in formatted.split("-")))

    def test_invite_revoke_calls_server(self):
        with patch.object(relay_invites, "_proof", return_value={"revoked": True, "invite_id": "inv-1"}) as proof:
            res = relay_invites.revoke("https://relay.example", "inv-1")
        self.assertTrue(res["revoked"])
        proof.assert_called_once_with("https://relay.example", "/v1/invites/revoke", {"invite_id": "inv-1"})


if __name__ == "__main__":
    unittest.main()
