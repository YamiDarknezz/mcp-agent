import unittest
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from client import relay_crypto as crypto
from client import relay_keys
from client.relay_identity import IdentityError, LocalKey


def _new_local_key() -> LocalKey:
    return LocalKey(str(uuid4()), Ed25519PrivateKey.generate())


class MemoryBackend:
    def __init__(self):
        self.data = {}

    def set_password(self, service, username, password):
        self.data[(service, username)] = password

    def get_password(self, service, username):
        return self.data.get((service, username))

    def delete_password(self, service, username):
        self.data.pop((service, username), None)


def _device_entry(local_key: LocalKey, label: str, revoked_at=None) -> dict:
    pub = crypto.public_bytes(local_key.encryption_public())
    entry = {
        "id": local_key.device_id,
        "label": label,
        "authentication_key": crypto.b64(local_key.private.public_key().public_bytes_raw()),
        "encryption_key": crypto.b64(pub),
        "encryption_signature": crypto.b64(local_key.encryption_signature()),
        "fingerprint": crypto.fingerprint(pub),
    }
    if revoked_at:
        entry["revoked_at"] = revoked_at
    return entry


class Issue31And32Tests(unittest.TestCase):
    def setUp(self):
        self.origin = "https://relay.example"
        self.channel = str(uuid4())
        self.backend = MemoryBackend()
        self.store = relay_keys.ChannelKeyStore(self.origin, backend=self.backend)
        self.trust = relay_keys.TrustedDeviceStore(self.origin, backend=self.backend)

    def test_retired_key_is_read_only_and_bound_to_seq_cutoff(self):
        old_key_id = str(uuid4())
        new_key_id = str(uuid4())
        old_key = crypto.new_channel_key()
        new_key = crypto.new_channel_key()

        self.store.save(self.channel, old_key, old_key_id)
        old_nonce, old_ct = crypto.encrypt_message(old_key, self.channel, 5, b"historial")
        new_old_nonce, new_old_ct = crypto.encrypt_message(old_key, self.channel, 11, b"futuro invalido")

        self.store.retire(self.channel, old_key_id, retired_at_seq=10)
        self.store.save(self.channel, new_key, new_key_id)

        with patch.object(relay_keys, "ChannelKeyStore", return_value=self.store):
            # Old key cannot encrypt new messages.
            with self.assertRaises(IdentityError):
                relay_keys.encrypt(self.origin, self.channel, 11, b"bloqueado", key_id=old_key_id)

            # Active key encrypts new messages normally.
            enc = relay_keys.encrypt(self.origin, self.channel, 11, b"nuevo")
            self.assertEqual(
                relay_keys.decrypt(self.origin, self.channel, 11, enc["nonce"], enc["ciphertext"]),
                b"nuevo",
            )

            # Retired key still decrypts history (seq <= retired_at_seq).
            self.assertEqual(
                relay_keys.decrypt(self.origin, self.channel, 5, old_nonce, old_ct),
                b"historial",
            )

            # Retired key rejects messages after retirement cutoff (seq > retired_at_seq).
            with self.assertRaises(IdentityError):
                relay_keys.decrypt(
                    self.origin, self.channel, 11,
                    new_old_nonce, new_old_ct,
                    key_id=old_key_id,
                )
            with self.assertRaises(Exception):
                relay_keys.decrypt(
                    self.origin, self.channel, 11,
                    new_old_nonce, new_old_ct,
                )

    def test_rotate_excludes_revoked_and_is_idempotent(self):
        sender = _new_local_key()
        peer = _new_local_key()
        revoked = _new_local_key()
        peer_fp = crypto.device_fingerprint(
            peer.private.public_key().public_bytes_raw(),
            crypto.public_bytes(peer.encryption_public()),
        )
        self.trust.pin(
            peer.device_id,
            peer.private.public_key().public_bytes_raw(),
            crypto.public_bytes(peer.encryption_public()),
            peer_fp,
        )
        old_key_id = str(uuid4())
        self.store.save(self.channel, crypto.new_channel_key(), old_key_id)

        sent_bodies = []

        def fake_request(_origin, path, body):
            sent_bodies.append((path, body))
            return {
                "channel_id": self.channel,
                "key_id": body["key_id"],
                "replaced_key_id": body["replaces_key_id"],
                "recipients": len(body["envelopes"]),
            }

        catalog = {
            "devices": [
                _device_entry(sender, "sender"),
                _device_entry(peer, "peer"),
                _device_entry(revoked, "revoked", revoked_at="2026-12-01T00:00:00Z"),
            ]
        }

        with patch.object(relay_keys, "DeviceVault") as vault_cls, \
             patch.object(relay_keys, "ChannelKeyStore", return_value=self.store), \
             patch.object(relay_keys, "TrustedDeviceStore", return_value=self.trust), \
             patch.object(relay_keys, "list_channel_devices", return_value=catalog), \
             patch.object(relay_keys, "request_json", side_effect=fake_request):
            vault_cls.return_value.load.return_value = sender
            first = relay_keys.rotate_channel_key(
                self.origin, self.channel, replaces_key_id=old_key_id, retired_at_seq=4,
            )
            second = relay_keys.rotate_channel_key(
                self.origin, self.channel, replaces_key_id=old_key_id, retired_at_seq=4,
            )

        self.assertEqual(first["status"], "rotated")
        self.assertEqual(sorted(first["recipients"]), sorted([sender.device_id, peer.device_id]))
        self.assertNotIn(revoked.device_id, first["recipients"])
        self.assertTrue(self.store.is_read_only(self.channel, old_key_id))
        self.assertEqual(second["status"], "already_rotated")
        self.assertEqual(second["key_id"], first["key_id"])
        self.assertEqual(len(sent_bodies), 1)


if __name__ == "__main__":
    unittest.main()
