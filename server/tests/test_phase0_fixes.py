import base64
import unittest
from unittest.mock import AsyncMock, patch
from uuid import uuid4

from server import invitations
from server.identity import Denied


class Phase0ServerRegressionTests(unittest.IsolatedAsyncioTestCase):
    def test_decode_public_key_returns_32_bytes(self):
        raw = b"\x01" * 32
        encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        self.assertEqual(invitations._decode_public_key(encoded), raw)
        with self.assertRaises(Denied):
            invitations._decode_public_key("bad")

    async def test_revoke_matches_uuid_and_str_user_id(self):
        owner = uuid4()
        invite_id = uuid4()
        entry = {"id": invite_id, "channel_id": uuid4(), "issuer_user_id": owner}
        with patch.object(invitations, "_one", new=AsyncMock(return_value=entry)), \
             patch.object(invitations.workspace, "_scope", new=AsyncMock(return_value=({"kind": "work"}, None))), \
             patch.object(invitations, "_run", new=AsyncMock()):
            res = await invitations.revoke(None, str(owner), invite_id)
        self.assertTrue(res["revoked"])
        self.assertEqual(res["invite_id"], str(invite_id))


if __name__ == "__main__":
    unittest.main()
