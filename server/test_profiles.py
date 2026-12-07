import tempfile
import unittest
from pathlib import Path

from enigma.common.profile import AVATAR_BYTES, encode_avatar
from enigma.server.database import AppError, Database, now_iso
from enigma.server.service import SessionService


class ProfileTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Database(Path(directory.name) / "enigma.sqlite3")
        with self.db._connect() as conn:
            for user_id in (1, 2, 3):
                conn.execute(
                    "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)",
                    (user_id, f"user{user_id}", f"User{user_id}", f"user{user_id}@example.test",
                     "unused", now_iso()),
                )
            conn.execute("INSERT INTO chats VALUES (1, 1, 2, ?)", (now_iso(),))
        self.owner = self.session(1)
        self.contact = self.session(2)
        self.stranger = self.session(3)

    def session(self, user_id: int) -> SessionService:
        service = SessionService(self.db, lambda _: None)
        service.dispatch("resume_session", {"token": self.db.create_auth_token(user_id)})
        return service

    def test_profile_is_shared_and_name_can_fall_back(self) -> None:
        self.assertEqual(self.owner.dispatch("get_profile", {})["display_name"], "")
        self.assertEqual(self.db.list_chats(2)[0]["peer_display_name"], "User1")
        initial = self.db.sync_head(2)
        stranger_initial = self.db.sync_head(3)
        avatar = encode_avatar(bytes([128]) * AVATAR_BYTES)
        updated = self.owner.dispatch("update_profile", {"display_name": " Ирина ", "avatar": avatar})
        self.assertEqual(updated["public_id"], "user1")
        self.assertEqual(updated["username"], "User1")
        self.assertEqual(updated["display_name"], "Ирина")
        self.assertNotEqual(initial, self.db.sync_head(2))
        self.assertEqual(stranger_initial, self.db.sync_head(3))
        chat = self.db.list_chats(2)[0]
        self.assertEqual(chat["peer_display_name"], "Ирина")
        self.assertEqual(chat["peer_avatar_revision"], updated["avatar_revision"])

        peer_photo = self.contact.dispatch("get_chat_avatars", {"public_ids": ["user1"]})["avatars"][0]
        self.assertEqual(peer_photo["avatar"], avatar)
        self.assertEqual(self.stranger.dispatch("get_chat_avatars", {"public_ids": ["user1"]}), {"avatars": []})
        reopened = Database(self.db.path)
        self.assertEqual(reopened.get_profile(1), updated)

        source = self.db.send_message(1, 1, "Original")["id"]
        self.db.send_message(2, 1, "Reply", reply_to_id=source)
        first, second = self.db.get_messages(2, 1, None, 10)["messages"]
        self.assertEqual(first["sender_display_name"], "Ирина")
        self.assertEqual(second["reply_sender_display_name"], "Ирина")
        self.assertEqual(self.owner.dispatch("update_profile", {"display_name": ""})["avatar"], avatar)
        self.assertEqual(self.db.list_chats(2)[0]["peer_display_name"], "User1")
        self.owner.dispatch("update_profile", {"display_name": "", "avatar": None})
        self.assertEqual(self.db.list_chats(2)[0]["peer_avatar_revision"], "")
        self.assertEqual(self.contact.dispatch("get_chat_avatars", {"public_ids": ["user1"]}), {"avatars": []})

    def test_profile_requires_authentication_and_rejects_invalid_input(self) -> None:
        anonymous = SessionService(self.db, lambda _: None)
        with self.assertRaises(AppError):
            anonymous.dispatch("get_profile", {})
        for payload in (
            {"display_name": "Name", "public_id": "forged"},
            {"display_name": "two\nlines"},
            {"display_name": "x" * 49},
            {"display_name": "Name", "avatar": "invalid"},
        ):
            with self.subTest(payload=payload), self.assertRaises(AppError):
                self.owner.dispatch("update_profile", payload)
        with self.assertRaises(AppError):
            self.contact.dispatch("get_chat_avatars", {"public_ids": ["user1"] * 13})
        self.assertEqual(self.owner.dispatch("get_profile", {})["display_name"], "")
