"""Reply and deletion checks against an isolated server database."""

import tempfile
import unittest
from pathlib import Path

from enigma.server.database import AppError, Database, now_iso
from enigma.server.service import SessionService


class MessageActionsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.database = Database(Path(self.temp.name) / "enigma.sqlite3")
        with self.database._connect() as conn:
            for user_id in (1, 2, 3):
                conn.execute(
                    """INSERT INTO users(id, public_id, username, email, password_hash, created_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (user_id, f"user{user_id}", f"User{user_id}",
                     f"user{user_id}@example.test", "unused", now_iso()),
                )
            conn.execute(
                "INSERT INTO chats(id, user_low, user_high, created_at) VALUES (1, 1, 2, ?)",
                (now_iso(),),
            )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_reply_hide_and_permanent_delete(self) -> None:
        original = self.database.send_message(1, 1, "Original message")["id"]
        self.database = Database(self.database.path)
        self.assertEqual(self.database.get_messages(2, 1, None, 10)["messages"][0]["body"], "Original message")
        reply = self.database.send_message(2, 1, "I understand", original)["id"]
        page = self.database.get_messages(1, 1, None, 10)["messages"]
        self.assertEqual(page[-1]["reply_to_id"], original)
        self.assertEqual(page[-1]["reply_body"], "Original message")
        self.assertEqual(page[-1]["reply_sender_username"], "User1")
        with self.assertRaises(AppError):
            self.database.send_message(3, 1, "No access", original)
        with self.assertRaises(AppError):
            self.database.delete_message(1, "chat", 1, reply, True)
        self.database.delete_message(1, "chat", 1, original, False)
        self.assertEqual([m["id"] for m in self.database.get_messages(1, 1, None, 10)["messages"]], [reply])
        self.assertEqual(self.database.get_messages(1, 1, None, 10)["messages"][0]["reply_body"], None)
        self.assertEqual(len(self.database.get_messages(2, 1, None, 10)["messages"]), 2)
        self.assertEqual(self.database.search_messages(1, "chat", 1, "Original", None, 10)["matches"], [])
        with self.assertRaises(AppError):
            self.database.send_message(1, 1, "Hidden reply", original)
        self.database.delete_message(1, "chat", 1, original, True)
        self.assertEqual([m["id"] for m in self.database.get_messages(2, 1, None, 10)["messages"]], [reply])
        self.assertIsNone(self.database.get_messages(2, 1, None, 10)["messages"][0]["reply_body"])

    def test_group_and_request_reply(self) -> None:
        group_id = self.database.create_group(1, "Group", ["user2"], "First")["group_id"]
        first = self.database.get_group_request_messages(2, group_id, None, 10)["messages"][0]["id"]
        secret = self.database.send_group_message(1, group_id, "Private group reply", first)["id"]
        second = self.database.send_group_message(1, group_id, "An explicit note", invitation=True)["id"]
        pending = self.database.get_group_request_messages(2, group_id, None, 10)["messages"]
        self.assertEqual([msg["id"] for msg in pending], [first, second])
        self.assertEqual(self.database.search_messages(2, "group_request", group_id, "Private", None, 10)["matches"], [])
        with self.assertRaises(AppError):
            self.database.delete_message(2, "group_request", group_id, secret, False)
        self.database.delete_message(2, "group_request", group_id, first, False)
        self.assertEqual([m["id"] for m in self.database.get_group_request_messages(2, group_id, None, 10)["messages"]], [second])
        invite = self.database.list_group_requests(2)[0]
        self.database.respond_group_invite(2, invite["id"], True)
        history = self.database.get_group_messages(2, group_id, None, 10)["messages"]
        self.assertEqual(history[0]["id"], secret)
        request_id = self.database.create_chat(1, "user3", "Intro")["request_id"]
        intro = self.database.get_chat_request_messages(1, request_id, None, 10)["messages"][0]["id"]
        followup = self.database.send_chat_request_message(1, request_id, "Followup", intro)["id"]
        self.assertEqual(self.database.get_chat_request_messages(3, request_id, None, 10)["messages"][-1]["reply_body"], "Intro")
        chat_id = self.database.respond_chat_request(3, request_id, True)["chat_id"]
        messages = self.database.get_messages(3, chat_id, None, 10)["messages"]
        self.assertEqual(messages[1]["reply_to_id"], messages[0]["id"])
        self.assertEqual(messages[1]["reply_body"], "Intro")

    def test_attachment_removed_from_disk_for_everyone(self) -> None:
        service = SessionService(self.database, lambda _: None)
        service.user = {"id": 1}
        file_path = service.file_root / "test.bin"
        file_path.write_bytes(b"abc")
        message = self.database.create_chat_attachment(1, 1, "test.txt", "text/plain", 3, "a" * 64, "test.bin")
        service.dispatch("delete_message", {"kind": "chat", "conversation_id": 1,
                   "message_id": message["id"], "for_everyone": True})
        self.assertFalse(file_path.exists())
        with self.assertRaises(AppError):
            self.database.get_attachment(2, message["attachment_id"])

    def test_deleted_request_intro_is_not_restored_on_accept(self) -> None:
        request_id = self.database.create_chat(1, "user3", "Intro to remove")["request_id"]
        first_id = self.database.get_chat_request_messages(1, request_id, None, 10)["messages"][0]["id"]
        self.database.delete_message(1, "chat_request", request_id, first_id, True)
        chat_id = self.database.respond_chat_request(3, request_id, True)["chat_id"]
        self.assertEqual(self.database.get_messages(3, chat_id, None, 10)["messages"], [])


if __name__ == "__main__":
    unittest.main()
