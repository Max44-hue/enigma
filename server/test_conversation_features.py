"""Receipt, unread-count, and search checks against a temporary server database."""

import tempfile
import unittest
from pathlib import Path

from enigma.server.database import AppError, Database, now_iso


class ConversationFeaturesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.database = Database(Path(self.directory.name) / "enigma.sqlite3")
        with self.database._connect() as conn:
            for user_id in (1, 2, 3):
                conn.execute(
                    """INSERT INTO users
                       (id, public_id, username, email, password_hash, created_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (user_id, f"user{user_id}", f"User{user_id}",
                     f"user{user_id}@example.test", "unused", now_iso()),
                )
            conn.execute(
                "INSERT INTO chats(id, user_low, user_high, created_at) VALUES (1, 1, 2, ?)",
                (now_iso(),),
            )

    def tearDown(self) -> None:
        self.directory.cleanup()

    def test_chat_receipts_unread_search_and_access(self) -> None:
        first = self.database.send_message(1, 1, "First launch notes")["id"]
        second = self.database.send_message(1, 1, "Second launch notes")["id"]
        russian = self.database.send_message(1, 1, "ПрИвЕт, команда")["id"]
        self.assertEqual(self.database.list_chats(2)[0]["unread_count"], 3)
        self.assertEqual(self.database.list_chats(2)[0]["last_unread_id"], russian)
        self.assertEqual(self.database.mark_delivered_batch(2, [
            {"kind": "chat", "conversation_id": 1, "message_id": russian}
        ])["processed"], 1)
        self.assertEqual(self.database.list_chats(2)[0]["unread_count"], 3)
        self.assertEqual(
            [m["delivery_status"] for m in self.database.get_messages(1, 1, None, 10)["messages"]],
            ["delivered", "delivered", "delivered"],
        )
        self.assertEqual(
            self.database.search_messages(2, "chat", 1, "launch", None, 10)["matches"][0]["id"],
            second,
        )
        self.assertEqual(
            self.database.search_messages(2, "chat", 1, "привет", None, 10)["matches"][0]["id"],
            russian,
        )
        self.database.mark_conversation(2, "chat", 1, first, None)
        messages = self.database.get_messages(1, 1, None, 10)["messages"]
        self.assertEqual([m["delivery_status"] for m in messages], ["delivered", "delivered", "delivered"])
        self.database.mark_conversation(2, "chat", 1, None, russian)
        self.assertEqual(self.database.list_chats(2)[0]["unread_count"], 0)
        messages = self.database.get_messages(1, 1, None, 10)["messages"]
        self.assertEqual([m["delivery_status"] for m in messages], ["read", "read", "read"])
        self.database.mark_conversation(2, "chat", 1, None, first)
        self.assertEqual(self.database.list_chats(2)[0]["unread_count"], 0)
        with self.assertRaises(AppError):
            self.database.search_messages(3, "chat", 1, "launch", None, 10)
        with self.assertRaises(AppError):
            self.database.mark_conversation(3, "chat", 1, second, None)
        with self.assertRaises(AppError):
            self.database.mark_delivered_batch(3, [
                {"kind": "chat", "conversation_id": 1, "message_id": second}
            ])

    def test_group_and_pending_request_counts(self) -> None:
        group = self.database.create_group(1, "Planning", ["user2"], "Read this first")
        group_id = group["group_id"]
        invitation = self.database.list_group_requests(2)[0]
        self.assertEqual(invitation["unread_count"], 1)
        self.assertGreater(invitation["last_message_id"], 0)
        self.assertEqual(
            self.database.get_group_request_messages(2, group_id, None, 10)["messages"][0]["body"],
            "Read this first",
        )
        private_message = self.database.send_group_message(1, group_id, "History first")["id"]
        followup = self.database.send_group_message(1, group_id, "Invitation update", invitation=True)["id"]
        self.database.mark_conversation(2, "group_request", group_id, followup, followup)
        self.assertEqual(self.database.list_group_requests(2)[0]["unread_count"], 0)
        self.database.respond_group_invite(2, invitation["id"], True)
        before_read = self.database.list_groups(2)[0]
        self.assertEqual(before_read["first_unread_id"], invitation["last_unread_id"])
        self.assertEqual(before_read["last_unread_id"], followup)
        self.assertEqual(before_read["unread_count"], 3)
        visible = self.database.get_group_messages(2, group_id, None, 10)["messages"]
        self.assertIn(private_message, [message["id"] for message in visible])
        sender_view = self.database.get_group_messages(1, group_id, None, 10)["messages"]
        self.assertEqual(next(message for message in sender_view if message["id"] == private_message)
                         ["delivery_status"], "sent")
        sent = self.database.send_group_message(1, group_id, "Group update")["id"]
        self.assertEqual(self.database.list_groups(2)[0]["last_unread_id"], sent)
        self.assertEqual(self.database.list_groups(2)[0]["unread_count"], 4)
        self.database.mark_conversation(2, "group", group_id, sent, sent)
        self.assertEqual(self.database.list_groups(2)[0]["unread_count"], 0)
        own = self.database.get_group_messages(1, group_id, None, 10)["messages"][-1]
        self.assertEqual(own["delivery_status"], "read")
        self.assertEqual(
            self.database.search_messages(2, "group", group_id, "update", None, 10)["matches"][0]["id"],
            sent,
        )

        request = self.database.create_chat(1, "user3", "Please join")
        incoming = self.database.list_chat_requests(3)[0]
        self.assertEqual(incoming["unread_count"], 1)
        self.assertGreater(incoming["last_message_id"], 0)
        self.assertEqual(incoming["id"], request["request_id"])
        self.database.mark_conversation(3, "chat_request", incoming["id"], None, incoming["last_unread_id"])
        self.assertEqual(self.database.list_chat_requests(3)[0]["unread_count"], 0)
        chat_id = self.database.respond_chat_request(3, incoming["id"], True)["chat_id"]
        self.assertEqual(next(row for row in self.database.list_chats(3) if row["id"] == chat_id)["unread_count"], 0)
        self.assertEqual(self.database.get_messages(1, chat_id, None, 10)["messages"][0]["delivery_status"], "read")
        with self.assertRaises(AppError):
            self.database.search_messages(2, "chat_request", incoming["id"], "join", None, 10)


if __name__ == "__main__":
    unittest.main()
