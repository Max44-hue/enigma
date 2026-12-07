"""Offline smoke test for the chat, request, receipt, and search views."""

import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt5.QtWidgets import QApplication

from enigma.client.qt_gui import ClientWindow


app = QApplication.instance() or QApplication([])


class ClientViewsTests(unittest.TestCase):
    def test_chat_and_request_views(self) -> None:
        window = ClientWindow()
        window.user = {"public_id": "me", "username": "Me"}
        window._load_current_messages = lambda older=False: None
        window._acknowledge = lambda row, message_id: None
        window._fill_chats({
            "chats": [{"id": 4, "peer_username": "Alice", "last_body": "new",
                       "unread_count": 2, "last_unread_id": 9}],
            "groups": [],
        })
        self.assertIn("2", window.chats_btn.text())
        window.open_item(window.chat_list.item(0))
        window._got_messages(window.current, {
            "messages": [{"id": 9, "sender_public_id": "me", "sender_username": "Me",
                          "body": "Hello", "created_at": "now", "delivery_status": "read"}],
            "has_more": False,
        })
        self.assertEqual(len(window.loaded_messages), 1)
        window._fill_requests([{"id": 5, "_kind": "chat", "direction": "incoming",
                                "requester_username": "Bob", "unread_count": 1}])
        window.open_item(window.request_list.item(0))
        self.assertTrue(window.input.isHidden())
        self.assertIn("1", window.requests_btn.text())
        window.close()


if __name__ == "__main__":
    unittest.main()
