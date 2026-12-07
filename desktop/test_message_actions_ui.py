"""Desktop checks for built-in wallpaper, reply preview, and delete confirmation."""

import os
import tempfile
import unittest
from pathlib import Path
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt5.QtCore import Qt
from PyQt5.QtTest import QTest
from PyQt5.QtWidgets import QApplication, QCheckBox, QListWidget, QPushButton

from enigma.client import qt_gui


app = QApplication.instance() or QApplication([])


class MessageActionsUITests(unittest.TestCase):
    def test_default_wallpaper_reply_and_delete_scope(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            path = Path(directory)
            with patch.object(qt_gui, "CLIENT_DATA", path), patch.object(
                qt_gui, "PREFERENCES", path / "preferences.json"
            ):
                window = qt_gui.ClientWindow()
                window.resize(980, 650)
                window.show()
                self.assertEqual(window.prefs["wallpaper"], str(qt_gui.DEFAULT_CHAT_WALLPAPER))
                self.assertFalse(window.messages.wallpaper.isNull())
                window.user = {"public_id": "me"}
                window.current = {"_kind": "chat", "id": 4}
                window.stack.setCurrentWidget(window.main_page)
                window.content.setCurrentWidget(window.conversation)
                original = {"id": 10, "sender_public_id": "me", "sender_username": "Me",
                            "body": "Whole text to copy", "created_at": "10:00"}
                response = {"id": 11, "sender_public_id": "peer", "sender_username": "Peer",
                            "body": "I understand", "created_at": "10:01", "reply_to_id": 10,
                            "reply_body": "Whole text to copy", "reply_sender_username": "Me"}
                window.messages.show_messages([original, response], "me")
                app.processEvents()
                bubbles = window.messages.container.findChildren(qt_gui.Bubble)
                self.assertEqual(len(bubbles), 2)
                self.assertTrue(all(b.findChild(QPushButton, "messageMenuButton") for b in bubbles))
                self.assertIsNotNone(bubbles[1].findChild(qt_gui.QFrame, "replyQuote"))
                window.start_reply(original)
                self.assertTrue(window.reply_bar.isVisible())
                self.assertEqual(window.reply_target["id"], 10)
                screenshot = Path(__file__).parent / "qa" / "message-actions.png"
                screenshot.parent.mkdir(exist_ok=True)
                app.processEvents()
                window.grab().save(str(screenshot))
                window.cancel_reply()
                self.assertIsNone(window.reply_target)

                captured = []
                def fake_run(fn, on_success, on_error):
                    captured.append(fn)
                with patch.object(window, "run_api", fake_run), patch.object(window.api, "request", side_effect=lambda *a, **k: (a, k)):
                    window.confirm_delete_message(original)
                    overlay = window.delete_overlay
                    self.assertIs(overlay.parent(), window.stack)
                    app.processEvents()
                    self.assertTrue(overlay.isVisible())
                    overlay.grab().save(str(screenshot.parent / "delete-overlay-dark.png"))
                    window.grab().save(str(screenshot.parent / "delete-window-dark.png"))
                    window.resize(1100, 700)
                    app.processEvents()
                    self.assertEqual(overlay.size(), window.stack.size())
                    window.set_theme("light")
                    app.processEvents()
                    overlay.grab().save(str(screenshot.parent / "delete-overlay-light.png"))
                    window.grab().save(str(screenshot.parent / "delete-window-light.png"))
                    overlay.findChild(QCheckBox, "deleteEveryone").setChecked(True)
                    overlay.findChild(QPushButton, "deleteConfirm").click()
                    self.assertIsNone(window.delete_overlay)
                    self.assertTrue(captured.pop()()[1]["for_everyone"])
                    window.confirm_delete_message(response)
                    overlay = window.delete_overlay
                    self.assertTrue(overlay.findChild(QCheckBox, "deleteEveryone").isHidden())
                    overlay.findChild(QPushButton, "deleteConfirm").click()
                    self.assertFalse(captured.pop()()[1]["for_everyone"])
                window.close()


    def test_select_independent_recipients_and_show_delivery_receipts(self) -> None:
        with patch.object(qt_gui.ClientWindow, "_load_prefs", return_value={"language": "ru"}):
            w = qt_gui.ClientWindow()
        self.addCleanup(w.close)
        w.show()
        w.stack.setCurrentWidget(w.main_page)
        w.content.setCurrentWidget(w.conversation)
        w.user = {"public_id": "me", "username": "Me"}
        source = {"id": 8, "body": "Message to forward", "sender_public_id": "peer", "created_at": "12:00"}
        w.current = {"id": 4, "_kind": "chat"}
        w.loaded_messages = [source]
        w._fill_chats({"chats": [{"id": 4, "peer_username": "Anna"}],
                       "groups": [{"id": 4, "name": "Planning"}]})
        w._render_messages()
        captured = []
        with patch.object(w, "run_api", side_effect=lambda *args: captured.append(args)), patch.object(w, "_acknowledge"):
            w.choose_forward_recipients(source)
            overlay = w.forward_overlay
            choices = overlay.findChild(QListWidget, "forwardRecipients")
            submit = overlay.findChild(QPushButton, "forwardConfirm")
            self.assertEqual(choices.count(), 2)
            self.assertFalse(submit.isEnabled())
            app.processEvents()
            for index in range(2):
                item = choices.item(index)
                QTest.mouseClick(choices.viewport(), Qt.LeftButton, pos=choices.visualItemRect(item).center())
                self.assertEqual(item.checkState(), Qt.Checked)
            self.assertEqual(submit.text(), "Переслать (2)")
            submit.click()
            self.assertIsNone(w.forward_overlay)
            self.assertEqual([entry.conversation for entry in w.outbox], [("chat", 4), ("group", 4)])
            self.assertNotEqual(w.outbox[0].payload["client_id"], w.outbox[1].payload["client_id"])
            self.assertIsNotNone(w.messages.findChild(qt_gui.MessageReceipt, "receipt_pending"))
            captured[0][2](TimeoutError("network interrupted"))
            self.assertIsNotNone(w.messages.findChild(qt_gui.MessageReceipt, "receipt_pending"))
            w._flush_outbox()
            captured[-1][1]({"id": 9, "created_at": "2021-01-01T10:15:00+00:00"})
            self.assertIsNotNone(w.messages.findChild(qt_gui.MessageReceipt, "receipt_sent"))
            self.assertEqual(len(w.outbox), 1)
            sent = {**w.loaded_messages[-1], "delivery_status": "read"}
            w._got_messages(w.current, {"messages": [source, sent]})
            self.assertIsNotNone(w.messages.findChild(qt_gui.MessageReceipt, "receipt_read"))

    def test_timestamp_converts_to_local_time_and_has_a_24_hour_clock(self) -> None:
        value = datetime(2001, 1, 1, 18, 23, tzinfo=timezone(timedelta(hours=5)))
        formatted = value.astimezone().strftime("%d.%m.%Y %H:%M")
        self.assertEqual(qt_gui.local_message_time(value.isoformat()), (formatted, formatted))
        today = datetime.now().astimezone().replace(hour=18, minute=5)
        self.assertEqual(qt_gui.local_message_time(today.isoformat())[0], "18:05")


if __name__ == "__main__":
    unittest.main()
