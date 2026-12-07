"""Check chat scrolling when new messages arrive during history reading."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt5.QtWidgets import QApplication, QLabel

from enigma.client import qt_gui


app = QApplication.instance() or QApplication([])


def pump() -> None:
    for _ in range(8):
        app.processEvents()


class MessageScrollTests(unittest.TestCase):
    def test_follow_bottom_and_offer_jump_while_reading_history(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            path = Path(directory)
            with patch.object(qt_gui, "CLIENT_DATA", path), patch.object(
                qt_gui, "PREFERENCES", path / "preferences.json"
            ):
                window = qt_gui.ClientWindow()
                window.resize(980, 620)
                window.user = {"public_id": "me", "username": "Me"}
                row = {"_kind": "chat", "id": 4}
                window.current = row
                window._acknowledge = lambda *_: None
                window._auto_load_photos = lambda: None
                window.stack.setCurrentWidget(window.main_page)
                window.content.setCurrentWidget(window.conversation)
                window.show()
                pump()

                def messages(count: int) -> list[dict]:
                    return [{"id": index, "sender_public_id": "peer", "sender_username": "Peer",
                             "body": f"Message {index} " * 8, "created_at": "now"}
                            for index in range(1, count + 1)]

                window._got_messages(row, {"messages": messages(25), "has_more": False})
                pump()
                bar = window.messages.verticalScrollBar()
                self.assertGreater(bar.maximum(), 0)
                self.assertEqual(bar.value(), bar.maximum())
                self.assertTrue(window.jump_button.isHidden())

                # Content can gain height after the first layout pass.
                window.messages.box.addWidget(QLabel("Late content"))
                pump()
                self.assertEqual(bar.value(), bar.maximum())

                bar.setValue(max(0, bar.maximum() - 150))
                pump()
                self.assertEqual(window.jump_button.text(), "К последним")
                self.assertTrue(window.jump_button.isVisible())
                position = bar.value()

                window._got_messages(row, {"messages": messages(26), "has_more": False})
                pump()
                self.assertLess(bar.value(), bar.maximum())
                self.assertAlmostEqual(bar.value(), position, delta=6)
                self.assertEqual(window.jump_button.text(), "1 новое сообщение")
                screenshot = Path(__file__).parent / "qa" / "new-message-jump.png"
                screenshot.parent.mkdir(exist_ok=True)
                window.grab().save(str(screenshot))

                window._got_messages(row, {"messages": messages(27), "has_more": False})
                pump()
                self.assertEqual(window.jump_button.text(), "2 новых сообщения")
                window.jump_button.click()
                pump()
                self.assertEqual(bar.value(), bar.maximum())
                self.assertTrue(window.jump_button.isHidden())
                window.close()


if __name__ == "__main__":
    unittest.main()
