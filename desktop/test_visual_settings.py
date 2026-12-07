"""Visual and behavior checks for desktop themes, translation, and wallpaper."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt5.QtGui import QColor, QPixmap
from PyQt5.QtWidgets import QApplication, QLabel

from enigma.client import qt_gui


SCREENSHOTS = Path(__file__).parent / "qa"
app = QApplication.instance() or QApplication([])


class VisualSettingsTests(unittest.TestCase):
    def test_theme_language_and_wallpaper(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent, prefix="enigma-visual-test-") as temp:
            data = Path(temp)
            photo = data / "Обои.png"
            sample = QPixmap(4100, 2374)
            sample.fill(QColor("#804bab"))
            self.assertTrue(sample.save(str(photo)))
            with patch.object(qt_gui, "CLIENT_DATA", data), patch.object(
                qt_gui, "PREFERENCES", data / "preferences.json"
            ):
                window = qt_gui.ClientWindow()
                window.resize(1100, 720)
                window.show()
                window.set_theme("purple")
                window.stack.setCurrentWidget(window.auth_page)
                app.processEvents()
                self.assertEqual(window.auth_page.tabs.tabText(0), "Войти")
                SCREENSHOTS.mkdir(exist_ok=True)
                window.grab().save(str(SCREENSHOTS / "auth-purple.png"))

                window.set_theme("light")
                app.processEvents()
                window.grab().save(str(SCREENSHOTS / "auth-light.png"))
                window.set_theme("purple")

                window.language.setCurrentIndex(0)
                self.assertEqual(window.auth_page.tabs.tabText(0), "Sign in")
                self.assertTrue(any(label.text() == "Settings" for label in window.settings.findChildren(QLabel)))
                window.content.setCurrentWidget(window.settings)
                window.stack.setCurrentWidget(window.main_page)
                app.processEvents()
                window.grab().save(str(SCREENSHOTS / "settings-english.png"))

                window.language.setCurrentIndex(1)
                self.assertEqual(window.auth_page.tabs.tabText(0), "Войти")
                self.assertTrue(any(label.text() == "Настройки" for label in window.settings.findChildren(QLabel)))
                self.assertEqual(window.chats_btn.text(), "Чаты")
                with patch.object(qt_gui.QFileDialog, "getOpenFileName", return_value=(str(photo), "")):
                    window.choose_wallpaper()
                saved = Path(window.prefs["wallpaper"])
                self.assertTrue(saved.is_file())
                self.assertFalse(window.messages.wallpaper.isNull())
                window.user = {"public_id": "own"}
                window.messages.show_messages([{
                    "id": 1, "sender_public_id": "own", "sender_username": "Own",
                    "body": "Файл на фоне", "file_name": "example.xlsx",
                    "attachment_id": 7, "attachment_size": 1234,
                    "delivery_status": "sent", "created_at": "20:00",
                }], "own")
                app.processEvents()
                window.grab().save(str(SCREENSHOTS / "chat-wallpaper.png"))
                image = window.messages.viewport().grab().toImage()
                pixel = image.pixelColor(20, 20)
                self.assertNotEqual((pixel.red(), pixel.green(), pixel.blue()), (16, 13, 24))
                window.close()


if __name__ == "__main__":
    unittest.main()
