import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PIL import Image
from PyQt5.QtCore import QPoint, QRectF, Qt
from PyQt5.QtTest import QTest
from PyQt5.QtWidgets import QApplication, QLabel, QPushButton, QWidget

from enigma.client import qt_gui
from enigma.client.api import APIError
from enigma.client.profile_crop import AvatarCrop, load_profile_photo
from enigma.common.profile import AVATAR_SIDE, encode_avatar


app = QApplication.instance() or QApplication([])


class ProfileUITests(unittest.TestCase):
    def test_edit_profile_and_use_chat_sidebar(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            data = Path(temp)
            photo = data / "avatar.png"
            Image.new("RGB", (192, 120), "#ebbc7f").save(photo)
            pixels = bytes((235, 188, 127)) * (AVATAR_SIDE ** 2)
            avatar = encode_avatar(pixels)
            revision = hashlib.sha256(pixels).hexdigest()

            with patch.object(qt_gui, "CLIENT_DATA", data), patch.object(qt_gui, "PREFERENCES", data / "prefs.json"):
                window = qt_gui.ClientWindow()
                self.addCleanup(window.close)
                self.addCleanup(window.poll_timer.stop)
                window.resize(1100, 720)
                window.stack.setCurrentWidget(window.main_page)
                window.show()
                window.activateWindow()
                requests = []

                def request(action, **payload):
                    requests.append((action, payload))
                    if action == "get_profile":
                        return {"public_id": "mine", "display_name": "", "avatar": None}
                    if action == "update_profile":
                        return {"public_id": "mine", **payload}
                    if action == "get_chat_avatars":
                        return {"avatars": [{"public_id": "peer", "avatar": avatar, "avatar_revision": revision}]}
                    return {"messages": []}

                def synchronous(function, apply, fail):
                    try:
                        result = function()
                    except APIError as error:
                        fail(error)
                    else:
                        apply(result)

                window.run_api = synchronous
                window.api.request = request
                window._on_login({"id": 1, "public_id": "mine", "username": "Original"})
                window.show_settings()
                self.assertEqual([window.settings_tabs.tabText(i) for i in range(3)],
                                 ["Профиль", "Персонализация", "Создать"])
                self.assertEqual(window.profile_name.placeholderText(), "Original")
                self.assertEqual(window.profile_avatar.label, "O")
                self.assertTrue(window.profile_id.isReadOnly())
                window._copy_profile_id()
                self.assertEqual(app.clipboard().text(), "mine")
                window.profile_name.setText("Моё имя")
                with patch.object(qt_gui.QFileDialog, "getOpenFileName", return_value=(str(photo), "")):
                    window._choose_profile_photo()
                overlay = window.profile_crop_overlay
                self.assertIs(overlay.window(), window)
                self.assertFalse(window.main_page.isEnabled())
                self.assertIsNone(window.profile_pixels)
                overlay.findChild(QPushButton, "profileCropApply").click()
                self.assertIsNone(window.profile_crop_overlay)
                self.assertTrue(window.main_page.isEnabled())
                self.assertFalse(window.profile_avatar.image.isNull())
                window._save_profile()
                self.assertEqual(requests[-1], ("update_profile", {"display_name": "Моё имя", "avatar": avatar}))
                self.assertEqual(window.user["display_name"], "Моё имя")
                with patch.object(qt_gui.QFileDialog, "getOpenFileName", return_value=(str(photo), "")):
                    window._choose_profile_photo()
                cancel = window.profile_crop_overlay.findChild(QPushButton, "profileCropCancel")
                app.processEvents()
                QTest.keyClick(cancel, Qt.Key_Escape)
                self.assertIsNone(window.profile_crop_overlay)
                self.assertEqual(window.profile_pixels, pixels)
                self.assertFalse(window.profile_photo_changed)
                window.profile_name.clear()
                window._remove_profile_photo()
                window._save_profile()
                self.assertEqual(requests[-1][1], {"display_name": "", "avatar": None})
                self.assertEqual(window.user["display_name"], "Original")

                window.settings_tabs.setCurrentIndex(1)
                window.language.setCurrentIndex(0)
                self.assertEqual([window.settings_tabs.tabText(i) for i in range(3)],
                                 ["Profile", "Personalization", "Create"])
                self.assertIs(window.language.parent(), window.settings_tabs.widget(1))
                window.settings_tabs.setCurrentIndex(2)
                self.assertTrue(window.peer_id.isVisible())
                self.assertTrue(window.group_name.isVisible())

                window._fill_chats({
                    "chats": [{"id": 7, "peer_username": "Lera", "peer_display_name": "Лера",
                               "peer_public_id": "peer", "peer_avatar_revision": revision}],
                    "groups": [{"id": 9, "name": "Команда проекта", "member_count": 4}],
                })
                window.chat_filter.setText("лЕрА")
                self.assertFalse(window.chat_list.item(0).isHidden())
                self.assertTrue(window.chat_list.item(1).isHidden())
                window.chat_filter.clear()
                row = window.chat_list.itemWidget(window.chat_list.item(0))
                self.assertEqual(row.findChild(QLabel, "sidebarName").text(), "Лера")
                self.assertFalse(row.findChild(qt_gui.AvatarMark).image.isNull())
                app.processEvents()
                QTest.mouseClick(window.chat_list.viewport(), Qt.LeftButton, pos=QPoint(27, 24))
                self.assertEqual(window.current["id"], 7)
                self.assertIn("Лера", window.chat_title.text())

                def old_server(action, **payload):
                    raise APIError("unknown_action", "Unknown action")

                window.api.request = old_server
                window._reset_profile_view()
                window.show_settings()
                self.assertFalse(window.profile_save.isEnabled())
                self.assertEqual(window.profile_status.text(), "Profiles require a server update.")

    def test_drag_all_four_corners_keeps_the_opposite_corner_fixed(self) -> None:
        parent = QWidget()
        parent.resize(600, 500)
        parent.show()
        self.addCleanup(parent.close)
        for horizontal, vertical in ((-1, -1), (1, -1), (-1, 1), (1, 1)):
            with self.subTest(corner=(horizontal, vertical)):
                editor = AvatarCrop(Image.new("RGB", (240, 180)), parent)
                editor.resize(parent.size())
                editor.show()
                app.processEvents()
                original = QRectF(editor._selection)
                _, display, _ = editor._view()
                point = next(point for point, x, y in editor._corners(display)
                             if (x, y) == (horizontal, vertical)).toPoint()
                end = point - QPoint(horizontal * 44, vertical * 44)
                QTest.mousePress(editor, Qt.LeftButton, pos=point)
                QTest.mouseMove(editor, end)
                QTest.mouseRelease(editor, Qt.LeftButton, pos=end)
                resized = editor._selection
                self.assertLess(resized.width(), original.width())
                self.assertAlmostEqual(resized.width(), resized.height())
                self.assertAlmostEqual(resized.right() if horizontal < 0 else resized.left(),
                                       original.right() if horizontal < 0 else original.left())
                self.assertAlmostEqual(resized.bottom() if vertical < 0 else resized.top(),
                                       original.bottom() if vertical < 0 else original.top())
                old_width = resized.width()
                _, display, _ = editor._view()
                point = next(point for point, x, y in editor._corners(display)
                             if (x, y) == (horizontal, vertical)).toPoint()
                QTest.mousePress(editor, Qt.LeftButton, pos=point)
                QTest.mouseRelease(editor, Qt.LeftButton, pos=point + QPoint(horizontal * 28, vertical * 28))
                self.assertGreater(editor._selection.width(), old_width)
                editor.close()

    def test_drag_selection_changes_avatar_and_survives_window_resize(self) -> None:
        parent = QWidget()
        parent.resize(600, 500)
        photo = Image.new("RGB", (240, 100), "#de493f")
        photo.paste("#0f82cf", (150, 0, 240, 100))
        editor = AvatarCrop(photo, parent)
        editor.resize(parent.size())
        parent.show()
        self.addCleanup(parent.close)
        app.processEvents()

        _, display, _ = editor._view()
        center = display.center().toPoint()
        QTest.mousePress(editor, Qt.LeftButton, pos=center)
        QTest.mouseRelease(editor, Qt.LeftButton, pos=center + QPoint(300, 240))
        self.assertAlmostEqual(editor._selection.right(), photo.width)
        self.assertAlmostEqual(editor._selection.bottom(), photo.height)
        cropped = editor.avatar_pixels()
        center_pixel = (AVATAR_SIDE * (AVATAR_SIDE // 2) + AVATAR_SIDE // 2) * 3
        self.assertEqual(cropped[center_pixel:center_pixel + 3], bytes((15, 130, 207)))
        self.assertEqual(len(cropped), AVATAR_SIDE * AVATAR_SIDE * 3)
        editor.resize(340, 250)
        self.assertEqual(editor.avatar_pixels(), cropped)

    def test_photo_orientation_is_applied_before_cropping(self) -> None:
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
            path = Path(temp) / "rotated.jpg"
            photo = Image.new("RGB", (180, 90))
            exif = photo.getexif()
            exif[274] = 6
            photo.save(path, exif=exif)
            self.assertEqual(load_profile_photo(path).size, (90, 180))
