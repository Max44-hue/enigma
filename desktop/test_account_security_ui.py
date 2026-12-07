import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PyQt5.QtWidgets import QApplication

from enigma.client.qt_gui import ClientWindow


app = QApplication.instance() or QApplication([])


class AccountSecurityUiTests(unittest.TestCase):
    def test_device_actions_and_password_confirmation(self) -> None:
        window = ClientWindow()
        self.addCleanup(window.close)
        requests = []
        account_exits = []
        devices = [
            {"session_id": "current", "platform": "windows", "is_current": True},
            {"session_id": "remote", "platform": "android", "is_current": False},
        ]

        def request(action, **payload):
            requests.append((action, payload))
            if action == "terminate_device":
                devices.pop()
            return {"devices": devices}

        window.api.request = request
        window.run_api = lambda fn, ok, err: ok(fn())
        window._leave_account = lambda message, **kwargs: account_exits.append(kwargs)
        window.user = {"id": 1}
        window.settings_tabs.setCurrentIndex(3)
        self.assertEqual(window.devices_list.count(), 2)
        window.devices_list.setCurrentRow(0)
        self.assertFalse(window.end_device.isEnabled())
        window.devices_list.setCurrentRow(1)
        self.assertTrue(window.end_device.isEnabled())
        window.end_device.click()
        self.assertIn(("terminate_device", {"session_id": "remote"}), requests)
        self.assertEqual(window.devices_list.count(), 1)

        window.current_password.setText("Current password")
        window.new_password.setText("A replacement password")
        window.confirm_password.setText("Mismatch")
        window._change_password()
        self.assertFalse(any(action == "change_password" for action, _ in requests))
        window.confirm_password.setText(window.new_password.text())
        window._change_password()
        self.assertEqual(requests[-1], (
            "change_password", {"current_password": "Current password", "new_password": "A replacement password"},
        ))
        self.assertEqual(account_exits, [{"log_out": False}])
        self.assertFalse(window.new_password.text())

    def test_request_recovery_then_return_to_login(self) -> None:
        window = ClientWindow()
        self.addCleanup(window.close)
        requests = []

        def request(action, **payload):
            requests.append((action, payload))
            return {"accepted": True}

        window.run_api = lambda fn, ok, err: ok(fn())
        window.api.request = request
        page = window.auth_page
        page.tabs.setCurrentIndex(2)
        page.recovery_name.setText("Alice")
        page.recovery_email.setText("alice@example.test")
        page.request_recovery()
        self.assertEqual(requests[-1], ("request_password_reset", {"username": "Alice", "email": "alice@example.test"}))
        page.recovery_code.setText("recovery-code")
        page.recovery_password.setText("A replacement password")
        page.recovery_confirm.setText(page.recovery_password.text())
        page.reset_password()
        self.assertEqual(requests[-1], ("reset_password", {"code": "recovery-code", "new_password": "A replacement password"}))
        self.assertEqual(page.tabs.currentIndex(), 0)
        self.assertEqual(page.login_user.text(), "Alice")
        self.assertFalse(page.recovery_code.text())
