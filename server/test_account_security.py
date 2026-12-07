import base64
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from argon2 import PasswordHasher

from enigma.server.database import AppError, Database, now_iso
from enigma.server.service import SessionService


OLD = "Original password 01"
NEW = "Replacement password 02"


class AccountSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Database(Path(directory.name) / "account.sqlite3")
        self.db.passwords = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
        with self.db._connect() as conn:
            for user_id in (1, 2, 3):
                conn.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)",
                             (user_id, f"person{user_id}", f"Person{user_id}",
                              "shared@example.test" if user_id != 2 else "person2@example.test",
                              self.db.passwords.hash(OLD), now_iso()))
            conn.execute("INSERT INTO chats VALUES (1, 1, 2, ?)", (now_iso(),))

    def session(self, user_id: int, platform: str, password: str = OLD) -> SessionService:
        session = SessionService(self.db, lambda _: None)
        session.dispatch("login", {"username": f"Person{user_id}", "password": password, "platform": platform})
        return session

    def assert_code(self, code, function, *args):
        with self.assertRaises(AppError) as error:
            function(*args)
        self.assertEqual(error.exception.code, code)

    def test_device_listing_and_revocation_are_account_scoped(self) -> None:
        current = self.session(1, "windows")
        other = self.session(1, "android")
        outsider = self.session(2, "invalid-label")
        console = current.dispatch("list_devices", {})["devices"]
        self.assertEqual([(row["platform"], row["is_current"]) for row in console],
                         [("windows", True), ("android", False)])
        self.assertNotIn("token_hash", console[0])
        self.assertNotIn("auth_token", console[0])
        foreign = outsider.dispatch("list_devices", {})["devices"][0]
        self.assertEqual(foreign["platform"], "unknown")
        current.dispatch("terminate_device", {"session_id": foreign["session_id"]})
        current.dispatch("terminate_device", {"session_id": console[0]["session_id"]})
        self.assertEqual(len(outsider.dispatch("list_devices", {})["devices"]), 1)

        grant = self.db.create_transfer_token(other.user["auth_token"], "upload", "fixture-upload-id")
        transfer = SessionService(self.db, lambda _: None)
        transfer.dispatch("authenticate_transfer", {"token": grant})
        self.assert_code("transfer_scope", transfer.dispatch, "list_devices", {})
        current.dispatch("terminate_device", {"session_id": console[1]["session_id"]})
        self.assert_code("session_expired", other.dispatch, "list_chats", {})
        self.assert_code("invalid_transfer_token", transfer.dispatch, "resume_file_upload",
                         {"upload_id": "fixture-upload-id"})
        self.assertEqual(len(current.dispatch("list_devices", {})["devices"]), 1)

    def test_change_password_revokes_all_sessions_and_unused_codes(self) -> None:
        current = self.session(1, "windows")
        other = self.session(1, "android")
        tokens = [current.user["auth_token"], other.user["auth_token"]]
        code = self.db.issue_recovery_code("Person1", "shared@example.test")[1]
        self.assert_code("bad_credentials", current.dispatch, "change_password", {
            "current_password": "wrong", "new_password": NEW,
        })
        self.assertEqual(len(current.dispatch("list_devices", {})["devices"]), 2)
        self.assertEqual(current.dispatch("change_password", {"current_password": OLD, "new_password": NEW}),
                         {"changed": True})
        for token in tokens:
            self.assert_code("session_expired", self.db.authenticate_auth_token, token)
        self.assert_code("invalid_recovery_code", self.db.reset_password, code, "Another new password")
        self.assert_code("bad_credentials", self.session, 1, "windows")
        self.assertEqual(self.session(1, "windows", NEW).user["username"], "Person1")

    def test_recovery_response_does_not_disclose_account_and_code_is_one_time(self) -> None:
        old_session = self.session(1, "windows")
        third = self.session(3, "android")
        mail = []
        recovery = SessionService(self.db, lambda _: None)
        recovery.mailer.send_password_recovery = lambda recipient, code: mail.append((recipient, code))
        with patch("enigma.server.service.RECOVERY_MAIL_WORKERS.submit", side_effect=lambda job: job()):
            valid = recovery.dispatch("request_password_reset", {
                "username": "Person1", "email": " SHARED@EXAMPLE.TEST ",
            })
            wrong = recovery.dispatch("request_password_reset", {"username": "Person1", "email": "wrong@example.test"})
            missing = recovery.dispatch("request_password_reset", {"username": "Unknown", "email": "shared@example.test"})
        self.assertEqual(valid, wrong)
        self.assertEqual(valid, missing)
        self.assertEqual(valid, {"accepted": True})
        self.assertEqual(len(mail), 1)
        recipient, code = mail[0]
        self.assertEqual(recipient, "shared@example.test")
        with self.db._connect() as conn:
            stored = conn.execute("SELECT code_hash FROM password_recovery").fetchone()[0]
        self.assertEqual(stored, hashlib.sha256(code.encode()).hexdigest())
        self.assertEqual(recovery.dispatch("reset_password", {"code": code, "new_password": NEW}), {"changed": True})
        self.assert_code("invalid_recovery_code", recovery.dispatch, "reset_password",
                         {"code": code, "new_password": NEW})
        self.assert_code("session_expired", old_session.dispatch, "list_chats", {})
        self.assertEqual(self.session(1, "windows", NEW).user["username"], "Person1")
        self.assertEqual(len(third.dispatch("list_devices", {})["devices"]), 1)

    def test_expired_code_and_missing_authentication_are_rejected(self) -> None:
        anonymous = SessionService(self.db, lambda _: None)
        self.assert_code("authentication_required", anonymous.dispatch, "list_devices", {})
        code = self.db.issue_recovery_code("Person1", "shared@example.test")[1]
        with self.db._connect() as conn:
            conn.execute("UPDATE password_recovery SET expires_at='2000-01-01T00:00:00+00:00'")
        self.assert_code("invalid_recovery_code", self.db.reset_password, code, NEW)
        self.assertEqual(self.session(1, "windows").user["username"], "Person1")

    def test_legacy_session_is_listed_without_changing_token(self) -> None:
        token = self.db.create_auth_token(1)
        with self.db._connect() as conn:
            conn.execute("DROP TABLE account_devices")
        reopened = Database(self.db.path)
        self.assertEqual(reopened.authenticate_auth_token(token)["id"], 1)
        row = reopened.list_devices(token)[0]
        self.assertTrue(row["is_current"])
        self.assertEqual(row["platform"], "unknown")
        self.assertTrue(row["started_at"])

    def test_password_reset_during_login_cannot_create_a_session_with_the_old_password(self) -> None:
        code = self.db.issue_recovery_code("Person1", "shared@example.test")[1]
        verify_password = self.db.passwords.verify

        def verify_then_reset(hasher, stored, supplied):
            valid = verify_password(stored, supplied)
            self.db.reset_password(code, NEW)
            return valid

        with patch.object(PasswordHasher, "verify", autospec=True, side_effect=verify_then_reset):
            self.assert_code("bad_credentials", self.session, 1, "windows")
        with self.db._connect() as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM auth_sessions WHERE user_id=1").fetchone()[0], 0)
        self.assertEqual(self.session(1, "android", NEW).user["username"], "Person1")

    def test_pending_group_invitation_does_not_grant_history_or_file_access(self) -> None:
        owner = self.session(1, "windows")
        invited = self.session(2, "android")
        outsider = self.session(3, "android")
        group_id = self.db.create_group(1, "Project", ["person2"], "Invitation")["group_id"]
        data = b"fixture file"
        checksum = hashlib.sha256(data).hexdigest()
        upload = owner.dispatch("start_file_upload", {
            "target": "group", "target_id": group_id, "file_name": "fixture.txt",
            "size": len(data), "sha256": checksum,
        })["upload_id"]
        owner.dispatch("upload_file_chunk", {"upload_id": upload, "offset": 0, "data": base64.b64encode(data).decode()})
        item = owner.dispatch("finish_file_upload", {"upload_id": upload, "sha256": checksum})["attachment_id"]
        for session in (invited, outsider):
            for action, payload in (
                ("get_group_messages", {"group_id": group_id}),
                ("download_file_chunk", {"attachment_id": item, "offset": 0}),
                ("issue_transfer_token", {"direction": "download", "resource": item}),
            ):
                with self.subTest(action=action), self.assertRaises(AppError):
                    session.dispatch(action, payload)

        invitation = self.db.list_group_requests(2)[0]
        self.db.respond_group_invite(2, invitation["id"], True)
        result = invited.dispatch("download_file_chunk", {"attachment_id": item, "offset": 0})
        self.assertEqual(base64.b64decode(result["data"]), data)
        with self.assertRaises(AppError):
            outsider.dispatch("download_file_chunk", {"attachment_id": item, "offset": 0})
