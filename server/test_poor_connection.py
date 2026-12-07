"""Recovery checks for messages and interrupted transfers."""

import base64
import hashlib
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from enigma.server.database import AppError, Database, now_iso
from enigma.server.service import SessionService


class RecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.db = Database(Path(self.directory.name) / "enigma.sqlite3")
        with self.db._connect() as conn:
            for user_id in (1, 2):
                conn.execute(
                    "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)",
                    (user_id, f"user{user_id}", f"User{user_id}",
                     f"user{user_id}@example.test", "unused", now_iso()),
                )
            conn.execute(
                "INSERT INTO chats VALUES (1, 1, 2, ?)", (now_iso(),)
            )

    def tearDown(self) -> None:
        self.directory.cleanup()

    def test_duplicate_send_and_per_user_head(self) -> None:
        before = self.db.sync_head(2)
        first = self.db.send_message(1, 1, "hello", client_id="retry-key")
        second = self.db.send_message(1, 1, "hello", client_id="retry-key")
        self.assertEqual(first, second)
        self.assertEqual(len(self.db.get_messages(2, 1, None, 10)["messages"]), 1)
        self.assertNotEqual(before, self.db.sync_head(2))
        with self.assertRaises(AppError):
            self.db.send_message(1, 1, "different", client_id="retry-key")

    def test_resume_upload_after_session_replacement(self) -> None:
        data = b"recovered file content"
        first = SessionService(self.db, lambda _: None)
        first.user = {"id": 1}
        start = {
            "target": "chat", "target_id": 1, "file_name": "report.txt",
            "mime_type": "text/plain", "size": len(data), "upload_id": "same-upload-across-retry",
        }
        upload_id = first.dispatch("start_file_upload", start)["upload_id"]
        first.dispatch("upload_file_chunk", {
            "upload_id": upload_id, "offset": 0,
            "data": base64.b64encode(data[:8]).decode(),
        })
        second = SessionService(Database(self.db.path), lambda _: None)
        second.user = {"id": 1}
        self.assertEqual(second.dispatch("start_file_upload", start)["received"], 8)
        self.assertEqual(second.dispatch("resume_file_upload", {"upload_id": upload_id})["received"], 8)
        second.dispatch("upload_file_chunk", {
            "upload_id": upload_id, "offset": 8,
            "data": base64.b64encode(data[8:]).decode(),
        })
        result = second.dispatch("finish_file_upload", {
            "upload_id": upload_id, "sha256": hashlib.sha256(data).hexdigest(),
        })
        self.assertEqual(result["attachment_id"], 1)
        self.assertEqual(len(self.db.get_messages(2, 1, None, 10)["messages"]), 1)

    def test_resume_session_token(self) -> None:
        token = self.db.create_auth_token(1)
        restored = SessionService(self.db, lambda _: None).dispatch("resume_session", {"token": token})
        self.assertEqual(restored["id"], 1)
        self.assertEqual(restored["auth_token"], token)
        with self.db._connect() as conn:
            conn.execute("UPDATE auth_sessions SET expires_at=?",
                         ((datetime.now(UTC) + timedelta(hours=1)).isoformat(timespec="seconds"),))
        service = SessionService(self.db, lambda _: None)
        service.user = restored
        service.dispatch("sync_head", {})
        with self.db._connect() as conn:
            expiry = conn.execute("SELECT expires_at FROM auth_sessions").fetchone()[0]
        self.assertLess(expiry, (datetime.now(UTC) + timedelta(hours=2)).isoformat(timespec="seconds"))
        with self.db._connect() as conn:
            conn.execute("UPDATE auth_sessions SET expires_at=?", ("2000-01-01T00:00:00+00:00",))
        with self.assertRaisesRegex(AppError, "Session expired"):
            service.dispatch("sync_head", {})
        with self.assertRaises(AppError):
            SessionService(self.db, lambda _: None).dispatch("resume_session", {"token": "invalid"})


if __name__ == "__main__":
    unittest.main()
