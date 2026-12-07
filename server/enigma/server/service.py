from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import re
import shutil
import secrets
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Callable

from enigma.common.profile import AVATAR_BATCH_SIZE, decode_avatar

from .database import MAX_ATTACHMENT_SIZE, AppError, Database, now_iso
from .mailer import Mailer


UPLOAD_CHUNK_SIZE = 1024 * 1024
DISK_HEADROOM = 512 * 1024**2
STORAGE_NAME = re.compile(r"file-[a-f0-9]{48}\.bin", re.ASCII)
STAGING_NAME = re.compile(r"file-[a-f0-9]{48}\.part", re.ASCII)
UPLOAD_ACTIONS = {"start_file_upload", "upload_file_chunk", "resume_file_upload",
                  "finish_file_upload", "cancel_file_upload"}
RECOVERY_MAIL_WORKERS = ThreadPoolExecutor(max_workers=2, thread_name_prefix="enigma-recovery")
RECOVERY_MAIL_SLOTS = threading.BoundedSemaphore(12)


def valid_hash(value: str) -> bool:
    return len(value) == 64 and all(char in "0123456789abcdef" for char in value)


class SessionService:
    def __init__(self, database: Database, log: Callable[[str], None]) -> None:
        self.database = database
        self.mailer = Mailer(log)
        self.user: dict[str, Any] | None = None
        self.transfer_only = False
        self.transfer_token: str | None = None
        self.file_root = database.path.parent / "files"
        self.file_root.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _upload_id(value: object) -> str:
        if not isinstance(value, str) or not 16 <= len(value) <= 80 or not all(
            c.isascii() and (c.isalnum() or c in "-_") for c in value
        ):
            raise AppError("invalid_upload_id", "Invalid upload identifier")
        return value

    def _new_storage_name(self, conn: sqlite3.Connection) -> str:
        for _ in range(8):
            name = f"file-{secrets.token_hex(24)}.bin"
            target = self.file_root / name
            if (target.exists() or target.is_symlink() or target.with_suffix(".part").exists()
                    or target.with_suffix(".part").is_symlink()):
                continue
            if conn.execute(
                """SELECT 1 FROM attachments WHERE storage_name=?
                   UNION ALL SELECT 1 FROM upload_sessions WHERE storage_name=?""", (name, name)
            ).fetchone() is None:
                return name
        raise AppError("storage_unavailable", "Could not reserve attachment storage")

    def _partial_path(self, row) -> Path:
        name = row["partial_name"]
        if name is None:
            # A pre-update upload stored only its staging file under the upload ID.
            name = f'{self._upload_id(row["upload_id"])}.part'
        elif not STAGING_NAME.fullmatch(name) and name != f'{self._upload_id(row["upload_id"])}.part':
            raise AppError("upload_corrupt", "Invalid upload staging name")
        return self.file_root / name

    def _permanent_path(self, name: str) -> Path:
        if not STORAGE_NAME.fullmatch(name):
            raise AppError("upload_corrupt", "Invalid attachment storage name")
        return self.file_root / name

    def _discard_upload(self, conn: sqlite3.Connection, row) -> None:
        self._partial_path(row).unlink(missing_ok=True)
        conn.execute("DELETE FROM upload_sessions WHERE upload_id=?", (row["upload_id"],))

    def _upload_state(self, upload_id: str, user_id: int) -> dict[str, Any]:
        with self.database.lock, self.database._connect() as conn:
            row = conn.execute(
                "SELECT * FROM upload_sessions WHERE upload_id=? AND user_id=?", (upload_id, user_id)
            ).fetchone()
            if row is None:
                raise AppError("upload_not_found", "Upload was not found")
            state = dict(row)
            path = self._partial_path(row)
            if path.is_symlink() or not path.is_file() or path.stat().st_size < row["received"]:
                raise AppError("upload_corrupt", "Incomplete file data is missing")
            if path.stat().st_size > row["received"]:
                with path.open("r+b") as output:
                    output.truncate(row["received"])
            if state["storage_name"] is None:
                name = self._new_storage_name(conn)
                conn.execute("UPDATE upload_sessions SET storage_name=?, partial_name=? WHERE upload_id=?",
                             (name, path.name, upload_id))
                state["storage_name"] = name
        return {**state, "path": path}

    def cleanup_uploads(self, *, collect_orphans: bool = True) -> None:
        expired_at = datetime.now(UTC) - timedelta(hours=24)
        cutoff = expired_at.isoformat(timespec="seconds")
        with self.database.upload_lock:
            with self.database.lock, self.database._connect() as conn:
                expired = conn.execute("SELECT * FROM upload_sessions WHERE created_at < ?", (cutoff,)).fetchall()
                for row in expired:
                    self._discard_upload(conn, row)
                conn.execute("DELETE FROM completed_uploads WHERE completed_at < ?", (cutoff,))
                conn.execute("DELETE FROM pending_registrations WHERE expires_at <= ?", (now_iso(),))
                if not collect_orphans:
                    return
                active = conn.execute("SELECT * FROM upload_sessions").fetchall()
                retained = {self._partial_path(row).name for row in active}
                retained.update(row["storage_name"] for row in active)
                retained.update(row["storage_name"] for row in conn.execute("SELECT storage_name FROM attachments"))
            # The upload lock keeps new publication and cleanup mutually exclusive.
            for path in self.file_root.glob("file-*"):
                if path.name in retained or not (
                    STAGING_NAME.fullmatch(path.name) or STORAGE_NAME.fullmatch(path.name)
                ):
                    continue
                try:
                    if path.is_file() and path.lstat().st_mtime < expired_at.timestamp():
                        path.unlink()
                except FileNotFoundError:
                    pass

    def _dispatch_upload(self, action: str, payload: dict[str, Any], user_id: int) -> dict[str, Any]:
        if action == "start_file_upload":
            return self._start_upload(payload, user_id)
        upload_id = self._upload_id(payload.get("upload_id"))
        with self.database.lock, self.database._connect() as conn:
            completed = conn.execute(
                "SELECT result FROM completed_uploads WHERE upload_id=? AND user_id=?", (upload_id, user_id)
            ).fetchone()
        if completed:
            result = json.loads(completed["result"])
            if action == "finish_file_upload":
                return result
            if action == "resume_file_upload":
                return {"upload_id": upload_id, "received": result["size"], "size": result["size"]}
            if action == "cancel_file_upload":
                return {"cancelled": False}
            raise AppError("upload_finished", "Upload is already complete")
        if action == "cancel_file_upload":
            with self.database.lock, self.database._connect() as conn:
                row = conn.execute("SELECT * FROM upload_sessions WHERE upload_id=? AND user_id=?",
                                   (upload_id, user_id)).fetchone()
                if row is not None:
                    self._discard_upload(conn, row)
            return {"cancelled": row is not None}
        state = self._upload_state(upload_id, user_id)
        if action == "resume_file_upload":
            return {"upload_id": upload_id, "received": state["received"], "size": state["size"]}
        if action == "finish_file_upload":
            return self._finish_upload(upload_id, state, payload, user_id)
        offset = payload.get("offset")
        if type(offset) is not int or offset != state["received"]:
            raise AppError("invalid_offset", "File chunks must be sent in order")
        encoded = payload.get("data")
        if not isinstance(encoded, str) or len(encoded) > ((UPLOAD_CHUNK_SIZE + 2) // 3) * 4:
            raise AppError("invalid_chunk", "Invalid file chunk")
        try:
            chunk = base64.b64decode(encoded, validate=True)
        except ValueError:
            raise AppError("invalid_chunk", "Invalid file chunk") from None
        received = offset + len(chunk)
        if not 0 < len(chunk) <= UPLOAD_CHUNK_SIZE or received > state["size"]:
            raise AppError("invalid_chunk", "Invalid file chunk size")
        with state["path"].open("r+b") as handle:
            handle.seek(offset)
            handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        with self.database.lock, self.database._connect() as conn:
            conn.execute("UPDATE upload_sessions SET received=? WHERE upload_id=?", (received, upload_id))
        return {"received": received, "size": state["size"]}

    def _start_upload(self, payload: dict[str, Any], user_id: int) -> dict[str, Any]:
        target = str(payload.get("target", ""))
        target_id = payload.get("target_id")
        name = Path(str(payload.get("file_name", "")).replace(chr(92), "/")).name.strip()
        mime = str(payload.get("mime_type", "application/octet-stream"))
        size = payload.get("size")
        sha256 = str(payload.get("sha256", "")).lower()
        if target not in {"chat", "group"} or type(target_id) is not int or target_id <= 0:
            raise AppError("invalid_target", "Invalid message target")
        if not name or name in {".", ".."} or len(name) > 255 or len(mime) > 128:
            raise AppError("invalid_file_name", "Invalid file name or type")
        if type(size) is not int or not 0 < size <= MAX_ATTACHMENT_SIZE:
            raise AppError("file_too_large", "Files are limited to 100 MB")
        if sha256 and not valid_hash(sha256):
            raise AppError("invalid_file_hash", "Invalid file hash")
        self.database.assert_attachment_target(user_id, target, target_id)
        upload_id = self._upload_id(payload.get("upload_id") or secrets.token_urlsafe(24))
        metadata = (target, target_id, name, mime, size, sha256)
        self.cleanup_uploads(collect_orphans=False)
        with self.database.lock, self.database._connect() as conn:
            done = conn.execute("SELECT * FROM completed_uploads WHERE upload_id=?", (upload_id,)).fetchone()
            active = conn.execute("SELECT * FROM upload_sessions WHERE upload_id=?", (upload_id,)).fetchone()
            if done or active:
                row = done or active
                expected = tuple(json.loads(done["metadata"])) if done else tuple(
                    active[key] for key in ("target", "target_id", "file_name", "mime_type", "size", "sha256"))
                if row["user_id"] != user_id or metadata != expected:
                    raise AppError("upload_id_conflict", "Upload identifier was already used")
                received = size if done else self._upload_state(upload_id, user_id)["received"]
                return {"upload_id": upload_id, "received": received, "chunk_size": UPLOAD_CHUNK_SIZE}
            count, pending = conn.execute(
                "SELECT COUNT(*), COALESCE(SUM(size),0) FROM upload_sessions WHERE user_id=?", (user_id,)
            ).fetchone()
            if count >= 4:
                raise AppError("too_many_uploads", "Finish or cancel existing uploads first")
            used = conn.execute(
                """SELECT COALESCE(SUM(size),0) FROM attachments
                   WHERE id IN (SELECT attachment_id FROM messages WHERE sender_id=? UNION
                                SELECT attachment_id FROM group_messages WHERE sender_id=?)""", (user_id, user_id)
            ).fetchone()[0]
            reserved = conn.execute("SELECT COALESCE(SUM(size),0) FROM upload_sessions").fetchone()[0]
            outstanding = conn.execute("SELECT COALESCE(SUM(size-received),0) FROM upload_sessions").fetchone()[0]
            global_used = conn.execute("SELECT COALESCE(SUM(size),0) FROM attachments").fetchone()[0]
            if (used + pending + size > 1024**3 or global_used + reserved + size > 16 * 1024**3
                    or shutil.disk_usage(self.file_root).free - outstanding - size
                    < DISK_HEADROOM + MAX_ATTACHMENT_SIZE):
                raise AppError("storage_limit", "Attachment storage quota exceeded")
            name = self._new_storage_name(conn)
            path = self._permanent_path(name).with_suffix(".part")
            with path.open("xb"):
                pass
            try:
                conn.execute("""INSERT INTO upload_sessions
                    (upload_id,user_id,target,target_id,file_name,mime_type,size,sha256,created_at,
                     storage_name,partial_name)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                             (upload_id, user_id, *metadata, now_iso(), name, path.name))
            except Exception:
                path.unlink(missing_ok=True)
                raise
        return {"upload_id": upload_id, "received": 0, "chunk_size": UPLOAD_CHUNK_SIZE}

    def _open_publication(self, upload_id: str, initial_name: str):
        name = initial_name
        for _ in range(8):
            final = self._permanent_path(name)
            with self.database.lock, self.database._connect() as conn:
                used = conn.execute("SELECT 1 FROM attachments WHERE storage_name=?", (name,)).fetchone()
            if used is None:
                try:
                    return final, final.open("xb")
                except FileExistsError:
                    pass
            # A crash can leave an uncommitted file here. Keep it untouched and
            # reserve a different path for this attempt; maintenance reclaims stale files.
            with self.database.lock, self.database._connect() as conn:
                name = self._new_storage_name(conn)
                conn.execute("UPDATE upload_sessions SET storage_name=? WHERE upload_id=?", (name, upload_id))
        raise AppError("storage_unavailable", "Could not reserve attachment storage")

    def _remove_uncommitted_publication(self, final: Path) -> None:
        try:
            with self.database.lock, self.database._connect() as conn:
                referenced = conn.execute("SELECT 1 FROM attachments WHERE storage_name=?",
                                          (final.name,)).fetchone()
            if referenced is None:
                final.unlink(missing_ok=True)
        except (OSError, sqlite3.Error):
            self.mailer.log("Could not remove uncommitted attachment file")

    def _finish_upload(self, upload_id: str, state: dict[str, Any], payload: dict[str, Any],
                       user_id: int) -> dict[str, Any]:
        size = state["size"]
        if state["received"] != size:
            raise AppError("upload_incomplete", "The file upload is incomplete")
        expected = state["sha256"] or str(payload.get("sha256", "")).lower()
        if not valid_hash(expected):
            raise AppError("invalid_file_hash", "Invalid file hash")
        partial = state["path"]
        final = None
        try:
            if shutil.disk_usage(self.file_root).free - size < DISK_HEADROOM:
                raise AppError("storage_limit", "Not enough space to publish the attachment")
            final, output = self._open_publication(upload_id, state["storage_name"])
            with output, partial.open("rb") as source:
                digest = hashlib.sha256()
                remaining = size
                while remaining:
                    chunk = source.read(min(UPLOAD_CHUNK_SIZE, remaining))
                    if not chunk:
                        break
                    digest.update(chunk)
                    output.write(chunk)
                    remaining -= len(chunk)
                actual = digest.hexdigest()
                if remaining or source.read(1) or not secrets.compare_digest(expected, actual):
                    raise AppError("file_hash_mismatch", "File integrity check failed")
                output.flush()
                os.fsync(output.fileno())
            if os.name == "posix":
                fd = os.open(self.file_root, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            create = (self.database.create_chat_attachment if state["target"] == "chat"
                      else self.database.create_group_attachment)
            with self.database.lock, self.database._connect() as conn:
                result = create(user_id, state["target_id"], state["file_name"], state["mime_type"],
                                size, actual, final.name, connection=conn)
                metadata = tuple(state[key] for key in ("target", "target_id", "file_name", "mime_type",
                                                        "size", "sha256"))
                conn.execute("INSERT INTO completed_uploads VALUES (?,?,?,?,?)",
                             (upload_id, user_id, json.dumps(metadata), json.dumps(result), now_iso()))
                conn.execute("DELETE FROM upload_sessions WHERE upload_id=?", (upload_id,))
        except Exception as exc:
            if final is not None:
                self._remove_uncommitted_publication(final)
            if isinstance(exc, OSError):
                if exc.errno in {errno.ENOSPC, errno.EDQUOT}:
                    raise AppError("storage_limit", "Not enough space to publish the attachment") from exc
                raise AppError("storage_unavailable", "Attachment could not be saved") from exc
            if isinstance(exc, AppError) and exc.code == "file_hash_mismatch":
                self._dispatch_upload("cancel_file_upload", {"upload_id": upload_id}, user_id)
            raise
        # The staging bytes are needed until the database transaction has committed.
        try:
            partial.unlink(missing_ok=True)
        except OSError:
            self.mailer.log("Could not remove committed attachment staging file")
        return result

    def _authenticated(self) -> dict[str, Any]:
        if self.user is None:
            raise AppError("authentication_required", "Sign in first")
        auth = self.user.get("auth_token")
        if self.transfer_token is not None:
            self.user = self.database.authenticate_transfer_token(self.transfer_token)
        elif auth:
            self.database.authenticate_auth_token(auth)
        return self.user

    def _account_token(self) -> str:
        token = self._authenticated().get("auth_token")
        if not isinstance(token, str) or not token:
            raise AppError("session_expired", "Session expired; sign in again")
        return token

    def _queue_recovery(self, username: object, email: object) -> None:
        if not isinstance(username, str) or not isinstance(email, str):
            return
        if len(username) > 64 or len(email) > 280:
            return
        username, email = username.strip(), email.strip().lower()
        try:
            self.database.limit_recovery_requests(username, email)
        except UnicodeError:
            return
        except AppError as error:
            if error.code == "rate_limited":
                return
            raise
        if not RECOVERY_MAIL_SLOTS.acquire(blocking=False):
            return

        def deliver() -> None:
            code = None
            try:
                details = self.database.issue_recovery_code(username, email)
                if details:
                    recipient, code = details
                    self.mailer.send_password_recovery(recipient, code)
            except Exception:
                if code is not None:
                    self.database.discard_recovery_code(code)
                self.mailer.log("Could not send password recovery email")
            finally:
                RECOVERY_MAIL_SLOTS.release()

        try:
            RECOVERY_MAIL_WORKERS.submit(deliver)
        except RuntimeError:
            RECOVERY_MAIL_SLOTS.release()

    def dispatch(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        # Used by the client to keep the encrypted Tor channel alive while
        # the user is waiting for a verification email or composing a reply.
        if action == "ping":
            return {"pong": True}
        if self.transfer_only:
            user = self._authenticated()
            if action == "release_transfer":
                if self.transfer_token:
                    self.database.revoke_transfer_token(self.transfer_token)
                self.user = None
                return {"released": True}
            permitted = (action in UPLOAD_ACTIONS and user["direction"] == "upload"
                         and payload.get("upload_id") == user["resource"])
            permitted = permitted or (action == "download_file_chunk" and user["direction"] == "download"
                                      and str(payload.get("attachment_id")) == user["resource"])
            if not permitted:
                raise AppError("transfer_scope", "Transfer grant does not cover this operation")
        if action == "authenticate_transfer":
            if self.user is not None:
                raise AppError("invalid_request", "Authenticate a fresh connection for file transfers")
            token = str(payload.get("token", ""))
            self.user = self.database.authenticate_transfer_token(token)
            self.transfer_token = token
            self.transfer_only = True
            return {"authenticated": True}
        if action == "issue_transfer_token":
            user = self._authenticated()
            direction = payload.get("direction")
            resource = payload.get("resource")
            if direction == "download" and type(resource) is int and resource > 0:
                self.database.get_attachment(int(user["id"]), resource)
            elif direction == "upload":
                resource = self._upload_id(resource)
            else:
                raise AppError("invalid_request", "Invalid transfer scope")
            token = self.database.create_transfer_token(str(user.get("auth_token", "")), direction, str(resource))
            return {"token": token}
        if action in UPLOAD_ACTIONS:
            user_id = int(self._authenticated()["id"])
            with self.database.upload_lock:
                return self._dispatch_upload(action, payload, user_id)
        if action == "download_file_chunk":
            user = self._authenticated()
            attachment_id = int(payload.get("attachment_id", 0))
            offset = int(payload.get("offset", 0))
            if offset < 0:
                raise AppError("invalid_offset", "Invalid file offset")
            metadata = self.database.get_attachment(int(user["id"]), attachment_id)
            if offset > int(metadata["size"]):
                raise AppError("invalid_offset", "Invalid file offset")
            path = self.file_root / str(metadata["storage_name"])
            if not path.is_file():
                raise AppError("file_not_found", "File data was not found")
            with path.open("rb") as handle:
                handle.seek(offset)
                chunk = handle.read(UPLOAD_CHUNK_SIZE)
            return {
                "attachment_id": attachment_id,
                "file_name": metadata["file_name"],
                "mime_type": metadata["mime_type"],
                "size": metadata["size"],
                "sha256": metadata["sha256"],
                "offset": offset,
                "next_offset": offset + len(chunk),
                "done": offset + len(chunk) >= int(metadata["size"]),
                "data": base64.b64encode(chunk).decode("ascii"),
            }
        if action == "register":
            token, code = self.database.begin_registration(
                str(payload.get("username", "")),
                str(payload.get("password", "")),
                str(payload.get("email", "")),
            )
            try:
                self.mailer.send_verification(str(payload.get("email", "")).strip().lower(), code)
            except Exception as exc:
                self.database.discard_registration(token)
                self.mailer.log(f"SMTP delivery failed ({type(exc).__name__})")
                raise AppError("email_delivery_failed", "Verification email could not be sent") from None
            return {"token": token, "expires_in": 900}
        if action == "verify_registration":
            return self.database.verify_registration(
                str(payload.get("token", "")), str(payload.get("code", ""))
            )
        if action == "login":
            self.user = self.database.login(
                str(payload.get("username", "")), str(payload.get("password", "")),
                payload.get("platform") if isinstance(payload.get("platform"), str) else "unknown",
            )
            return self.user
        if action == "resume_session":
            token = str(payload.get("token", ""))
            self.user = self.database.authenticate_auth_token(token)
            self.user["auth_token"] = token
            return self.user
        if action == "logout":
            user = self._authenticated()
            self.database.revoke_auth_token(str(user.get("auth_token", "")))
            self.user = None
            return {"logged_out": True}
        if action == "list_devices":
            return {"devices": self.database.list_devices(self._account_token())}
        if action == "terminate_device":
            token = self._account_token()
            target = payload.get("session_id")
            if not isinstance(target, str) or not re.fullmatch(r"[a-f0-9]{32}", target):
                raise AppError("invalid_session_id", "Invalid device session")
            self.database.terminate_device(token, target)
            return {"terminated": True}
        if action == "change_password":
            self.database.change_password(self._account_token(), payload.get("current_password"),
                                          payload.get("new_password"))
            self.user = None
            return {"changed": True}
        if action == "request_password_reset":
            self._queue_recovery(payload.get("username"), payload.get("email"))
            return {"accepted": True}
        if action == "reset_password":
            self.database.reset_password(payload.get("code"), payload.get("new_password"))
            self.user = None
            return {"changed": True}
        if action == "get_profile":
            return self.database.get_profile(int(self._authenticated()["id"]))
        if action == "update_profile":
            user = self._authenticated()
            name = payload.get("display_name")
            if not isinstance(name, str) or set(payload) - {"display_name", "avatar"}:
                raise AppError("invalid_profile", "Invalid profile settings")
            try:
                avatar = decode_avatar(payload["avatar"]) if payload.get("avatar") is not None else None
            except ValueError:
                raise AppError("invalid_avatar", "Invalid profile photo") from None
            return self.database.update_profile(int(user["id"]), name, replace_avatar="avatar" in payload, avatar=avatar)
        if action == "get_chat_avatars":
            user = self._authenticated()
            ids = payload.get("public_ids")
            if (not isinstance(ids, list) or not 1 <= len(ids) <= AVATAR_BATCH_SIZE
                    or any(not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", value)
                           for value in ids)):
                raise AppError("invalid_request", "Invalid chat avatar request")
            return {"avatars": self.database.chat_avatars(int(user["id"]), ids)}
        if action == "sync_head":
            user = self._authenticated()
            return {"head": self.database.sync_head(int(user["id"]))}
        if action == "list_chats":
            user = self._authenticated()
            return {"chats": self.database.list_chats(int(user["id"]))}
        if action == "mark_conversation":
            user = self._authenticated()
            delivered = payload.get("delivered_id")
            read = payload.get("read_id")
            return self.database.mark_conversation(
                int(user["id"]), str(payload.get("kind", "")),
                int(payload.get("conversation_id", 0)),
                int(delivered) if delivered is not None else None,
                int(read) if read is not None else None,
            )
        if action == "mark_delivered_batch":
            user = self._authenticated()
            return self.database.mark_delivered_batch(
                int(user["id"]), payload.get("receipts", []),
            )
        if action == "search_messages":
            user = self._authenticated()
            before = payload.get("before_id")
            try:
                return self.database.search_messages(
                    int(user["id"]), str(payload.get("kind", "")),
                    int(payload.get("conversation_id", 0)),
                    str(payload.get("query", "")),
                    int(before) if before is not None else None,
                    int(payload.get("limit", 30)),
                )
            except sqlite3.OperationalError as exc:
                if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
                    raise AppError("search_timeout", "Search took too long. Use a more specific query.") from None
                raise
        if action == "create_chat":
            user = self._authenticated()
            return self.database.create_chat(
                int(user["id"]),
                str(payload.get("peer_id", "")),
                str(payload.get("message", "")),
            )
        if action == "list_chat_requests":
            user = self._authenticated()
            return {"requests": self.database.list_chat_requests(int(user["id"]))}
        if action == "get_chat_request_messages":
            user = self._authenticated()
            raw_before = payload.get("before_id")
            return self.database.get_chat_request_messages(
                int(user["id"]), int(payload.get("request_id", 0)),
                int(raw_before) if raw_before is not None else None, int(payload.get("limit", 50))
            )
        if action == "send_chat_request_message":
            user = self._authenticated()
            return self.database.send_chat_request_message(
                int(user["id"]), int(payload.get("request_id", 0)), str(payload.get("message", "")),
                int(payload["reply_to_id"]) if payload.get("reply_to_id") is not None else None,
                str(payload["client_id"]) if payload.get("client_id") is not None else None,
            )
        if action == "respond_chat_request":
            user = self._authenticated()
            return self.database.respond_chat_request(
                int(user["id"]), int(payload.get("request_id", 0)), bool(payload.get("accept"))
            )
        if action == "create_group":
            user = self._authenticated()
            ids = payload.get("member_ids", [])
            if not isinstance(ids, list):
                raise AppError("invalid_request", "member_ids must be a list")
            return self.database.create_group(
                int(user["id"]), str(payload.get("name", "")), [str(value) for value in ids],
                str(payload.get("message", "")),
            )
        if action == "list_groups":
            user = self._authenticated()
            return {"groups": self.database.list_groups(int(user["id"]))}
        if action == "list_group_invites":
            user = self._authenticated()
            return {"invites": self.database.list_group_invites(int(user["id"]))}
        if action == "list_group_requests":
            user = self._authenticated()
            return {"requests": self.database.list_group_requests(int(user["id"]))}
        if action == "get_group_request_messages":
            user = self._authenticated()
            raw_before = payload.get("before_id")
            return self.database.get_group_request_messages(
                int(user["id"]), int(payload.get("group_id", 0)),
                int(raw_before) if raw_before is not None else None, int(payload.get("limit", 50))
            )
        if action == "list_group_members":
            user = self._authenticated()
            return {"members": self.database.list_group_members(int(user["id"]), int(payload.get("group_id", 0)))}
        if action == "respond_group_invite":
            user = self._authenticated()
            return self.database.respond_group_invite(
                int(user["id"]), int(payload.get("invite_id", 0)), bool(payload.get("accept"))
            )
        if action == "add_group_members":
            user = self._authenticated()
            ids = payload.get("member_ids", [])
            if not isinstance(ids, list):
                raise AppError("invalid_request", "member_ids must be a list")
            return self.database.add_group_members(
                int(user["id"]), int(payload.get("group_id", 0)), [str(value) for value in ids]
            )
        if action in {"send_group_message", "send_group_invitation_message"}:
            user = self._authenticated()
            return self.database.send_group_message(
                int(user["id"]), int(payload.get("group_id", 0)), str(payload.get("message", "")),
                int(payload["reply_to_id"]) if payload.get("reply_to_id") is not None else None,
                str(payload["client_id"]) if payload.get("client_id") is not None else None,
                invitation=action == "send_group_invitation_message",
            )
        if action == "get_group_messages":
            user = self._authenticated()
            raw_before = payload.get("before_id")
            return self.database.get_group_messages(
                int(user["id"]), int(payload.get("group_id", 0)),
                int(raw_before) if raw_before is not None else None, int(payload.get("limit", 50))
            )
        if action == "send_message":
            user = self._authenticated()
            return self.database.send_message(
                int(user["id"]),
                int(payload.get("chat_id", 0)),
                str(payload.get("message", "")),
                int(payload["reply_to_id"]) if payload.get("reply_to_id") is not None else None,
                str(payload["client_id"]) if payload.get("client_id") is not None else None,
            )
        if action == "delete_message":
            user = self._authenticated()
            result = self.database.delete_message(
                int(user["id"]), str(payload.get("kind", "")),
                int(payload.get("conversation_id", 0)), int(payload.get("message_id", 0)),
                payload.get("for_everyone") is True,
            )
            if result.get("storage_name"):
                (self.file_root / str(result["storage_name"])).unlink(missing_ok=True)
            return {"deleted": True, "for_everyone": result["for_everyone"]}
        if action == "get_messages":
            user = self._authenticated()
            raw_before = payload.get("before_id")
            return self.database.get_messages(
                int(user["id"]),
                int(payload.get("chat_id", 0)),
                int(raw_before) if raw_before is not None else None,
                int(payload.get("limit", 50)),
            )
        raise AppError("unknown_action", f"Unknown action: {action}")

