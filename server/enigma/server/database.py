from __future__ import annotations

import hashlib
import time
import re
import secrets
import sqlite3
import threading
import unicodedata
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Iterator

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from enigma.common.profile import AVATAR_BYTES, DISPLAY_NAME_LENGTH, encode_avatar


MAX_ATTACHMENT_SIZE = 100 * 1024 * 1024


def now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class AppError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class Database:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.lock = threading.RLock()
        self.passwords = PasswordHasher(
            time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16
        )
        self.argon_slots = threading.BoundedSemaphore(2)
        self.upload_lock = threading.RLock()
        self._initialize()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.create_function("py_casefold", 1, lambda value: str(value or "").casefold(), deterministic=True)
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA secure_delete = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _initialize(self) -> None:
        with self.lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    public_id TEXT NOT NULL UNIQUE,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    email TEXT NOT NULL COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pending_registrations (
                    token TEXT PRIMARY KEY,
                    username TEXT NOT NULL COLLATE NOCASE,
                    email TEXT NOT NULL COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    code_hash TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS transfer_sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_transfer_sessions_user
                    ON transfer_sessions(user_id, expires_at);
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id, expires_at);
                CREATE TABLE IF NOT EXISTS account_devices (
                    auth_hash TEXT PRIMARY KEY REFERENCES auth_sessions(token_hash) ON DELETE CASCADE,
                    session_id TEXT NOT NULL UNIQUE,
                    platform TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS password_recovery (
                    code_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_password_recovery_user ON password_recovery(user_id);
                CREATE TABLE IF NOT EXISTS chats (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_low INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    user_high INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL,
                    UNIQUE(user_low, user_high),
                    CHECK(user_low < user_high)
                );
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    chat_id INTEGER NOT NULL REFERENCES chats(id) ON DELETE CASCADE,
                    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    body TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_messages_chat_id
                    ON messages(chat_id, id DESC);
                CREATE TABLE IF NOT EXISTS chat_requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    requester_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    recipient_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    first_message TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    UNIQUE(requester_id, recipient_id, status)
                );
                CREATE INDEX IF NOT EXISTS idx_chat_requests_recipient
                    ON chat_requests(recipient_id, status, id DESC);
                CREATE TABLE IF NOT EXISTS chat_request_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id INTEGER NOT NULL REFERENCES chat_requests(id) ON DELETE CASCADE,
                    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    body TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_chat_request_messages
                    ON chat_request_messages(request_id, id DESC);
                CREATE TABLE IF NOT EXISTS attachments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    file_name TEXT NOT NULL,
                    mime_type TEXT NOT NULL,
                    size INTEGER NOT NULL CHECK(size > 0 AND size <= 104857600),
                    sha256 TEXT NOT NULL,
                    storage_name TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS groups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS group_members (
                    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    role TEXT NOT NULL DEFAULT 'member',
                    joined_at TEXT NOT NULL,
                    PRIMARY KEY(group_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS group_invites (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
                    inviter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    invitee_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    UNIQUE(group_id, invitee_id, status)
                );
                CREATE TABLE IF NOT EXISTS group_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
                    sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    body TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_group_messages
                    ON group_messages(group_id, id DESC);
                CREATE TABLE IF NOT EXISTS conversation_receipts (
                    kind TEXT NOT NULL CHECK(kind IN ('chat', 'group', 'chat_request', 'group_request')),
                    conversation_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    delivered_id INTEGER NOT NULL DEFAULT 0,
                    read_id INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(kind, conversation_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS hidden_messages (
                    kind TEXT NOT NULL CHECK(kind IN ('chat', 'group', 'chat_request')),
                    message_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    PRIMARY KEY(kind, message_id, user_id)
                );
                CREATE TABLE IF NOT EXISTS client_message_ids (
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    client_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    conversation_id INTEGER NOT NULL,
                    message_id INTEGER NOT NULL,
                    body_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY(user_id, client_id)
                );
                CREATE TABLE IF NOT EXISTS upload_sessions (
                    upload_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    target TEXT NOT NULL,
                    target_id INTEGER NOT NULL,
                    file_name TEXT NOT NULL,
                    mime_type TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    received INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                """
            )
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS auth_limits (
                    scope TEXT NOT NULL, entry TEXT NOT NULL, window INTEGER NOT NULL,
                    attempts INTEGER NOT NULL, PRIMARY KEY(scope, entry)
                );
                CREATE TABLE IF NOT EXISTS group_invite_notes (
                    group_id INTEGER NOT NULL, invitee_id INTEGER NOT NULL,
                    id INTEGER NOT NULL, sender_id INTEGER NOT NULL, body TEXT NOT NULL,
                    created_at TEXT NOT NULL, PRIMARY KEY(group_id, invitee_id, id)
                );
                CREATE TABLE IF NOT EXISTS scoped_transfers (
                    token_hash TEXT PRIMARY KEY, auth_hash TEXT NOT NULL
                        REFERENCES auth_sessions(token_hash) ON DELETE CASCADE,
                    direction TEXT NOT NULL, resource TEXT NOT NULL, expires_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS completed_uploads (
                    upload_id TEXT PRIMARY KEY, user_id INTEGER NOT NULL,
                    metadata TEXT NOT NULL, result TEXT NOT NULL, completed_at TEXT NOT NULL
                );
            """)
            upload_columns = {row[1] for row in conn.execute("PRAGMA table_info(upload_sessions)")}
            for column in ("storage_name", "partial_name"):
                if column not in upload_columns:
                    conn.execute(f"ALTER TABLE upload_sessions ADD COLUMN {column} TEXT")
            conn.execute("""CREATE UNIQUE INDEX IF NOT EXISTS unique_upload_storage
                            ON upload_sessions(storage_name) WHERE storage_name IS NOT NULL""")
            message_columns = {row[1] for row in conn.execute("PRAGMA table_info(messages)")}
            if "attachment_id" not in message_columns:
                conn.execute(
                    "ALTER TABLE messages ADD COLUMN attachment_id INTEGER REFERENCES attachments(id)"
                )
            for table in ("messages", "group_messages", "chat_request_messages"):
                columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
                if "reply_to_id" not in columns:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN reply_to_id INTEGER")
            group_message_columns = {
                row[1] for row in conn.execute("PRAGMA table_info(group_messages)")
            }
            if "attachment_id" not in group_message_columns:
                conn.execute(
                    "ALTER TABLE group_messages ADD COLUMN attachment_id INTEGER REFERENCES attachments(id)"
                )
            conn.execute(
                """
                INSERT INTO chat_request_messages(request_id, sender_id, body, created_at)
                SELECT r.id, r.requester_id, r.first_message, r.created_at
                FROM chat_requests r
                WHERE r.status = 'pending' AND NOT EXISTS (
                    SELECT 1 FROM chat_request_messages m WHERE m.request_id = r.id
                )
                """
            )
            # The legacy email-constraint migration opens its own transaction.
            # Commit schema/backfill work first so existing databases migrate cleanly.
            conn.commit()
            self._migrate_email_uniqueness(conn)
            conn.execute("""INSERT OR IGNORE INTO account_devices
                SELECT token_hash, lower(hex(randomblob(16))), 'unknown',
                       strftime('%Y-%m-%dT%H:%M:%S+00:00', expires_at, '-12 hours'), ''
                FROM auth_sessions WHERE expires_at > ?""", (now_iso(),))
            conn.execute(f"""CREATE TABLE IF NOT EXISTS user_profiles (
                            user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                            display_name TEXT NOT NULL DEFAULT '',
                            avatar BLOB CHECK(avatar IS NULL OR length(avatar) = {AVATAR_BYTES}),
                            avatar_revision TEXT NOT NULL DEFAULT ''
                            )""")
            self._install_revision_tracking(conn)

    @staticmethod
    def _migrate_email_uniqueness(conn: sqlite3.Connection) -> None:
        """Remove the legacy UNIQUE(email) constraint without losing users or chats."""
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'"
        ).fetchone()
        table_sql = str(row[0]) if row and row[0] else ""
        if not re.search(r"\bemail\s+TEXT\s+NOT\s+NULL\s+UNIQUE\b", table_sql, re.IGNORECASE):
            return

        # SQLite cannot drop a column constraint in place. Creating a replacement
        # table keeps all existing integer IDs and leaves foreign-key declarations
        # in the other tables pointing at the final table name, `users`.
        conn.execute("PRAGMA foreign_keys = OFF")
        try:
            conn.execute("BEGIN")
            conn.execute("DROP TABLE IF EXISTS users_email_unique_migration")
            conn.execute(
                """
                CREATE TABLE users_email_unique_migration (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    public_id TEXT NOT NULL UNIQUE,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    email TEXT NOT NULL COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                INSERT INTO users_email_unique_migration
                    (id, public_id, username, email, password_hash, created_at)
                SELECT id, public_id, username, email, password_hash, created_at
                FROM users
                """
            )
            conn.execute("DROP TABLE users")
            conn.execute("ALTER TABLE users_email_unique_migration RENAME TO users")
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.execute("PRAGMA foreign_keys = ON")

    @staticmethod
    def _validate_registration(username: str, password: str, email: str) -> None:
        if not (3 <= len(username) <= 32) or not all(
            ch.isalnum() or ch in "_.-" for ch in username
        ):
            raise AppError(
                "invalid_username",
                "Username must be 3-32 characters: letters, digits, _, . or -",
            )
        Database._validate_new_password(password)
        if len(email) > 254 or "@" not in email or email.startswith("@"):
            raise AppError("invalid_email", "Enter a valid email address")

    @staticmethod
    def _validate_new_password(password: str) -> None:
        if not isinstance(password, str) or not 10 <= len(password) <= 256:
            raise AppError("invalid_password", "Password must be 10-256 characters")

    def _limit_auth(self, limits: tuple[tuple[str, str, int, int], ...]) -> None:
        current = int(time.time())
        with self.lock, self._connect() as conn:
            conn.execute("DELETE FROM auth_limits WHERE window < ?", (current - 3600,))
            for scope, entry, duration, maximum in limits:
                row = conn.execute("SELECT window, attempts FROM auth_limits WHERE scope=? AND entry=?",
                                   (scope, entry)).fetchone()
                if row and row["window"] + duration > current:
                    if row["attempts"] >= maximum:
                        raise AppError("rate_limited", "Too many attempts. Try again later.")
                    conn.execute("UPDATE auth_limits SET attempts=attempts+1 WHERE scope=? AND entry=?",
                                 (scope, entry))
                else:
                    conn.execute("INSERT OR REPLACE INTO auth_limits VALUES (?, ?, ?, 1)",
                                 (scope, entry, current))

    @contextmanager
    def _argon_budget(self):
        if not self.argon_slots.acquire(blocking=False):
            raise AppError("busy", "Authentication is busy. Try again shortly.")
        try:
            yield
        finally:
            self.argon_slots.release()

    def begin_registration(self, username: str, password: str, email: str) -> tuple[str, str]:
        username, email = username.strip(), email.strip().lower()
        self._validate_registration(username, password, email)
        if any(ch.isspace() or ch in ",;<>" for ch in email) or email.count("@") != 1 or email.endswith("@"):
            raise AppError("invalid_email", "Enter a valid email address")
        self._limit_auth((("register_total", "", 60, 12),
                          ("register_name", username.casefold(), 900, 3),
                          ("register_email", hashlib.sha256(email.encode()).hexdigest(), 900, 3)))
        with self.lock, self._connect() as conn:
            conn.execute("DELETE FROM pending_registrations WHERE expires_at <= ?", (now_iso(),))
            if conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                raise AppError("already_exists", "Username is already registered")
        with self._argon_budget():
            password_hash = self.passwords.hash(password)
        token = secrets.token_urlsafe(24)
        code = f"{secrets.randbelow(1_000_000):06d}"
        expires = (datetime.now(UTC) + timedelta(minutes=15)).isoformat(timespec="seconds")
        with self.lock, self._connect() as conn:
            if conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                raise AppError("already_exists", "Username is already registered")
            conn.execute(
                """INSERT INTO pending_registrations
                   (token, username, email, password_hash, code_hash, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (token, username, email, password_hash, hashlib.sha256((token + code).encode()).hexdigest(), expires),
            )
        return token, code

    def discard_registration(self, token: str) -> None:
        with self.lock, self._connect() as conn:
            conn.execute("DELETE FROM pending_registrations WHERE token=?", (token,))

    def verify_registration(self, token: str, code: str) -> dict[str, Any]:
        with self.lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM pending_registrations WHERE token = ?", (token,)
            ).fetchone()
            if not row:
                raise AppError("invalid_code", "Registration request was not found")
            if datetime.fromisoformat(row["expires_at"]) < datetime.now(UTC):
                conn.execute("DELETE FROM pending_registrations WHERE token = ?", (token,))
                conn.commit()
                raise AppError("expired_code", "Verification code expired")
            if row["attempts"] >= 5:
                conn.execute("DELETE FROM pending_registrations WHERE token = ?", (token,))
                conn.commit()
                raise AppError("too_many_attempts", "Request a new verification code")
            actual = hashlib.sha256((token + code.strip()).encode()).hexdigest()
            if not secrets.compare_digest(actual, row["code_hash"]):
                conn.execute(
                    "UPDATE pending_registrations SET attempts = attempts + 1 WHERE token = ?",
                    (token,),
                )
                conn.commit()
                raise AppError("invalid_code", "Incorrect verification code")
            public_id = secrets.token_urlsafe(9)
            created = now_iso()
            try:
                cursor = conn.execute(
                    """INSERT INTO users(public_id, username, email, password_hash, created_at)
                       VALUES (?, ?, ?, ?, ?)""",
                    (public_id, row["username"], row["email"], row["password_hash"], created),
                )
            except sqlite3.IntegrityError as exc:
                conn.execute("DELETE FROM pending_registrations WHERE token = ?", (token,))
                conn.commit()
                raise AppError("already_exists", "Username is already registered") from exc
            conn.execute("DELETE FROM pending_registrations WHERE token = ?", (token,))
            return {
                "id": cursor.lastrowid,
                "public_id": public_id,
                "username": row["username"],
            }

    def login(self, username: str, password: str, platform: str = "unknown") -> dict[str, Any]:
        username = username.strip()
        if not 3 <= len(username) <= 32 or not 1 <= len(password) <= 256:
            raise AppError("bad_credentials", "Incorrect username or password")
        self._limit_auth((("login_total", "", 60, 60), ("login_name", username.casefold(), 60, 8)))
        with self.lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if not row:
            raise AppError("bad_credentials", "Incorrect username or password")
        with self._argon_budget():
            try:
                self.passwords.verify(row["password_hash"], password)
            except VerifyMismatchError:
                raise AppError("bad_credentials", "Incorrect username or password") from None
            new_hash = self.passwords.hash(password) if self.passwords.check_needs_rehash(row["password_hash"]) else None
        with self.lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            current = conn.execute("SELECT password_hash FROM users WHERE id=?", (row["id"],)).fetchone()
            if not current or current["password_hash"] != row["password_hash"]:
                raise AppError("bad_credentials", "Incorrect username or password")
            if new_hash:
                conn.execute("UPDATE users SET password_hash=? WHERE id=?", (new_hash, row["id"]))
            token = self._insert_session(conn, row["id"], platform)
        return {"id": row["id"], "public_id": row["public_id"], "username": row["username"], "auth_token": token}

    def revoke_auth_token(self, token: str) -> None:
        with self.lock, self._connect() as conn:
            conn.execute("DELETE FROM auth_sessions WHERE token_hash=?",
                         (hashlib.sha256(token.encode()).hexdigest(),))

    def create_transfer_token(self, auth_token: str, direction: str, resource: str) -> str:
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        auth_hash = hashlib.sha256(auth_token.encode()).hexdigest()
        expires = (datetime.now(UTC) + timedelta(minutes=15)).isoformat(timespec="seconds")
        with self.lock, self._connect() as conn:
            conn.execute("DELETE FROM scoped_transfers WHERE expires_at <= ?", (now_iso(),))
            valid = conn.execute("SELECT 1 FROM auth_sessions WHERE token_hash=? AND expires_at>?",
                                 (auth_hash, now_iso())).fetchone()
            if not valid:
                raise AppError("session_expired", "Session expired; sign in again")
            count = conn.execute("SELECT COUNT(*) FROM scoped_transfers WHERE auth_hash=?", (auth_hash,)).fetchone()[0]
            if count >= 32:
                raise AppError("busy", "Too many active file transfers")
            conn.execute("INSERT INTO scoped_transfers VALUES (?,?,?,?,?)",
                         (token_hash, auth_hash, direction, resource, expires))
        return token

    def revoke_transfer_token(self, token: str) -> None:
        with self.lock, self._connect() as conn:
            conn.execute("DELETE FROM scoped_transfers WHERE token_hash=?",
                         (hashlib.sha256(token.encode()).hexdigest(),))

    def create_auth_token(self, user_id: int) -> str:
        with self.lock, self._connect() as conn:
            return self._insert_session(conn, user_id, "unknown")

    @staticmethod
    def _insert_session(conn: sqlite3.Connection, user_id: int, platform: str) -> str:
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = datetime.now(UTC)
        started = now.isoformat(timespec="seconds")
        expires = (now + timedelta(hours=12)).isoformat(timespec="seconds")
        platform = platform if platform in ("windows", "android") else "unknown"
        conn.execute("DELETE FROM auth_sessions WHERE expires_at <= ?", (started,))
        conn.execute("INSERT INTO auth_sessions VALUES (?, ?, ?)", (token_hash, user_id, expires))
        conn.execute("INSERT INTO account_devices VALUES (?, ?, ?, ?, ?)",
                     (token_hash, secrets.token_hex(16), platform, started, started))
        return token

    def authenticate_auth_token(self, token: str) -> dict[str, Any]:
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = now_iso()
        with self.lock, self._connect() as conn:
            row = conn.execute(
                """SELECT u.id, u.public_id, u.username, d.last_seen FROM auth_sessions s
                   JOIN users u ON u.id=s.user_id
                   LEFT JOIN account_devices d ON d.auth_hash=s.token_hash
                   WHERE s.token_hash=? AND s.expires_at>?""",
                (token_hash, now),
            ).fetchone()
            if not row:
                raise AppError("session_expired", "Session expired; sign in again")
            stale = (datetime.now(UTC) - timedelta(minutes=1)).isoformat(timespec="seconds")
            if not row["last_seen"] or row["last_seen"] < stale:
                conn.execute("""INSERT INTO account_devices VALUES (?, ?, 'unknown', '', ?)
                    ON CONFLICT(auth_hash) DO UPDATE SET last_seen=excluded.last_seen""",
                    (token_hash, secrets.token_hex(16), now))
            return {key: row[key] for key in ("id", "public_id", "username")}

    @staticmethod
    def _session_owner(conn: sqlite3.Connection, token_hash: str) -> int:
        row = conn.execute("SELECT user_id FROM auth_sessions WHERE token_hash=? AND expires_at>?",
                           (token_hash, now_iso())).fetchone()
        if not row:
            raise AppError("session_expired", "Session expired; sign in again")
        return int(row["user_id"])

    def list_devices(self, token: str) -> list[dict[str, Any]]:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self.lock, self._connect() as conn:
            user_id = self._session_owner(conn, token_hash)
            rows = conn.execute("""SELECT d.session_id, d.platform, d.started_at, d.last_seen,
                       s.expires_at, d.auth_hash=? AS is_current
                FROM account_devices d JOIN auth_sessions s ON s.token_hash=d.auth_hash
                WHERE s.user_id=? AND s.expires_at>? ORDER BY is_current DESC, d.last_seen DESC""",
                (token_hash, user_id, now_iso())).fetchall()
        return [{**dict(row), "is_current": bool(row["is_current"])} for row in rows]

    def terminate_device(self, token: str, session_id: str) -> None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self.lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            user_id = self._session_owner(conn, token_hash)
            conn.execute("""DELETE FROM auth_sessions WHERE user_id=? AND token_hash<>?
                AND token_hash=(SELECT auth_hash FROM account_devices WHERE session_id=?)""",
                (user_id, token_hash, session_id))

    def change_password(self, token: str, current_password: str, new_password: str) -> None:
        self._validate_new_password(new_password)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self.lock, self._connect() as conn:
            user_id = self._session_owner(conn, token_hash)
            old_hash = conn.execute("SELECT password_hash FROM users WHERE id=?", (user_id,)).fetchone()[0]
        self._limit_auth((("password_change", str(user_id), 900, 8),))
        if not isinstance(current_password, str) or not 1 <= len(current_password) <= 256:
            raise AppError("bad_credentials", "Incorrect current password")
        with self._argon_budget():
            try:
                self.passwords.verify(old_hash, current_password)
            except VerifyMismatchError:
                raise AppError("bad_credentials", "Incorrect current password") from None
            new_hash = self.passwords.hash(new_password)
        with self.lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            self._session_owner(conn, token_hash)
            changed = conn.execute("UPDATE users SET password_hash=? WHERE id=? AND password_hash=?",
                                   (new_hash, user_id, old_hash)).rowcount
            if not changed:
                raise AppError("session_expired", "Session expired; sign in again")
            self._invalidate_account_sessions(conn, user_id)

    @staticmethod
    def _invalidate_account_sessions(conn: sqlite3.Connection, user_id: int) -> None:
        conn.execute("DELETE FROM password_recovery WHERE user_id=?", (user_id,))
        conn.execute("DELETE FROM auth_sessions WHERE user_id=?", (user_id,))

    def limit_recovery_requests(self, username: str, email: str) -> None:
        name_key = hashlib.sha256(username.casefold().encode()).hexdigest()
        mail_key = hashlib.sha256(email.encode()).hexdigest()
        self._limit_auth((("recovery_total", "", 60, 16), ("recovery_name", name_key, 900, 3),
                          ("recovery_mail", mail_key, 900, 4)))

    def issue_recovery_code(self, username: str, email: str) -> tuple[str, str] | None:
        if not 3 <= len(username) <= 32 or not 3 <= len(email) <= 254:
            return None
        code = secrets.token_urlsafe(24)
        digest = hashlib.sha256(code.encode()).hexdigest()
        expires = (datetime.now(UTC) + timedelta(minutes=15)).isoformat(timespec="seconds")
        with self.lock, self._connect() as conn:
            row = conn.execute("SELECT id, email FROM users WHERE username=? AND email=?",
                               (username, email)).fetchone()
            if not row:
                return None
            conn.execute("DELETE FROM password_recovery WHERE expires_at<=?", (now_iso(),))
            count = conn.execute("SELECT COUNT(*) FROM password_recovery WHERE user_id=?", (row["id"],)).fetchone()[0]
            if count >= 3:
                return None
            conn.execute("INSERT INTO password_recovery VALUES (?, ?, ?)", (digest, row["id"], expires))
            return row["email"], code

    def discard_recovery_code(self, code: str) -> None:
        with self.lock, self._connect() as conn:
            conn.execute("DELETE FROM password_recovery WHERE code_hash=?", (hashlib.sha256(code.encode()).hexdigest(),))

    def reset_password(self, code: str, password: str) -> None:
        self._validate_new_password(password)
        self._limit_auth((("recovery_confirm", "", 60, 60),))
        bad_code = AppError("invalid_recovery_code", "Recovery code is invalid or has expired")
        if not isinstance(code, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32}", code):
            raise bad_code
        digest = hashlib.sha256(code.encode()).hexdigest()
        with self.lock, self._connect() as conn:
            row = conn.execute("SELECT user_id FROM password_recovery WHERE code_hash=? AND expires_at>?",
                               (digest, now_iso())).fetchone()
            if not row:
                raise bad_code
            user_id = row["user_id"]
        with self._argon_budget():
            password_hash = self.passwords.hash(password)
        with self.lock, self._connect() as conn:
            consumed = conn.execute("DELETE FROM password_recovery WHERE code_hash=? AND expires_at>?",
                                    (digest, now_iso())).rowcount
            if not consumed:
                raise bad_code
            conn.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash, user_id))
            self._invalidate_account_sessions(conn, user_id)

    def authenticate_transfer_token(self, token: str) -> dict[str, Any]:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        now = now_iso()
        with self.lock, self._connect() as conn:
            row = conn.execute(
                """SELECT u.id, u.public_id, u.username, s.direction, s.resource
                   FROM scoped_transfers s JOIN auth_sessions a ON a.token_hash=s.auth_hash
                   JOIN users u ON u.id=a.user_id
                   WHERE s.token_hash=? AND s.expires_at>? AND a.expires_at>?""",
                (token_hash, now, now),
            ).fetchone()
            if not row:
                raise AppError("invalid_transfer_token", "Transfer grant expired or was revoked")
            return dict(row)

    @staticmethod
    def _install_revision_tracking(conn: sqlite3.Connection) -> None:
        conn.execute("""CREATE TABLE IF NOT EXISTS user_revisions (
                         user_id INTEGER PRIMARY KEY, revision INTEGER NOT NULL)""")
        chats = "SELECT user_low AS user_id FROM chats WHERE id={id} UNION SELECT user_high FROM chats WHERE id={id}"
        groups = "SELECT user_id FROM group_members WHERE group_id={id}"
        requests = ("SELECT requester_id AS user_id FROM chat_requests WHERE id={id} "
                    "UNION SELECT recipient_id FROM chat_requests WHERE id={id}")
        audience = {
            "chats": "SELECT {r}.user_low AS user_id UNION SELECT {r}.user_high",
            "messages": chats.replace("{id}", "{r}.chat_id"),
            "chat_requests": "SELECT {r}.requester_id AS user_id UNION SELECT {r}.recipient_id",
            "chat_request_messages": requests.replace("{id}", "{r}.request_id"),
            "group_members": groups.replace("{id}", "{r}.group_id") + " UNION SELECT {r}.user_id",
            "group_messages": groups.replace("{id}", "{r}.group_id"),
            "group_invites": "SELECT {r}.inviter_id AS user_id UNION SELECT {r}.invitee_id",
            "user_profiles": (
                "SELECT {r}.user_id AS user_id "
                "UNION SELECT user_low FROM chats WHERE user_high={r}.user_id "
                "UNION SELECT user_high FROM chats WHERE user_low={r}.user_id "
                "UNION SELECT members.user_id FROM group_members members "
                "JOIN group_members mine ON mine.group_id=members.group_id "
                "WHERE mine.user_id={r}.user_id"
            ),
            "group_invite_notes": "SELECT {r}.sender_id AS user_id UNION SELECT {r}.invitee_id",
            "hidden_messages": "SELECT {r}.user_id AS user_id",
            "conversation_receipts": (
                "SELECT {r}.user_id AS user_id "
                "UNION SELECT user_low FROM chats WHERE {r}.kind='chat' AND id={r}.conversation_id "
                "UNION SELECT user_high FROM chats WHERE {r}.kind='chat' AND id={r}.conversation_id "
                "UNION SELECT user_id FROM group_members WHERE {r}.kind='group' AND group_id={r}.conversation_id "
                "UNION SELECT inviter_id FROM group_invites WHERE {r}.kind='group_request' AND group_id={r}.conversation_id "
                "UNION SELECT requester_id FROM chat_requests WHERE {r}.kind='chat_request' AND id={r}.conversation_id "
                "UNION SELECT recipient_id FROM chat_requests WHERE {r}.kind='chat_request' AND id={r}.conversation_id"
            ),
        }
        for table, selection in audience.items():
            for event, row in (("INSERT", "NEW"), ("UPDATE", "NEW"), ("DELETE", "OLD")):
                conn.execute(f"""CREATE TRIGGER IF NOT EXISTS rev_{table}_{event.lower()}
                    AFTER {event} ON {table} BEGIN
                    INSERT INTO user_revisions(user_id, revision)
                    SELECT user_id, 1 FROM ({selection.format(r=row)}) WHERE user_id IS NOT NULL
                    ON CONFLICT(user_id) DO UPDATE SET revision=revision+1;
                    END""")

    def sync_head(self, user_id: int) -> str:
        with self.lock, self._connect() as conn:
            row = conn.execute("SELECT revision FROM user_revisions WHERE user_id=?", (user_id,)).fetchone()
            return str(row["revision"] if row else 0)

    def _assert_chat_member(
        self, conn: sqlite3.Connection, chat_id: int, user_id: int
    ) -> sqlite3.Row:
        chat = conn.execute(
            "SELECT * FROM chats WHERE id = ? AND (user_low = ? OR user_high = ?)",
            (chat_id, user_id, user_id),
        ).fetchone()
        if not chat:
            raise AppError("not_found", "Chat was not found")
        return chat

    def _conversation_access(
        self, conn: sqlite3.Connection, kind: str, conversation_id: int, user_id: int
    ) -> tuple[str, str]:
        if kind == "chat":
            self._assert_chat_member(conn, conversation_id, user_id)
            return "messages", "chat_id"
        if kind == "group":
            self._assert_group_member(conn, conversation_id, user_id)
            return "group_messages", "group_id"
        if kind == "chat_request":
            row = conn.execute(
                """SELECT 1 FROM chat_requests WHERE id = ? AND status = 'pending'
                   AND (requester_id = ? OR recipient_id = ?)""",
                (conversation_id, user_id, user_id),
            ).fetchone()
            if not row:
                raise AppError("not_found", "Chat request was not found")
            return "chat_request_messages", "request_id"
        if kind == "group_request":
            self._assert_group_request_access(conn, user_id, conversation_id)
            return "group_messages", "group_id"
        raise AppError("invalid_kind", "Unknown conversation type")

    @staticmethod
    def _message_kind(kind: str) -> str:
        return "group" if kind == "group_request" else kind

    @staticmethod
    def _assert_reply_target(
        conn: sqlite3.Connection, table: str, column: str, conversation_id: int,
        user_id: int, reply_to_id: int | None,
    ) -> None:
        if reply_to_id is None:
            return
        if reply_to_id <= 0 or not conn.execute(
            f"""SELECT 1 FROM {table} m WHERE m.id = ? AND m.{column} = ?
                AND NOT EXISTS (SELECT 1 FROM hidden_messages h
                    WHERE h.kind = ? AND h.message_id = m.id AND h.user_id = ?)""",
            (reply_to_id, conversation_id,
             {"messages": "chat", "group_messages": "group", "chat_request_messages": "chat_request"}[table], user_id),
        ).fetchone():
            raise AppError("invalid_reply", "The replied-to message is unavailable")

    def delete_message(
        self, user_id: int, kind: str, conversation_id: int,
        message_id: int, for_everyone: bool,
    ) -> dict[str, Any]:
        with self.lock, self._connect() as conn:
            table, column = self._conversation_access(conn, kind, conversation_id, user_id)
            if self._incoming_group_request(conn, kind, conversation_id, user_id):
                if not any(note["id"] == message_id for note in self._invitation_messages(conn, user_id, conversation_id)):
                    raise AppError("message_not_found", "Message was not found")
            attachment_field = "NULL AS attachment_id" if table == "chat_request_messages" else "attachment_id"
            message = conn.execute(
                f"SELECT sender_id, {attachment_field} FROM {table} WHERE id = ? AND {column} = ?",
                (message_id, conversation_id),
            ).fetchone()
            if not message:
                raise AppError("message_not_found", "Message was not found")
            stored_kind = self._message_kind(kind)
            if not for_everyone:
                conn.execute(
                    "INSERT OR IGNORE INTO hidden_messages(kind, message_id, user_id) VALUES (?, ?, ?)",
                    (stored_kind, message_id, user_id),
                )
                return {"deleted": True, "for_everyone": False}
            if int(message["sender_id"]) != user_id:
                raise AppError("forbidden", "Only the sender can delete a message for everyone")
            if kind == "chat_request":
                first = conn.execute(
                    "SELECT MIN(id) FROM chat_request_messages WHERE request_id = ?",
                    (conversation_id,),
                ).fetchone()[0]
                if message_id == first:
                    conn.execute(
                        "UPDATE chat_requests SET first_message = '' WHERE id = ?",
                        (conversation_id,),
                    )
            storage_name = None
            if message["attachment_id"] is not None:
                attachment = conn.execute(
                    "SELECT storage_name FROM attachments WHERE id = ?",
                    (message["attachment_id"],),
                ).fetchone()
                storage_name = str(attachment["storage_name"]) if attachment else None
            conn.execute(f"DELETE FROM {table} WHERE id = ? AND {column} = ?", (message_id, conversation_id))
            if table == "group_messages":
                conn.execute("DELETE FROM group_invite_notes WHERE id=? AND group_id=?", (message_id, conversation_id))
            conn.execute(
                "DELETE FROM hidden_messages WHERE kind = ? AND message_id = ?",
                (stored_kind, message_id),
            )
            if message["attachment_id"] is not None:
                conn.execute("DELETE FROM attachments WHERE id = ?", (message["attachment_id"],))
            return {"deleted": True, "for_everyone": True, "storage_name": storage_name}

    @staticmethod
    def _add_reply_previews(
        conn: sqlite3.Connection, table: str, kind: str,
        user_id: int, messages: list[dict[str, Any]],
    ) -> None:
        ids = {int(item["reply_to_id"]) for item in messages if item.get("reply_to_id")}
        if not ids:
            return
        placeholders = ",".join("?" for _ in ids)
        attachment_join = "" if table == "chat_request_messages" else "LEFT JOIN attachments a ON a.id = m.attachment_id"
        filename = "NULL" if table == "chat_request_messages" else "a.file_name"
        rows = conn.execute(
            f"""SELECT m.id, m.body, u.username, u.public_id, {filename} AS file_name,
                       COALESCE((SELECT NULLIF(p.display_name, '') FROM user_profiles p WHERE p.user_id=u.id), u.username) AS display_name
                FROM {table} m JOIN users u ON u.id = m.sender_id
                {attachment_join}
                WHERE m.id IN ({placeholders}) AND NOT EXISTS (
                    SELECT 1 FROM hidden_messages h
                    WHERE h.kind = ? AND h.message_id = m.id AND h.user_id = ?)""",
            (*ids, kind, user_id),
        ).fetchall()
        previews = {int(row["id"]): row for row in rows}
        for item in messages:
            reply_id = item.get("reply_to_id")
            if reply_id:
                reply = previews.get(int(reply_id))
                item["reply_body"] = reply["body"][:160] if reply else None
                item["reply_file_name"] = reply["file_name"] if reply else None
                item["reply_sender_username"] = reply["username"] if reply else None
                item["reply_sender_display_name"] = reply["display_name"] if reply else None
                item["reply_sender_public_id"] = reply["public_id"] if reply else None

    @staticmethod
    def _unread_summary(
        conn: sqlite3.Connection, kind: str, conversation_id: int, user_id: int
    ) -> dict[str, int | None]:
        table, column = {
            "chat": ("messages", "chat_id"),
            "group": ("group_messages", "group_id"),
            "chat_request": ("chat_request_messages", "request_id"),
            "group_request": ("group_messages", "group_id"),
        }[kind]
        cursor = conn.execute(
            """SELECT read_id FROM conversation_receipts
               WHERE kind = ? AND conversation_id = ? AND user_id = ?""",
            (kind, conversation_id, user_id),
        ).fetchone()
        read_id = int(cursor[0]) if cursor else 0
        stored_kind = "group" if kind == "group_request" else kind
        count, first, last = conn.execute(
            f"""SELECT COUNT(*), MIN(m.id), MAX(m.id) FROM {table} m
                WHERE m.{column} = ? AND m.sender_id != ? AND m.id > ?
                AND NOT EXISTS (SELECT 1 FROM hidden_messages h
                    WHERE h.kind = ? AND h.message_id = m.id AND h.user_id = ?)""",
            (conversation_id, user_id, read_id, stored_kind, user_id),
        ).fetchone()
        return {"unread_count": count, "first_unread_id": first, "last_unread_id": last}

    def mark_conversation(
        self, user_id: int, kind: str, conversation_id: int,
        delivered_id: int | None, read_id: int | None,
    ) -> dict[str, int]:
        if delivered_id is None and read_id is None:
            raise AppError("invalid_request", "No message ID was supplied")
        with self.lock, self._connect() as conn:
            table, column = self._conversation_access(conn, kind, conversation_id, user_id)
            if self._incoming_group_request(conn, kind, conversation_id, user_id):
                allowed = {note["id"] for note in self._invitation_messages(conn, user_id, conversation_id)}
                if any(value not in allowed and value not in (0, None) for value in (read_id, delivered_id)):
                    raise AppError("invalid_message", "Message is not part of this invitation")
            else:
                latest = conn.execute(
                    f"SELECT COALESCE(MAX(id), 0) FROM {table} WHERE {column} = ?",
                    (conversation_id,),
                ).fetchone()[0]
                for value in (delivered_id, read_id):
                    if value is not None and (value < 0 or value > latest):
                        raise AppError("invalid_message", "Message ID is outside this conversation")
                    if value and not conn.execute(
                        f"SELECT 1 FROM {table} WHERE {column} = ? AND id = ?",
                        (conversation_id, value),
                    ).fetchone():
                        raise AppError("invalid_message", "Message is not in this conversation")
            conn.execute(
                """INSERT OR IGNORE INTO conversation_receipts
                   (kind, conversation_id, user_id) VALUES (?, ?, ?)""",
                (kind, conversation_id, user_id),
            )
            if delivered_id is not None:
                conn.execute(
                    """UPDATE conversation_receipts
                       SET delivered_id = MAX(delivered_id, ?)
                       WHERE kind = ? AND conversation_id = ? AND user_id = ?""",
                    (delivered_id, kind, conversation_id, user_id),
                )
            if read_id is not None:
                conn.execute(
                    """UPDATE conversation_receipts
                       SET read_id = MAX(read_id, ?), delivered_id = MAX(delivered_id, ?)
                       WHERE kind = ? AND conversation_id = ? AND user_id = ?""",
                    (read_id, read_id, kind, conversation_id, user_id),
                )
            row = conn.execute(
                """SELECT delivered_id, read_id FROM conversation_receipts
                   WHERE kind = ? AND conversation_id = ? AND user_id = ?""",
                (kind, conversation_id, user_id),
            ).fetchone()
            return dict(row)

    def mark_delivered_batch(self, user_id: int, receipts: list[dict[str, Any]]) -> dict[str, int]:
        if not isinstance(receipts, list) or len(receipts) > 100:
            raise AppError("invalid_request", "Expected at most 100 delivery receipts")
        with self.lock, self._connect() as conn:
            processed = 0
            for receipt in receipts:
                if not isinstance(receipt, dict):
                    raise AppError("invalid_request", "Invalid delivery receipt")
                kind = str(receipt.get("kind", ""))
                conversation_id = int(receipt.get("conversation_id", 0))
                message_id = int(receipt.get("message_id", 0))
                table, column = self._conversation_access(conn, kind, conversation_id, user_id)
                if self._incoming_group_request(conn, kind, conversation_id, user_id):
                    valid = any(note["id"] == message_id for note in self._invitation_messages(
                        conn, user_id, conversation_id))
                else:
                    valid = message_id > 0 and conn.execute(
                        f"SELECT 1 FROM {table} WHERE {column} = ? AND id = ?",
                        (conversation_id, message_id),
                    ).fetchone()
                if not valid:
                    raise AppError("invalid_message", "Message is not in this conversation")
                conn.execute(
                    """INSERT INTO conversation_receipts
                       (kind, conversation_id, user_id, delivered_id)
                       VALUES (?, ?, ?, ?)
                       ON CONFLICT(kind, conversation_id, user_id) DO UPDATE SET
                         delivered_id = MAX(delivered_id, excluded.delivered_id)""",
                    (kind, conversation_id, user_id, message_id),
                )
                processed += 1
            return {"processed": processed}

    def search_messages(
        self, user_id: int, kind: str, conversation_id: int,
        query: str, before_id: int | None, limit: int,
    ) -> dict[str, Any]:
        query = query.strip()
        if not (2 <= len(query) <= 100):
            raise AppError("invalid_query", "Search must contain 2–100 characters")
        limit = max(1, min(limit, 50))
        with self.lock, self._connect() as conn:
            table, column = self._conversation_access(conn, kind, conversation_id, user_id)
            if self._incoming_group_request(conn, kind, conversation_id, user_id):
                notes = self._invitation_messages(conn, user_id, conversation_id, before_id)
                matches = [note for note in reversed(notes) if query.casefold() in note["body"].casefold()]
                return {"matches": matches[:limit], "has_more": len(matches) > limit}
            attachment_join = "" if kind == "chat_request" else "LEFT JOIN attachments a ON a.id = m.attachment_id"
            file_name = "''" if kind == "chat_request" else "COALESCE(a.file_name, '')"
            params: list[Any] = [conversation_id, query, query, self._message_kind(kind), user_id]
            before = ""
            if before_id is not None:
                if before_id <= 0:
                    raise AppError("invalid_message", "Invalid search cursor")
                before = " AND m.id < ?"
                params.append(before_id)
            params.append(limit + 1)
            deadline = time.monotonic() + 0.3
            conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            rows = conn.execute(
                f"""SELECT m.id, m.body, m.created_at,
                           u.public_id AS sender_public_id, u.username AS sender_username,
                           COALESCE((SELECT NULLIF(p.display_name, '') FROM user_profiles p WHERE p.user_id=u.id), u.username) AS sender_display_name,
                           {file_name} AS file_name
                    FROM {table} m JOIN users u ON u.id = m.sender_id
                    {attachment_join}
                    WHERE m.{column} = ?
                      AND (instr(py_casefold(m.body), py_casefold(?)) > 0
                           OR instr(py_casefold({file_name}), py_casefold(?)) > 0)
                      AND NOT EXISTS (SELECT 1 FROM hidden_messages h
                          WHERE h.kind = ? AND h.message_id = m.id AND h.user_id = ?)
                      {before}
                    ORDER BY m.id DESC LIMIT ?""",
                params,
            ).fetchall()
            return {"matches": [dict(row) for row in rows[:limit]], "has_more": len(rows) > limit}

    @staticmethod
    def _profile_row(conn: sqlite3.Connection, user_id: int) -> dict[str, Any]:
        row = conn.execute(
            """SELECT u.username, u.public_id, p.display_name, p.avatar, p.avatar_revision
               FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id=?""",
            (user_id,),
        ).fetchone()
        if row is None:
            raise AppError("not_found", "Account was not found")
        return {
            "username": row["username"], "public_id": row["public_id"],
            "display_name": row["display_name"] or "", "avatar_revision": row["avatar_revision"] or "",
            "avatar": encode_avatar(row["avatar"]) if row["avatar"] is not None else None,
        }

    def get_profile(self, user_id: int) -> dict[str, Any]:
        with self.lock, self._connect() as conn:
            return self._profile_row(conn, user_id)

    def update_profile(self, user_id: int, display_name: str, *, replace_avatar: bool,
                       avatar: bytes | None) -> dict[str, Any]:
        name = display_name.strip()
        if (len(name) > DISPLAY_NAME_LENGTH or any(
                unicodedata.category(char) in {"Cc", "Cs", "Zl", "Zp"} or char in
                "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
                for char in name)):
            raise AppError("invalid_display_name", "Display name must be a single line of at most 48 characters")
        with self.lock, self._connect() as conn:
            row = conn.execute("SELECT display_name, avatar FROM user_profiles WHERE user_id=?", (user_id,)).fetchone()
            if not replace_avatar:
                avatar = row["avatar"] if row is not None else None
            if row is None or row["display_name"] != name or row["avatar"] != avatar:
                revision = hashlib.sha256(avatar).hexdigest() if avatar is not None else ""
                conn.execute(
                    """INSERT INTO user_profiles(user_id, display_name, avatar, avatar_revision)
                       VALUES (?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET
                       display_name=excluded.display_name, avatar=excluded.avatar,
                       avatar_revision=excluded.avatar_revision""",
                    (user_id, name, avatar, revision),
                )
            return self._profile_row(conn, user_id)

    def chat_avatars(self, user_id: int, public_ids: list[str]) -> list[dict[str, str]]:
        slots = ",".join("?" for _ in public_ids)
        with self.lock, self._connect() as conn:
            rows = conn.execute(
                f"""SELECT u.public_id, p.avatar_revision, p.avatar
                    FROM users u JOIN user_profiles p ON p.user_id=u.id
                    WHERE p.avatar IS NOT NULL AND u.public_id IN ({slots})
                    AND (u.id=? OR EXISTS (
                        SELECT 1 FROM chats c WHERE
                        (c.user_low=? AND c.user_high=u.id) OR (c.user_high=? AND c.user_low=u.id)))""",
                (*public_ids, user_id, user_id, user_id),
            ).fetchall()
        return [{"public_id": row["public_id"], "avatar_revision": row["avatar_revision"],
                 "avatar": encode_avatar(row["avatar"])} for row in rows]

    def list_chats(self, user_id: int) -> list[dict[str, Any]]:
        with self.lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT c.id, c.created_at, m.id AS last_message_id,
                       u.public_id AS peer_public_id, u.username AS peer_username,
                       COALESCE(NULLIF(p.display_name, ''), u.username) AS peer_display_name,
                       COALESCE(p.avatar_revision, '') AS peer_avatar_revision,
                       CASE WHEN a.id IS NOT NULL THEN '[file] ' || a.file_name ELSE m.body END AS last_body,
                       a.id AS last_attachment_id, a.file_name AS last_attachment_name,
                       m.created_at AS last_at
                FROM chats c
                JOIN users u ON u.id = CASE
                    WHEN c.user_low = ? THEN c.user_high ELSE c.user_low END
                LEFT JOIN user_profiles p ON p.user_id=u.id
                LEFT JOIN messages m ON m.id = (
                    SELECT mx.id FROM messages mx WHERE mx.chat_id = c.id
                    AND NOT EXISTS (SELECT 1 FROM hidden_messages h
                        WHERE h.kind = 'chat' AND h.message_id = mx.id AND h.user_id = ?)
                    ORDER BY mx.id DESC LIMIT 1
                )
                LEFT JOIN attachments a ON a.id = m.attachment_id
                WHERE c.user_low = ? OR c.user_high = ?
                ORDER BY COALESCE(m.id, 0) DESC, c.id DESC
                """,
                (user_id, user_id, user_id, user_id),
            ).fetchall()
            return [
                {**dict(row), **self._unread_summary(conn, "chat", int(row["id"]), user_id)}
                for row in rows
            ]

    @staticmethod
    def _validate_message(body: str) -> str:
        body = body.strip()
        if not body:
            raise AppError("empty_message", "Message cannot be empty")
        if len(body) > 8000:
            raise AppError("message_too_long", "Message is limited to 8000 characters")
        return body

    def create_chat(self, user_id: int, peer_public_id: str, body: str) -> dict[str, Any]:
        body = self._validate_message(body)
        created = now_iso()
        with self.lock, self._connect() as conn:
            peer = conn.execute(
                "SELECT id, username, public_id FROM users WHERE public_id = ?",
                (peer_public_id.strip(),),
            ).fetchone()
            if not peer:
                raise AppError("user_not_found", "User ID was not found")
            if peer["id"] == user_id:
                raise AppError("invalid_peer", "You cannot chat with yourself")
            low, high = sorted((user_id, int(peer["id"])))
            existing_chat = conn.execute(
                "SELECT id FROM chats WHERE user_low = ? AND user_high = ?", (low, high)
            ).fetchone()
            if existing_chat:
                raise AppError("chat_exists", "A chat with this user already exists")
            pending = conn.execute(
                """SELECT id FROM chat_requests
                   WHERE requester_id = ? AND recipient_id = ? AND status = 'pending'""",
                (user_id, int(peer["id"])),
            ).fetchone()
            if pending:
                raise AppError("request_exists", "This chat request is already pending")
            request = conn.execute(
                """INSERT INTO chat_requests
                   (requester_id, recipient_id, first_message, created_at, status)
                   VALUES (?, ?, ?, ?, 'pending')""",
                (user_id, int(peer["id"]), body, created),
            )
            request_id = int(request.lastrowid)
            conn.execute(
                """INSERT INTO chat_request_messages(request_id, sender_id, body, created_at)
                   VALUES (?, ?, ?, ?)""",
                (request_id, user_id, body, created),
            )
            return {
                "request_id": request_id,
                "status": "pending",
                "peer_public_id": peer["public_id"],
                "peer_username": peer["username"],
            }

    def list_chat_requests(self, user_id: int) -> list[dict[str, Any]]:
        with self.lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT r.id, r.first_message, r.created_at, r.status,
                       u.public_id AS requester_public_id, u.username AS requester_username,
                       CASE WHEN r.recipient_id = ? THEN 'incoming' ELSE 'outgoing' END AS direction,
                       last.body AS last_body,
                       (SELECT COUNT(*) FROM chat_request_messages m
                        WHERE m.request_id = r.id AND NOT EXISTS
                            (SELECT 1 FROM hidden_messages h WHERE h.kind = 'chat_request'
                             AND h.message_id = m.id AND h.user_id = ?)) AS message_count,
                       last.id AS last_message_id
                FROM chat_requests r JOIN users u ON u.id =
                    CASE WHEN r.recipient_id = ? THEN r.requester_id ELSE r.recipient_id END
                LEFT JOIN chat_request_messages last ON last.id = (
                    SELECT m.id FROM chat_request_messages m WHERE m.request_id = r.id
                    AND NOT EXISTS (SELECT 1 FROM hidden_messages h
                        WHERE h.kind = 'chat_request' AND h.message_id = m.id AND h.user_id = ?)
                    ORDER BY m.id DESC LIMIT 1)
                WHERE (r.recipient_id = ? OR r.requester_id = ?) AND r.status = 'pending'
                ORDER BY r.id DESC
                """,
                (user_id, user_id, user_id, user_id, user_id, user_id),
            ).fetchall()
            return [
                {**dict(row), **self._unread_summary(conn, "chat_request", int(row["id"]), user_id)}
                for row in rows
            ]

    def get_chat_request_messages(
        self, user_id: int, request_id: int, before_id: int | None, limit: int
    ) -> dict[str, Any]:
        limit = max(1, min(limit, 100))
        with self.lock, self._connect() as conn:
            request = conn.execute(
                """SELECT * FROM chat_requests
                   WHERE id = ? AND status = 'pending'
                     AND (requester_id = ? OR recipient_id = ?)""",
                (request_id, user_id, user_id),
            ).fetchone()
            if not request:
                raise AppError("request_not_found", "Chat request is no longer pending")
            params: list[Any] = [request_id]
            where = "m.request_id = ?"
            if before_id is not None:
                where += " AND m.id < ?"
                params.append(before_id)
            params.append(limit + 1)
            rows = conn.execute(
                f"""SELECT m.id, m.body, m.created_at, m.reply_to_id,
                            u.public_id AS sender_public_id,
                            u.username AS sender_username,
                            COALESCE((SELECT NULLIF(p.display_name, '') FROM user_profiles p WHERE p.user_id=u.id), u.username) AS sender_display_name
                     FROM chat_request_messages m
                     JOIN users u ON u.id = m.sender_id
                     WHERE {where} AND NOT EXISTS (
                         SELECT 1 FROM hidden_messages h
                         WHERE h.kind = 'chat_request' AND h.message_id = m.id AND h.user_id = ?)
                     ORDER BY m.id DESC LIMIT ?""",
                params[:-1] + [user_id, params[-1]],
            ).fetchall()
            recipient_receipt = conn.execute(
                """SELECT delivered_id, read_id FROM conversation_receipts
                   WHERE kind = 'chat_request' AND conversation_id = ? AND user_id = ?""",
                (request_id, int(request["recipient_id"])),
            ).fetchone()
            delivered_id = int(recipient_receipt["delivered_id"]) if recipient_receipt else 0
            read_id = int(recipient_receipt["read_id"]) if recipient_receipt else 0
            messages = [dict(row) for row in reversed(rows[:limit])]
            self._add_reply_previews(conn, "chat_request_messages", "chat_request", user_id, messages)
            if int(request["requester_id"]) == user_id:
                for item in messages:
                    item["delivery_status"] = (
                        "read" if item["id"] <= read_id else
                        "delivered" if item["id"] <= delivered_id else "sent"
                    )
            return {
                "messages": messages,
                "has_more": len(rows) > limit,
                "direction": "outgoing" if int(request["requester_id"]) == user_id else "incoming",
            }

    def _existing_client_message(
        self, conn: sqlite3.Connection, user_id: int, client_id: str | None,
        kind: str, conversation_id: int, body: str,
    ) -> dict[str, Any] | None:
        if not client_id:
            return None
        if len(client_id) > 80 or not all(c.isalnum() or c in "-_" for c in client_id):
            raise AppError("invalid_client_id", "Invalid message identifier")
        row = conn.execute(
            "SELECT * FROM client_message_ids WHERE user_id = ? AND client_id = ?",
            (user_id, client_id),
        ).fetchone()
        if not row:
            return None
        if (row["kind"] != kind or row["conversation_id"] != conversation_id
                or row["body_hash"] != hashlib.sha256(body.encode()).hexdigest()):
            raise AppError("client_id_conflict", "Message identifier was already used")
        return {"id": row["message_id"], "body": body, "created_at": row["created_at"]}

    @staticmethod
    def _record_client_message(
        conn: sqlite3.Connection, user_id: int, client_id: str | None,
        kind: str, conversation_id: int, message_id: int, body: str, created: str,
    ) -> None:
        if client_id:
            conn.execute(
                "INSERT INTO client_message_ids VALUES (?, ?, ?, ?, ?, ?, ?)",
                (user_id, client_id, kind, conversation_id, message_id,
                 hashlib.sha256(body.encode()).hexdigest(), created),
            )

    def send_chat_request_message(
        self, user_id: int, request_id: int, body: str, reply_to_id: int | None = None,
        client_id: str | None = None,
    ) -> dict[str, Any]:
        body = self._validate_message(body)
        created = now_iso()
        with self.lock, self._connect() as conn:
            existing = self._existing_client_message(conn, user_id, client_id, "chat_request", request_id, body)
            if existing:
                return existing
            request = conn.execute(
                """SELECT * FROM chat_requests
                   WHERE id = ? AND requester_id = ? AND status = 'pending'""",
                (request_id, user_id),
            ).fetchone()
            if not request:
                raise AppError(
                    "forbidden", "Only the requester can write before the request is accepted"
                )
            self._assert_reply_target(conn, "chat_request_messages", "request_id", request_id, user_id, reply_to_id)
            message = conn.execute(
                """INSERT INTO chat_request_messages(request_id, sender_id, body, created_at, reply_to_id)
                   VALUES (?, ?, ?, ?, ?)""",
                (request_id, user_id, body, created, reply_to_id),
            )
            self._record_client_message(conn, user_id, client_id, "chat_request", request_id, message.lastrowid, body, created)
            return {"id": message.lastrowid, "body": body, "created_at": created}

    def respond_chat_request(self, user_id: int, request_id: int, accept: bool) -> dict[str, Any]:
        with self.lock, self._connect() as conn:
            request = conn.execute(
                "SELECT * FROM chat_requests WHERE id = ? AND status = 'pending'",
                (request_id,),
            ).fetchone()
            if not request:
                raise AppError("request_not_found", "Chat request is no longer pending")
            if int(request["recipient_id"]) != user_id:
                raise AppError("forbidden", "Only the recipient can answer this request")
            if not accept:
                old_ids = conn.execute(
                    "SELECT id FROM chat_request_messages WHERE request_id = ?", (request_id,)
                ).fetchall()
                conn.execute(
                    "DELETE FROM chat_request_messages WHERE request_id = ?", (request_id,)
                )
                conn.executemany(
                    "DELETE FROM hidden_messages WHERE kind = 'chat_request' AND message_id = ?",
                    [(int(row["id"]),) for row in old_ids],
                )
                conn.execute(
                    "DELETE FROM conversation_receipts WHERE kind = 'chat_request' AND conversation_id = ?",
                    (request_id,),
                )
                conn.execute(
                    "UPDATE chat_requests SET status = 'rejected' WHERE id = ?", (request_id,)
                )
                return {"status": "rejected"}
            low, high = sorted((int(request["requester_id"]), int(request["recipient_id"])))
            created = now_iso()
            conn.execute(
                "INSERT INTO chats(user_low, user_high, created_at) VALUES (?, ?, ?)",
                (low, high, created),
            )
            chat = conn.execute(
                "SELECT id FROM chats WHERE user_low = ? AND user_high = ?", (low, high)
            ).fetchone()
            pending_messages = conn.execute(
                """SELECT id, sender_id, body, created_at, reply_to_id FROM chat_request_messages
                   WHERE request_id = ? ORDER BY id""",
                (request_id,),
            ).fetchall()
            old_receipts = conn.execute(
                """SELECT user_id, delivered_id, read_id FROM conversation_receipts
                   WHERE kind = 'chat_request' AND conversation_id = ?""",
                (request_id,),
            ).fetchall()
            message_id_map: list[tuple[int, int]] = []
            last_message_id: int | None = None
            if pending_messages:
                for pending_message in pending_messages:
                    message = conn.execute(
                        """INSERT INTO messages(chat_id, sender_id, body, created_at)
                           VALUES (?, ?, ?, ?)""",
                        (
                            chat["id"],
                            pending_message["sender_id"],
                            pending_message["body"],
                            pending_message["created_at"],
                        ),
                    )
                    last_message_id = int(message.lastrowid)
                    message_id_map.append((int(pending_message["id"]), last_message_id))
                mapping = dict(message_id_map)
                for pending_message in pending_messages:
                    if pending_message["reply_to_id"] is not None:
                        conn.execute(
                            "UPDATE messages SET reply_to_id = ? WHERE id = ?",
                            (mapping.get(int(pending_message["reply_to_id"])), mapping[int(pending_message["id"])]),
                        )
                for old_id, new_id in message_id_map:
                    conn.execute(
                        """INSERT INTO hidden_messages(kind, message_id, user_id)
                           SELECT 'chat', ?, user_id FROM hidden_messages
                           WHERE kind = 'chat_request' AND message_id = ?""",
                        (new_id, old_id),
                    )
            elif request["first_message"]:
                message = conn.execute(
                    """INSERT INTO messages(chat_id, sender_id, body, created_at)
                       VALUES (?, ?, ?, ?)""",
                    (chat["id"], request["requester_id"], request["first_message"], created),
                )
                last_message_id = int(message.lastrowid)
            for receipt in old_receipts:
                delivered_id = max(
                    (new for old, new in message_id_map if old <= int(receipt["delivered_id"])),
                    default=0,
                )
                read_id = max(
                    (new for old, new in message_id_map if old <= int(receipt["read_id"])),
                    default=0,
                )
                conn.execute(
                    """INSERT INTO conversation_receipts
                       (kind, conversation_id, user_id, delivered_id, read_id)
                       VALUES ('chat', ?, ?, ?, ?)""",
                    (chat["id"], receipt["user_id"], delivered_id, read_id),
                )
            conn.execute(
                "DELETE FROM chat_request_messages WHERE request_id = ?", (request_id,)
            )
            conn.executemany(
                "DELETE FROM hidden_messages WHERE kind = 'chat_request' AND message_id = ?",
                [(int(message["id"]),) for message in pending_messages],
            )
            conn.execute(
                "DELETE FROM conversation_receipts WHERE kind = 'chat_request' AND conversation_id = ?",
                (request_id,),
            )
            conn.execute(
                "UPDATE chat_requests SET status = 'accepted' WHERE id = ?", (request_id,)
            )
            return {"status": "accepted", "chat_id": chat["id"], "message_id": last_message_id}

    def send_message(self, user_id: int, chat_id: int, body: str, reply_to_id: int | None = None, client_id: str | None = None) -> dict[str, Any]:
        body = self._validate_message(body)
        created = now_iso()
        with self.lock, self._connect() as conn:
            existing = self._existing_client_message(conn, user_id, client_id, "chat", chat_id, body)
            if existing:
                return existing
            self._assert_chat_member(conn, chat_id, user_id)
            self._assert_reply_target(conn, "messages", "chat_id", chat_id, user_id, reply_to_id)
            cursor = conn.execute(
                "INSERT INTO messages(chat_id, sender_id, body, created_at, reply_to_id) VALUES (?, ?, ?, ?, ?)",
                (chat_id, user_id, body, created, reply_to_id),
            )
            self._record_client_message(conn, user_id, client_id, "chat", chat_id, cursor.lastrowid, body, created)
            return {"id": cursor.lastrowid, "body": body, "created_at": created}

    @staticmethod
    def _validate_attachment_metadata(
        file_name: str, mime_type: str, size: int, sha256: str, storage_name: str
    ) -> tuple[str, str, int, str, str]:
        clean_name = Path(file_name).name.strip()
        if not clean_name or clean_name in {".", ".."} or len(clean_name) > 255:
            raise AppError("invalid_file_name", "Invalid file name")
        try:
            size = int(size)
        except (TypeError, ValueError) as exc:
            raise AppError("invalid_file_size", "Invalid file size") from exc
        if size <= 0 or size > MAX_ATTACHMENT_SIZE:
            raise AppError("file_too_large", "Files are limited to 100 MB")
        sha256 = str(sha256).strip().lower()
        if len(sha256) != 64 or any(char not in "0123456789abcdef" for char in sha256):
            raise AppError("invalid_file_hash", "Invalid file hash")
        mime_type = str(mime_type).strip()[:120] or "application/octet-stream"
        storage_name = Path(storage_name).name
        if not storage_name or storage_name != str(storage_name):
            raise AppError("invalid_file_storage", "Invalid file storage name")
        return clean_name, mime_type, size, sha256, storage_name

    def create_chat_attachment(
        self,
        user_id: int,
        chat_id: int,
        file_name: str,
        mime_type: str,
        size: int,
        sha256: str,
        storage_name: str,
        *, connection: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        metadata = self._validate_attachment_metadata(
            file_name, mime_type, size, sha256, storage_name
        )
        created = now_iso()
        with self.lock, (nullcontext(connection) if connection is not None else self._connect()) as conn:
            self._assert_chat_member(conn, chat_id, user_id)
            attachment = conn.execute(
                """INSERT INTO attachments(file_name, mime_type, size, sha256, storage_name, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (*metadata, created),
            )
            message = conn.execute(
                """INSERT INTO messages(chat_id, sender_id, body, created_at, attachment_id)
                   VALUES (?, ?, '', ?, ?)""",
                (chat_id, user_id, created, attachment.lastrowid),
            )
            return {
                "id": message.lastrowid,
                "attachment_id": attachment.lastrowid,
                "file_name": metadata[0],
                "mime_type": metadata[1],
                "size": metadata[2],
                "sha256": metadata[3],
                "created_at": created,
            }

    def get_messages(
        self, user_id: int, chat_id: int, before_id: int | None, limit: int
    ) -> dict[str, Any]:
        limit = max(1, min(limit, 100))
        with self.lock, self._connect() as conn:
            chat = self._assert_chat_member(conn, chat_id, user_id)
            peer_id = int(chat["user_high"] if int(chat["user_low"]) == user_id else chat["user_low"])
            receipt = conn.execute(
                """SELECT delivered_id, read_id FROM conversation_receipts
                   WHERE kind = 'chat' AND conversation_id = ? AND user_id = ?""",
                (chat_id, peer_id),
            ).fetchone()
            delivered_id = int(receipt["delivered_id"]) if receipt else 0
            read_id = int(receipt["read_id"]) if receipt else 0
            params: list[Any] = [chat_id]
            where = "m.chat_id = ?"
            if before_id is not None:
                where += " AND m.id < ?"
                params.append(before_id)
            params.append(limit + 1)
            rows = conn.execute(
                f"""SELECT m.id, m.body, m.created_at, m.reply_to_id, m.sender_id AS _sender_id,
                            u.public_id AS sender_public_id,
                            u.username AS sender_username,
                            COALESCE((SELECT NULLIF(p.display_name, '') FROM user_profiles p WHERE p.user_id=u.id), u.username) AS sender_display_name, a.id AS attachment_id,
                            a.file_name, a.mime_type, a.size AS attachment_size,
                            a.sha256 AS attachment_sha256
                     FROM messages m JOIN users u ON u.id = m.sender_id
                     LEFT JOIN attachments a ON a.id = m.attachment_id
                     WHERE {where} AND NOT EXISTS (
                         SELECT 1 FROM hidden_messages h
                         WHERE h.kind = 'chat' AND h.message_id = m.id AND h.user_id = ?)
                     ORDER BY m.id DESC LIMIT ?""",
                params[:-1] + [user_id, params[-1]],
            ).fetchall()
            has_more = len(rows) > limit
            page = list(reversed(rows[:limit]))
            messages = []
            for row in page:
                item = dict(row)
                sender_id = item.pop("_sender_id")
                if sender_id == user_id:
                    item["delivery_status"] = (
                        "read" if item["id"] <= read_id else
                        "delivered" if item["id"] <= delivered_id else "sent"
                    )
                messages.append(item)
            self._add_reply_previews(conn, "messages", "chat", user_id, messages)
            return {"messages": messages, "has_more": has_more}

    @staticmethod
    def _validate_group_name(name: str) -> str:
        name = " ".join(name.strip().split())
        if not name or len(name) > 80:
            raise AppError("invalid_group_name", "Group name must be 1-80 characters")
        return name

    def _assert_group_member(self, conn: sqlite3.Connection, group_id: int, user_id: int) -> sqlite3.Row:
        row = conn.execute(
            """SELECT g.*, gm.role AS role FROM groups g JOIN group_members gm ON gm.group_id = g.id
               WHERE g.id = ? AND gm.user_id = ?""",
            (group_id, user_id),
        ).fetchone()
        if not row:
            raise AppError("not_found", "Group was not found or you are not a member")
        return row

    def assert_attachment_target(self, user_id: int, target: str, target_id: int) -> None:
        with self.lock, self._connect() as conn:
            if target == "chat":
                self._assert_chat_member(conn, target_id, user_id)
            elif target == "group":
                self._assert_group_member(conn, target_id, user_id)
            else:
                raise AppError("invalid_target", "Invalid message target")

    @staticmethod
    def _public_ids_to_users(conn: sqlite3.Connection, public_ids: list[str]) -> list[sqlite3.Row]:
        cleaned = list(dict.fromkeys(value.strip() for value in public_ids if value.strip()))
        if not cleaned:
            raise AppError("no_users", "Enter at least one user ID")
        placeholders = ",".join("?" for _ in cleaned)
        rows = conn.execute(
            f"SELECT id, public_id, username FROM users WHERE public_id IN ({placeholders})",
            cleaned,
        ).fetchall()
        found = {row["public_id"] for row in rows}
        missing = [value for value in cleaned if value not in found]
        if missing:
            raise AppError("user_not_found", "Unknown user ID: " + missing[0])
        return list(rows)

    def create_group(self, user_id: int, name: str, member_ids: list[str], first_message: str = "") -> dict[str, Any]:
        name = self._validate_group_name(name)
        first_message = first_message.strip()
        if first_message:
            first_message = self._validate_message(first_message)
        with self.lock, self._connect() as conn:
            users = [row for row in self._public_ids_to_users(conn, member_ids) if int(row["id"]) != user_id]
            created = now_iso()
            group = conn.execute(
                "INSERT INTO groups(name, owner_id, created_at) VALUES (?, ?, ?)",
                (name, user_id, created),
            )
            group_id = int(group.lastrowid)
            conn.execute(
                "INSERT INTO group_members(group_id, user_id, role, joined_at) VALUES (?, ?, 'owner', ?)",
                (group_id, user_id, created),
            )
            intro = None
            if first_message:
                intro = conn.execute(
                    "INSERT INTO group_messages(group_id, sender_id, body, created_at) VALUES (?, ?, ?, ?)",
                    (group_id, user_id, first_message, created),
                )
            for user in users:
                conn.execute(
                    "INSERT INTO group_invites(group_id, inviter_id, invitee_id, created_at) VALUES (?, ?, ?, ?)",
                    (group_id, user_id, user["id"], created),
                )
                if intro:
                    conn.execute(
                        "INSERT INTO group_invite_notes VALUES (?, ?, ?, ?, ?, ?)",
                        (group_id, user["id"], intro.lastrowid, user_id, first_message, created),
                    )
            return {"group_id": group_id, "name": name, "invited": len(users), "message": first_message}

    def list_groups(self, user_id: int) -> list[dict[str, Any]]:
        with self.lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT g.id, g.name, g.created_at, COUNT(gm2.user_id) AS member_count,
                       last.id AS last_message_id, last.created_at AS last_at,
                       CASE WHEN a.id IS NOT NULL THEN '[file] ' || a.file_name
                            ELSE last.body END AS last_body
                FROM groups g JOIN group_members mine ON mine.group_id = g.id AND mine.user_id = ?
                JOIN group_members gm2 ON gm2.group_id = g.id
                LEFT JOIN group_messages last ON last.id = (
                    SELECT m.id FROM group_messages m WHERE m.group_id = g.id
                    AND NOT EXISTS (SELECT 1 FROM hidden_messages h
                        WHERE h.kind = 'group' AND h.message_id = m.id AND h.user_id = ?)
                    ORDER BY m.id DESC LIMIT 1)
                LEFT JOIN attachments a ON a.id = last.attachment_id
                GROUP BY g.id ORDER BY COALESCE(last_at, g.created_at) DESC
                """,
                (user_id, user_id),
            ).fetchall()
            return [
                {**dict(row), **self._unread_summary(conn, "group", int(row["id"]), user_id)}
                for row in rows
            ]

    def list_group_invites(self, user_id: int) -> list[dict[str, Any]]:
        with self.lock, self._connect() as conn:
            rows = conn.execute(
                """SELECT i.id, i.group_id, i.created_at, g.name,
                          u.username AS inviter_username, u.public_id AS inviter_public_id
                   FROM group_invites i JOIN groups g ON g.id = i.group_id
                   JOIN users u ON u.id = i.inviter_id
                   WHERE i.invitee_id = ? AND i.status = 'pending' ORDER BY i.id DESC""",
                (user_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def list_group_requests(self, user_id: int) -> list[dict[str, Any]]:
        """Return incoming invitations and outgoing pending invitations for the requests tab."""
        with self.lock, self._connect() as conn:
            incoming = conn.execute(
                """SELECT i.id, i.group_id, i.created_at, g.name,
                          u.username AS inviter_username, u.public_id AS inviter_public_id,
                          'incoming' AS direction, 1 AS pending_count
                   FROM group_invites i JOIN groups g ON g.id = i.group_id
                   JOIN users u ON u.id = i.inviter_id
                   WHERE i.invitee_id = ? AND i.status = 'pending'""",
                (user_id,),
            ).fetchall()
            outgoing = conn.execute(
                """SELECT MIN(i.id) AS id, i.group_id, MIN(i.created_at) AS created_at,
                          g.name, u.username AS inviter_username, u.public_id AS inviter_public_id,
                          'outgoing' AS direction, COUNT(*) AS pending_count,
                          GROUP_CONCAT(p.username, ', ') AS recipient_names
                   FROM group_invites i JOIN groups g ON g.id = i.group_id
                   JOIN users u ON u.id = i.inviter_id
                   JOIN users p ON p.id = i.invitee_id
                   WHERE i.inviter_id = ? AND i.status = 'pending'
                   GROUP BY i.group_id, g.name, u.username, u.public_id""",
                (user_id,),
            ).fetchall()
            rows = [dict(row) for row in incoming] + [dict(row) for row in outgoing]
            rows.sort(key=lambda row: row.get("created_at", ""), reverse=True)
            for row in rows:
                if row["direction"] == "incoming":
                    notes = self._invitation_messages(conn, user_id, row["group_id"])
                    receipt = conn.execute(
                        """SELECT read_id FROM conversation_receipts
                           WHERE kind='group_request' AND conversation_id=? AND user_id=?""",
                        (row["group_id"], user_id),
                    ).fetchone()
                    unread = [note["id"] for note in notes if receipt is None or note["id"] > receipt["read_id"]]
                    row.update(last_message_id=notes[-1]["id"] if notes else None, unread_count=len(unread),
                               first_unread_id=unread[0] if unread else None,
                               last_unread_id=unread[-1] if unread else None)
                else:
                    latest = conn.execute("SELECT MAX(id) FROM group_messages WHERE group_id=?",
                                          (row["group_id"],)).fetchone()[0]
                    row.update(last_message_id=latest, unread_count=0, first_unread_id=None, last_unread_id=None)
            return rows

    def _assert_group_request_access(self, conn: sqlite3.Connection, user_id: int, group_id: int) -> str:
        member = conn.execute(
            "SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?", (group_id, user_id)
        ).fetchone()
        if member:
            return "member"
        invite = conn.execute(
            "SELECT 1 FROM group_invites WHERE group_id = ? AND invitee_id = ? AND status = 'pending'",
            (group_id, user_id),
        ).fetchone()
        if invite:
            return "incoming"
        raise AppError("group_not_found", "Group invitation is no longer available")

    @staticmethod
    def _invitation_messages(conn: sqlite3.Connection, user_id: int, group_id: int,
                             before_id: int | None = None) -> list[dict[str, Any]]:
        rows = conn.execute(
            """SELECT n.id, n.body, n.created_at, u.public_id AS sender_public_id,
                      u.username AS sender_username,
                      COALESCE((SELECT NULLIF(p.display_name, '') FROM user_profiles p WHERE p.user_id=u.id), u.username) AS sender_display_name
               FROM group_invite_notes n JOIN users u ON u.id=n.sender_id
               WHERE n.invitee_id=? AND n.group_id=? AND (? IS NULL OR n.id<?)
                 AND NOT EXISTS (SELECT 1 FROM hidden_messages h
                     WHERE h.kind='group' AND h.user_id=n.invitee_id AND h.message_id=n.id)
               ORDER BY n.id""",
            (user_id, group_id, before_id, before_id),
        ).fetchall()
        return [dict(row) for row in rows]

    def _incoming_group_request(self, conn, kind, conversation_id, user_id):
        return kind == "group_request" and self._assert_group_request_access(
            conn, user_id, conversation_id
        ) == "incoming"

    def get_group_request_messages(self, user_id: int, group_id: int, before_id: int | None, limit: int) -> dict[str, Any]:
        limit = max(1, min(limit, 100))
        with self.lock, self._connect() as conn:
            direction = self._assert_group_request_access(conn, user_id, group_id)
            if direction == "incoming":
                notes = self._invitation_messages(conn, user_id, group_id, before_id)
                return {"messages": notes[-limit:], "has_more": len(notes) > limit, "direction": direction}
            params: list[Any] = [group_id]
            where = "m.group_id = ?"
            if before_id is not None:
                where += " AND m.id < ?"
                params.append(before_id)
            params.append(limit + 1)
            rows = conn.execute(
                f"""SELECT m.id, m.body, m.created_at, m.reply_to_id, u.public_id AS sender_public_id,
                            u.username AS sender_username,
                            COALESCE((SELECT NULLIF(p.display_name, '') FROM user_profiles p WHERE p.user_id=u.id), u.username) AS sender_display_name, a.id AS attachment_id,
                            a.file_name, a.mime_type, a.size AS attachment_size,
                            a.sha256 AS attachment_sha256
                     FROM group_messages m JOIN users u ON u.id = m.sender_id
                     LEFT JOIN attachments a ON a.id = m.attachment_id
                     WHERE {where} AND NOT EXISTS (
                         SELECT 1 FROM hidden_messages h
                         WHERE h.kind = 'group' AND h.message_id = m.id AND h.user_id = ?)
                     ORDER BY m.id DESC LIMIT ?""",
                params[:-1] + [user_id, params[-1]],
            ).fetchall()
            messages = [dict(row) for row in reversed(rows[:limit])]
            self._add_reply_previews(conn, "group_messages", "group", user_id, messages)
            return {"messages": messages, "has_more": len(rows) > limit, "direction": direction}

    def list_group_members(self, user_id: int, group_id: int) -> list[dict[str, Any]]:
        with self.lock, self._connect() as conn:
            self._assert_group_member(conn, group_id, user_id)
            rows = conn.execute(
                """SELECT u.public_id, u.username, gm.role, gm.joined_at,
                          COALESCE(NULLIF(p.display_name, ''), u.username) AS display_name
                   FROM group_members gm JOIN users u ON u.id = gm.user_id
                   LEFT JOIN user_profiles p ON p.user_id=u.id
                   WHERE gm.group_id = ? ORDER BY CASE gm.role WHEN 'owner' THEN 0 ELSE 1 END, u.username""",
                (group_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def respond_group_invite(self, user_id: int, invite_id: int, accept: bool) -> dict[str, Any]:
        with self.lock, self._connect() as conn:
            invite = conn.execute(
                "SELECT * FROM group_invites WHERE id = ? AND invitee_id = ? AND status = 'pending'",
                (invite_id, user_id),
            ).fetchone()
            if not invite:
                raise AppError("invite_not_found", "Group invitation is no longer pending")
            status = "accepted" if accept else "rejected"
            conn.execute("UPDATE group_invites SET status = ? WHERE id = ?", (status, invite_id))
            if accept:
                conn.execute(
                    "INSERT OR IGNORE INTO group_members(group_id, user_id, role, joined_at) VALUES (?, ?, 'member', ?)",
                    (invite["group_id"], user_id, now_iso()),
                )
            conn.execute("DELETE FROM group_invite_notes WHERE group_id=? AND invitee_id=?",
                         (invite["group_id"], user_id))
            conn.execute(
                "DELETE FROM conversation_receipts WHERE kind = 'group_request' AND conversation_id = ? AND user_id = ?",
                (invite["group_id"], user_id),
            )
            return {"status": status, "group_id": invite["group_id"]}

    def add_group_members(self, user_id: int, group_id: int, member_ids: list[str]) -> dict[str, Any]:
        with self.lock, self._connect() as conn:
            membership = self._assert_group_member(conn, group_id, user_id)
            if membership["role"] not in {"owner", "admin"}:
                raise AppError("permission_denied", "Only group owners and admins can invite members")
            users = self._public_ids_to_users(conn, member_ids)
            created = now_iso()
            invited = 0
            for user in users:
                if int(user["id"]) == user_id:
                    continue
                member = conn.execute(
                    "SELECT 1 FROM group_members WHERE group_id = ? AND user_id = ?", (group_id, user["id"])
                ).fetchone()
                pending = conn.execute(
                    "SELECT 1 FROM group_invites WHERE group_id = ? AND invitee_id = ? AND status = 'pending'",
                    (group_id, user["id"]),
                ).fetchone()
                if not member and not pending:
                    conn.execute(
                        "INSERT INTO group_invites(group_id, inviter_id, invitee_id, created_at) VALUES (?, ?, ?, ?)",
                        (group_id, user_id, user["id"], created),
                    )
                    invited += 1
            return {"group_id": group_id, "invited": invited}

    def send_group_message(self, user_id: int, group_id: int, body: str, reply_to_id: int | None = None, client_id: str | None = None, *, invitation: bool = False) -> dict[str, Any]:
        body = self._validate_message(body)
        with self.lock, self._connect() as conn:
            existing = self._existing_client_message(conn, user_id, client_id, "group", group_id, body)
            if existing:
                return existing
            membership = self._assert_group_member(conn, group_id, user_id)
            if invitation and membership["role"] not in {"owner", "admin"}:
                raise AppError("permission_denied", "Only group owners and admins can send invitation notes")
            self._assert_reply_target(conn, "group_messages", "group_id", group_id, user_id, reply_to_id)
            created = now_iso()
            cursor = conn.execute(
                "INSERT INTO group_messages(group_id, sender_id, body, created_at, reply_to_id) VALUES (?, ?, ?, ?, ?)",
                (group_id, user_id, body, created, reply_to_id),
            )
            self._record_client_message(conn, user_id, client_id, "group", group_id, cursor.lastrowid, body, created)
            if invitation:
                conn.execute(
                    """INSERT INTO group_invite_notes
                       SELECT group_id, invitee_id, ?, ?, ?, ? FROM group_invites
                       WHERE group_id=? AND inviter_id=? AND status='pending'""",
                    (cursor.lastrowid, user_id, body, created, group_id, user_id),
                )
            return {"id": cursor.lastrowid, "body": body, "created_at": created}

    def create_group_attachment(
        self,
        user_id: int,
        group_id: int,
        file_name: str,
        mime_type: str,
        size: int,
        sha256: str,
        storage_name: str,
        *, connection: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        metadata = self._validate_attachment_metadata(
            file_name, mime_type, size, sha256, storage_name
        )
        created = now_iso()
        with self.lock, (nullcontext(connection) if connection is not None else self._connect()) as conn:
            self._assert_group_member(conn, group_id, user_id)
            attachment = conn.execute(
                """INSERT INTO attachments(file_name, mime_type, size, sha256, storage_name, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (*metadata, created),
            )
            message = conn.execute(
                """INSERT INTO group_messages(group_id, sender_id, body, created_at, attachment_id)
                   VALUES (?, ?, '', ?, ?)""",
                (group_id, user_id, created, attachment.lastrowid),
            )
            return {
                "id": message.lastrowid,
                "attachment_id": attachment.lastrowid,
                "file_name": metadata[0],
                "mime_type": metadata[1],
                "size": metadata[2],
                "sha256": metadata[3],
                "created_at": created,
            }

    def get_group_messages(self, user_id: int, group_id: int, before_id: int | None, limit: int) -> dict[str, Any]:
        limit = max(1, min(limit, 100))
        with self.lock, self._connect() as conn:
            self._assert_group_member(conn, group_id, user_id)
            params: list[Any] = [group_id]
            where = "m.group_id = ?"
            if before_id is not None:
                where += " AND m.id < ?"
                params.append(before_id)
            params.append(limit + 1)
            rows = conn.execute(
                f"""SELECT m.id, m.body, m.created_at, m.reply_to_id, m.sender_id AS _sender_id,
                            u.public_id AS sender_public_id,
                            u.username AS sender_username,
                            COALESCE((SELECT NULLIF(p.display_name, '') FROM user_profiles p WHERE p.user_id=u.id), u.username) AS sender_display_name, a.id AS attachment_id,
                            a.file_name, a.mime_type, a.size AS attachment_size,
                            a.sha256 AS attachment_sha256
                     FROM group_messages m JOIN users u ON u.id = m.sender_id
                     LEFT JOIN attachments a ON a.id = m.attachment_id
                     WHERE {where} AND NOT EXISTS (
                         SELECT 1 FROM hidden_messages h
                         WHERE h.kind = 'group' AND h.message_id = m.id AND h.user_id = ?)
                     ORDER BY m.id DESC LIMIT ?""",
                params[:-1] + [user_id, params[-1]],
            ).fetchall()
            messages = []
            for row in reversed(rows[:limit]):
                item = dict(row)
                sender_id = item.pop("_sender_id")
                if sender_id == user_id:
                    counts = conn.execute(
                        """SELECT COUNT(*) AS recipients,
                                  SUM(CASE WHEN COALESCE(r.delivered_id, 0) >= ? THEN 1 ELSE 0 END) AS delivered,
                                  SUM(CASE WHEN COALESCE(r.read_id, 0) >= ? THEN 1 ELSE 0 END) AS read
                           FROM group_members gm
                           LEFT JOIN conversation_receipts r ON r.kind = 'group'
                               AND r.conversation_id = gm.group_id AND r.user_id = gm.user_id
                           WHERE gm.group_id = ? AND gm.user_id != ?""",
                        (item["id"], item["id"], group_id, user_id),
                    ).fetchone()
                    recipients = int(counts["recipients"])
                    delivered = int(counts["delivered"] or 0)
                    read = int(counts["read"] or 0)
                    item["delivery"] = {"recipients": recipients, "delivered": delivered, "read": read}
                    item["delivery_status"] = (
                        "read" if recipients and read == recipients else
                        "delivered" if recipients and delivered == recipients else "sent"
                    )
                messages.append(item)
            self._add_reply_previews(conn, "group_messages", "group", user_id, messages)
            return {"messages": messages, "has_more": len(rows) > limit}

    def get_attachment(self, user_id: int, attachment_id: int) -> dict[str, Any]:
        with self.lock, self._connect() as conn:
            row = conn.execute(
                """SELECT a.*, m.chat_id, gm.group_id
                   FROM attachments a
                   LEFT JOIN messages m ON m.attachment_id = a.id
                   LEFT JOIN group_messages gm ON gm.attachment_id = a.id
                   WHERE a.id = ?""",
                (attachment_id,),
            ).fetchone()
            if not row:
                raise AppError("file_not_found", "File was not found")
            if row["chat_id"] is not None:
                self._assert_chat_member(conn, int(row["chat_id"]), user_id)
            elif row["group_id"] is not None:
                self._assert_group_member(conn, int(row["group_id"]), user_id)
            else:
                raise AppError("file_not_found", "File was not found")
            return dict(row)

