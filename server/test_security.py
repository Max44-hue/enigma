"""Regression tests for the audited trust and authorization boundaries."""

import base64
import hashlib
import os
import socket
import ssl
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from enigma.common.address import build_address, parse_address
from enigma.common.crypto import ALPN, client_channel, server_channel
from enigma.server.database import AppError, Database, now_iso
from enigma.server.mailer import Mailer, SMTPSettings
from enigma.server.service import SessionService
from enigma.server.tcp import TCPRuntime
from enigma.server.tls import server_tls


def fixture_onion():
    key = bytes(32)
    checksum = hashlib.sha3_256(b".onion checksum" + key + b"\x03").digest()[:2]
    return base64.b32encode(key + checksum + b"\x03").decode().lower() + ".onion"


class SecurityTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.db = Database(self.root / "enigma.sqlite3")

    def add_users(self):
        with self.db.lock, self.db._connect() as conn:
            for uid in (1, 2):
                conn.execute("INSERT INTO users VALUES (?,?,?,?,?,?)",
                             (uid, f"public{uid}", f"user{uid}", f"{uid}@example.test", "unused", now_iso()))
            conn.execute("INSERT INTO chats VALUES (1,1,2,?)", (now_iso(),))

    def test_registration_attempt_limit_commits(self):
        token, code = self.db.begin_registration("someone", "secure-test-password", "user@example.test")
        wrong = "123456" if code != "123456" else "654321"
        for _ in range(5):
            with self.assertRaisesRegex(AppError, "Incorrect verification"):
                self.db.verify_registration(token, wrong)
        with self.assertRaisesRegex(AppError, "Request a new"):
            self.db.verify_registration(token, code)
        with self.db._connect() as conn:
            self.assertIsNone(conn.execute("SELECT 1 FROM pending_registrations WHERE token=?", (token,)).fetchone())

    def test_smtp_requires_certificate_validation_before_credentials(self):
        values = {"ENIGMA_SMTP_HOST": "smtp.example.test", "ENIGMA_SMTP_STARTTLS": "true",
                  "ENIGMA_SMTP_USERNAME": "test@example.test", "ENIGMA_SMTP_PASSWORD": "fake-secret"}
        with patch.dict(os.environ, values, clear=True), patch("enigma.server.mailer.smtplib.SMTP") as factory:
            smtp = factory.return_value.__enter__.return_value
            smtp.starttls.side_effect = ssl.SSLCertVerificationError("untrusted")
            with self.assertRaises(ssl.SSLCertVerificationError):
                Mailer(lambda _: None).send_verification("receiver@example.test", "123456")
            ctx = smtp.starttls.call_args.kwargs["context"]
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(ctx.check_hostname)
            smtp.login.assert_not_called()
        values["ENIGMA_SMTP_STARTTLS"] = "false"
        with patch.dict(os.environ, values, clear=True):
            with self.assertRaisesRegex(ValueError, "requires TLS"):
                SMTPSettings.from_environment()

    def test_scoped_transfer_revoked_on_logout(self):
        self.add_users()
        auth = self.db.create_auth_token(1)
        main = SessionService(self.db, lambda _: None)
        main.dispatch("resume_session", {"token": auth})
        upload = "security-regression-upload"
        grant = main.dispatch("issue_transfer_token", {"direction": "upload", "resource": upload})["token"]
        worker = SessionService(self.db, lambda _: None)
        worker.dispatch("authenticate_transfer", {"token": grant})
        with self.assertRaisesRegex(AppError, "does not cover"):
            worker.dispatch("resume_file_upload", {"upload_id": "different-upload"})
        main.dispatch("logout", {})
        with self.assertRaisesRegex(AppError, "expired or was revoked"):
            worker.dispatch("resume_file_upload", {"upload_id": upload})

    def test_concurrent_file_finalization_returns_single_attachment(self):
        self.add_users()
        upload = "security-regression-upload"
        sessions = [SessionService(self.db, lambda _: None) for _ in range(2)]
        for session in sessions:
            session.user = {"id": 1}
        data = b"contents"
        payload = {"upload_id": upload, "target": "chat", "target_id": 1, "size": len(data),
                   "file_name": "example.txt"}
        sessions[0].dispatch("start_file_upload", payload)
        sessions[0].dispatch("upload_file_chunk", {"upload_id": upload, "offset": 0,
                                                  "data": base64.b64encode(data).decode()})
        args = {"upload_id": upload, "sha256": hashlib.sha256(data).hexdigest()}
        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(lambda session: session.dispatch("finish_file_upload", args), sessions))
        self.assertEqual(replies[0], replies[1])
        self.assertEqual(len(self.db.get_messages(2, 1, None, 10)["messages"]), 1)

    def stage_sample(self, service, upload, data):
        service.dispatch("start_file_upload", {
            "upload_id": upload, "target": "chat", "target_id": 1,
            "size": len(data), "file_name": "sample.bin",
        })
        service.dispatch("upload_file_chunk", {
            "upload_id": upload, "offset": 0, "data": base64.b64encode(data).decode(),
        })
        return {"upload_id": upload, "sha256": hashlib.sha256(data).hexdigest()}

    def test_upload_id_reuse_keeps_old_attachment_and_cleanup_safe(self):
        self.add_users()
        service = SessionService(self.db, lambda _: None)
        service.user = {"id": 1}
        upload = "recheck-reused-upload-id"
        first = service.dispatch("finish_file_upload", self.stage_sample(service, upload, b"old bytes"))
        storage = self.db.get_attachment(2, first["attachment_id"])["storage_name"]
        published = service.file_root / storage
        with self.db._connect() as conn:
            conn.execute("UPDATE completed_uploads SET completed_at='2000-01-01T00:00:00+00:00'")
        service.cleanup_uploads()
        self.stage_sample(service, upload, b"cancelled bytes")
        service.dispatch("cancel_file_upload", {"upload_id": upload})
        self.assertEqual(published.read_bytes(), b"old bytes")

        self.stage_sample(service, upload, b"expired bytes")
        with self.db._connect() as conn:
            conn.execute("UPDATE upload_sessions SET created_at='2000-01-01T00:00:00+00:00'")
        service.cleanup_uploads()
        self.assertEqual(published.read_bytes(), b"old bytes")

        second = service.dispatch("finish_file_upload", self.stage_sample(service, upload, b"new bytes"))
        new_storage = self.db.get_attachment(2, second["attachment_id"])["storage_name"]
        self.assertNotEqual(storage, new_storage)
        self.assertEqual(published.read_bytes(), b"old bytes")
        self.assertEqual((service.file_root / new_storage).read_bytes(), b"new bytes")

    def test_file_commit_recovery_and_exclusive_publication(self):
        self.add_users()
        service = SessionService(self.db, lambda _: None)
        service.user = {"id": 1}
        upload = "recheck-publication-storage"
        args = self.stage_sample(service, upload, b"file bytes")
        state = service._upload_state(upload, 1)
        occupied = service.file_root / state["storage_name"]
        occupied.write_bytes(b"other file")

        # Model interruption after writing the file and before committing its metadata.
        with patch.object(self.db, "create_chat_attachment", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                service.dispatch("finish_file_upload", args)
        self.assertEqual(occupied.read_bytes(), b"other file")
        interrupted = service._upload_state(upload, 1)
        orphan = service.file_root / interrupted["storage_name"]
        self.assertNotEqual(orphan, occupied)
        self.assertEqual(interrupted["path"].read_bytes(), b"file bytes")
        self.assertEqual(orphan.read_bytes(), b"file bytes")
        self.assertEqual(self.db.get_messages(2, 1, None, 10)["messages"], [])

        with patch.object(os, "link", side_effect=PermissionError("hard links disabled")) as link:
            result = service.dispatch("finish_file_upload", args)
            link.assert_not_called()
        name = self.db.get_attachment(2, result["attachment_id"])["storage_name"]
        published = service.file_root / name
        self.assertNotEqual(published, orphan)
        self.assertEqual(published.read_bytes(), b"file bytes")
        self.assertFalse(state["path"].exists())

        os.utime(orphan, (1, 1))
        os.utime(published, (1, 1))
        service.cleanup_uploads()
        self.assertFalse(orphan.exists())
        self.assertEqual(published.read_bytes(), b"file bytes")
        self.assertEqual(occupied.read_bytes(), b"other file")

    def test_failed_sqlite_commit_can_be_retried_without_reuploading(self):
        self.add_users()
        service = SessionService(self.db, lambda _: None)
        service.user = {"id": 1}
        upload = "recheck-database-rollback"
        args = self.stage_sample(service, upload, b"file bytes")
        state = service._upload_state(upload, 1)
        with patch.object(self.db, "create_chat_attachment", side_effect=RuntimeError("test rollback")):
            with self.assertRaisesRegex(RuntimeError, "test rollback"):
                service.dispatch("finish_file_upload", args)
        self.assertEqual(state["path"].read_bytes(), b"file bytes")
        self.assertFalse((service.file_root / state["storage_name"]).exists())
        result = service.dispatch("finish_file_upload", args)
        self.assertEqual(service.dispatch("finish_file_upload", args), result)
        self.assertEqual(len(self.db.get_messages(2, 1, None, 10)["messages"]), 1)

    def test_existing_unfinished_upload_gets_a_new_storage_name(self):
        self.add_users()
        service = SessionService(self.db, lambda _: None)
        service.user = {"id": 1}
        upload = "unfinished-before-recheck"
        data = b"existing staging bytes"
        original = service.file_root / f"{upload}.part"
        original.write_bytes(data)
        with self.db._connect() as conn:
            conn.execute(
                """INSERT INTO upload_sessions
                   (upload_id, user_id, target, target_id, file_name, mime_type, size, sha256,
                    received, created_at)
                   VALUES (?, 1, 'chat', 1, 'old.bin', 'application/octet-stream', ?, '', ?, ?)""",
                (upload, len(data), len(data), now_iso()),
            )
        self.assertEqual(service.dispatch("resume_file_upload", {"upload_id": upload})["received"], len(data))
        reply = service.dispatch("finish_file_upload", {
            "upload_id": upload, "sha256": hashlib.sha256(data).hexdigest(),
        })
        name = self.db.get_attachment(2, reply["attachment_id"])["storage_name"]
        self.assertEqual((service.file_root / name).read_bytes(), data)
        self.assertFalse(original.exists())

    def test_tls_and_aead_in_memory_without_network_permissions(self):
        hostname = fixture_onion()
        server_context, certificate = server_tls(self.root, hostname)
        client_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client_context.minimum_version = ssl.TLSVersion.TLSv1_3
        client_context.set_alpn_protocols([ALPN])
        client_context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(certificate))

        class MemoryEndpoint:
            def __init__(self, context, server_side, peer_input, input_bio):
                self.input_bio = input_bio
                self.output_bio = ssl.MemoryBIO()
                self.peer_input = peer_input
                self.tls = context.wrap_bio(self.input_bio, self.output_bio, server_side=server_side,
                                            server_hostname=None if server_side else hostname)
                self.timeout = None

            def drain(self):
                outgoing = self.output_bio.read()
                if outgoing:
                    self.peer_input.write(outgoing)

            def sendall(self, data):
                self.tls.write(data)
                self.drain()

            def recv(self, size):
                return self.tls.read(size)

            def gettimeout(self):
                return self.timeout

            def settimeout(self, value):
                self.timeout = value

            def __getattr__(self, name):
                return getattr(self.tls, name)

        def connect(client_context):
            client_input, server_input = ssl.MemoryBIO(), ssl.MemoryBIO()
            client = MemoryEndpoint(client_context, False, server_input, client_input)
            server = MemoryEndpoint(server_context, True, client_input, server_input)
            pending = [client, server]
            for _ in range(10):
                for endpoint in pending[:]:
                    try:
                        endpoint.tls.do_handshake()
                    except ssl.SSLWantReadError:
                        pass
                    else:
                        pending.remove(endpoint)
                    finally:
                        endpoint.drain()
                if not pending:
                    return client, server
            self.fail("TLS handshake did not finish in memory")

        client, server = connect(client_context)
        writer = server_channel(server)
        reader = client_channel(client)
        request = {"id": 1, "action": "ping", "payload": {}}
        reader.send(request)
        remote = writer.recv()
        self.assertEqual(remote, request)
        result = SessionService(self.db, lambda _: None).dispatch(remote["action"], remote["payload"])
        writer.send({"id": 1, "ok": True, "result": result})
        self.assertEqual(reader.recv(), {"id": 1, "ok": True, "result": {"pong": True}})

        _, other = server_tls(self.root / "other", hostname)
        wrong_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        wrong_context.minimum_version = ssl.TLSVersion.TLSv1_3
        wrong_context.set_alpn_protocols([ALPN])
        wrong_context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(other))
        with self.assertRaises(ssl.SSLCertVerificationError):
            connect(wrong_context)

    def test_client_server_tls_and_aead_on_loopback(self):
        client_root = Path(__file__).parents[1] / "desktop"
        if not (client_root / "enigma" / "client" / "api.py").is_file():
            self.skipTest("Desktop sources are required for the paired integration test")
        import enigma
        enigma.__path__.append(str(client_root / "enigma"))
        from enigma.client.api import APIError, EnigmaAPI
        import socks
        hostname = fixture_onion()
        context, certificate = server_tls(self.root, hostname)
        self.assertEqual(server_tls(self.root, hostname)[1], certificate)
        address = parse_address(build_address(hostname, 80, certificate))
        runtime = TCPRuntime(self.db, lambda _: None)
        runtime.start(context)
        self.addCleanup(runtime.stop)

        def connect_loopback(sock, address):
            self.assertEqual(address, (hostname, 80))
            self.assertTrue(sock.proxy[3])  # Remote DNS remains enabled on the SOCKS request.
            try:
                socket.socket.connect(sock, ("127.0.0.1", runtime.port))
            except PermissionError as exc:
                if getattr(exc, "winerror", None) == 10013 and os.environ.get("ENIGMA_REQUIRE_TCP_TEST") != "1":
                    self.skipTest("Windows sandbox denied loopback (WinError 10013)")
                raise

        with patch.object(socks.socksocket, "connect", connect_loopback):
            first, second = EnigmaAPI(), EnigmaAPI()
            self.addCleanup(first.close)
            self.addCleanup(second.close)
            first.connect(address, 9050)
            second.connect(address, 9050)
            self.assertNotEqual(first.channel.send_key, second.channel.send_key)
            self.assertNotEqual(first.channel.nonce_prefix, second.channel.nonce_prefix)
            self.assertEqual(first.request("ping"), {"pong": True})
            self.add_users()
            alice, bob = self.db.create_auth_token(1), self.db.create_auth_token(2)
            first.request("resume_session", token=alice)
            second.request("resume_session", token=bob)
            self.assertTrue(first.request("list_devices")["devices"][0]["is_current"])
            self.assertEqual(len(second.request("list_devices")["devices"]), 1)

            from enigma.common.profile import AVATAR_BYTES, encode_avatar

            avatar = encode_avatar(bytes([11, 72, 143]) * (AVATAR_BYTES // 3))
            profile = first.request("update_profile", display_name="Алиса", avatar=avatar)
            self.assertEqual(first.request("get_profile"), profile)
            peer = second.request("list_chats")["chats"][0]
            self.assertEqual(peer["peer_display_name"], "Алиса")
            photos = second.request("get_chat_avatars", public_ids=[peer["peer_public_id"]])["avatars"]
            self.assertEqual(photos[0]["avatar"], avatar)
            self.assertEqual(photos[0]["avatar_revision"], peer["peer_avatar_revision"])

            def chunk(upload_id, offset, data):
                return first.request("upload_file_chunk", upload_id=upload_id, offset=offset,
                                     data=base64.b64encode(data).decode())

            for interrupted in (False, True):
                data = b"fixture file contents" * (3 if interrupted else 1)
                checksum = hashlib.sha256(data).hexdigest()
                upload = first.request("start_file_upload", target="chat", target_id=1,
                                       size=len(data), file_name="test.bin", sha256=checksum)["upload_id"]
                if interrupted:
                    split = len(data) // 2
                    chunk(upload, 0, data[:split])
                    first.close()
                    first.connect(address, 9050)
                    first.request("resume_session", token=alice)
                    self.assertEqual(first.request("resume_file_upload", upload_id=upload)["received"], split)
                    chunk(upload, split, data[split:])
                else:
                    chunk(upload, 0, data)
                item = first.request("finish_file_upload", upload_id=upload, sha256=checksum)
                reply = second.request("download_file_chunk", attachment_id=item["attachment_id"], offset=0)
                self.assertEqual(base64.b64decode(reply["data"]), data)
                self.assertEqual(reply["sha256"], checksum)
                self.assertTrue(reply["done"])

            with self.db._connect() as conn:
                conn.execute("INSERT INTO users VALUES (3,'public3','user3','3@example.test','unused',?)", (now_iso(),))
            visitor = EnigmaAPI()
            self.addCleanup(visitor.close)
            visitor.connect(address, 9050)
            visitor.request("resume_session", token=self.db.create_auth_token(3))
            for action, payload in (
                ("get_messages", {"chat_id": 1}),
                ("download_file_chunk", {"attachment_id": item["attachment_id"], "offset": 0}),
                ("issue_transfer_token", {"direction": "download", "resource": item["attachment_id"]}),
            ):
                with self.subTest(action=action), self.assertRaises(APIError):
                    visitor.request(action, **payload)

            detached = EnigmaAPI()
            self.addCleanup(detached.close)
            detached.connect(address, 9050)
            detached.request("resume_session", token=self.db.create_auth_token(1))
            other_device = next(row for row in first.request("list_devices")["devices"] if not row["is_current"])
            first.request("terminate_device", session_id=other_device["session_id"])
            with self.assertRaises(APIError) as revoked:
                detached.request("get_messages", chat_id=1)
            self.assertEqual(revoked.exception.code, "session_expired")
            self.assertTrue(first.request("list_devices")["devices"][0]["is_current"])
            _, unrelated = server_tls(self.root / "unrelated", hostname)
            untrusted = parse_address(build_address(hostname, 80, unrelated))
            with self.assertRaises(ssl.SSLCertVerificationError):
                EnigmaAPI().connect(untrusted, 9050)


if __name__ == "__main__":
    unittest.main()
