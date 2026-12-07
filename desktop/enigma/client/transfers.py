from __future__ import annotations

import base64
import re
import tempfile
from io import BytesIO
import hashlib
import mimetypes
import os
import queue
import secrets
import struct
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from PIL import Image, ImageOps
from nacl.exceptions import CryptoError
from nacl.secret import SecretBox

from enigma.common.address import EnigmaAddress

from .api import APIError, EnigmaAPI


MAX_ATTACHMENT_SIZE = 100 * 1024 * 1024
TRANSFER_CHUNK_SIZE = 1024 * 1024


class TransferCancelled(Exception):
    pass


class TransferIntegrityError(Exception):
    pass


@dataclass
class TransferTask:
    task_id: str
    direction: str
    file_name: str
    total: int
    source_path: Path | None = None
    destination_path: Path | None = None
    target: str | None = None
    target_id: int | None = None
    attachment_id: int | None = None
    upload_id: str | None = None
    upload_started: bool = False
    completed: int = 0
    status: str = "Queued"
    cancel_event: threading.Event = field(default_factory=threading.Event)
    retries: int = 0
    partial_path: Path | None = None
    preview: bool = False
    preview_data: bytes | None = None
    partial_box: SecretBox | None = None
    mime_type: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    final: bool = False


class TransferManager:
    """Bounded parallel file transfer queue using dedicated encrypted Tor streams."""

    def __init__(
        self,
        address: EnigmaAddress,
        socks_port: int,
        request: Callable[..., dict[str, Any]],
        tor_alive: Callable[[], bool],
        events: queue.Queue[tuple[str, Any]],
        workers: int = 2,
    ) -> None:
        self.address = address
        self.socks_port = socks_port
        self.request = request
        self.tor_alive = tor_alive
        self.events = events
        self.tasks: dict[str, TransferTask] = {}
        self.pending: queue.Queue[TransferTask | None] = queue.Queue()
        self.closed = threading.Event()
        self.threads = [
            threading.Thread(target=self._worker, name=f"enigma-transfer-{index + 1}", daemon=True)
            for index in range(max(1, min(workers, 2)))
        ]
        for thread in self.threads:
            thread.start()

    def add_upload(self, source: Path, target: str, target_id: int) -> TransferTask:
        size = source.stat().st_size
        if size <= 0:
            raise ValueError("The selected file is empty")
        if size > MAX_ATTACHMENT_SIZE:
            raise ValueError("Files are limited to 100 MB")
        task = TransferTask(
            task_id=secrets.token_urlsafe(9),
            direction="Upload",
            file_name=source.name,
            total=size,
            source_path=source,
            target=target,
            target_id=target_id,
            upload_id=secrets.token_urlsafe(24),
        )
        self._enqueue(task)
        return task

    def add_download(
        self, attachment_id: int, file_name: str, size: int, destination: Path | None, *, preview: bool = False
    ) -> TransferTask:
        limit = 25 * 1024**2 if preview else MAX_ATTACHMENT_SIZE
        if not 0 < size <= limit:
            raise TransferIntegrityError("Invalid attachment size")
        task = TransferTask(
            task_id=secrets.token_urlsafe(9),
            direction="Download",
            file_name=file_name,
            total=max(0, int(size)),
            destination_path=destination,
            attachment_id=attachment_id,
            preview=preview,
        )
        self._enqueue(task)
        return task

    def add_forward(self, attachment_id: int, file_name: str, size: int, mime_type: str,
                    target: str, target_id: int) -> TransferTask:
        if not 0 < size <= MAX_ATTACHMENT_SIZE or attachment_id <= 0:
            raise TransferIntegrityError("Invalid attachment")
        task = TransferTask(
            task_id=secrets.token_urlsafe(9), direction="Forward", file_name=file_name,
            total=size, target=target, target_id=target_id, attachment_id=attachment_id,
            upload_id=secrets.token_urlsafe(24), mime_type=mime_type,
        )
        self._enqueue(task)
        return task

    def _enqueue(self, task: TransferTask) -> None:
        if self.closed.is_set():
            raise RuntimeError("Transfer manager is closed")
        self.tasks[task.task_id] = task
        self.events.put(("transfer_added", task))
        self.pending.put(task)

    def cancel(self, task_id: str) -> None:
        task = self.tasks.get(task_id)
        if task:
            task.cancel_event.set()
            self._update(task, "Cancelling…")

    def close(self) -> None:
        self.closed.set()
        for task in self.tasks.values():
            task.cancel_event.set()
        for _ in self.threads:
            self.pending.put(None)

    def _connect(self, task: TransferTask, direction: str | None = None) -> EnigmaAPI:
        if not self.tor_alive():
            raise APIError("tor_stopped", "The local Tor process stopped")
        direction = direction or task.direction.lower()
        resource = task.upload_id if direction == "upload" else task.attachment_id
        grant = self.request("issue_transfer_token", direction=direction, resource=resource)
        api = EnigmaAPI()
        try:
            api.connect(self.address, self.socks_port)
            api.request("authenticate_transfer", token=grant["token"])
            return api
        except BaseException:
            api.close()
            raise

    def _worker(self) -> None:
        while not self.closed.is_set():
            task = self.pending.get()
            if task is None:
                break
            api = None
            retry = False
            try:
                if task.cancel_event.is_set():
                    raise TransferCancelled()
                self._update(task, "Connecting through Tor…")
                api = self._connect(task, "upload" if task.direction == "Forward" else None)
                if task.direction == "Forward":
                    self._forward(api, task)
                elif task.direction == "Upload":
                    self._upload(api, task)
                else:
                    self._download(api, task)
                self._update(task, "Completed", completed=task.total, final=True)
            except TransferCancelled:
                self._update(task, "Cancelled", final=True)
            except Exception as exc:
                transient = isinstance(exc, (OSError, EOFError)) or (
                    isinstance(exc, APIError) and exc.code in
                    {"not_connected", "invalid_transfer_token", "busy"}
                )
                if transient and task.retries < 8 and not task.cancel_event.is_set() and not self.closed.is_set():
                    task.retries += 1
                    retry = True
                    self._update(task, "Connection lost — retrying…")
                else:
                    self._update(task, f"Failed: {exc}", final=True)
            finally:
                if api is not None:
                    self._release(api)
                if not retry and task.partial_path is not None:
                    task.partial_path.unlink(missing_ok=True)
                    task.partial_path = None
                    task.partial_box = None
            if retry:
                if self.closed.wait(min(30, 2 ** min(task.retries, 5))):
                    if task.partial_path is not None:
                        task.partial_path.unlink(missing_ok=True)
                        task.partial_path = None
                        task.partial_box = None
                else:
                    self.pending.put(task)

    @staticmethod
    def _release(api: EnigmaAPI) -> None:
        try:
            if api.channel is not None:
                api.request("release_transfer")
        except Exception:
            pass
        finally:
            api.close()

    def _forward(self, upload: EnigmaAPI, task: TransferTask) -> None:
        download = self._connect(task, "download")
        try:
            if task.upload_started:
                started = upload.request("resume_file_upload", upload_id=task.upload_id)
            else:
                started = upload.request(
                    "start_file_upload", upload_id=task.upload_id, target=task.target, target_id=task.target_id,
                    file_name=task.file_name, mime_type=task.mime_type or "application/octet-stream", size=task.total,
                )
                task.upload_started = True
            sent = started.get("received", 0)
            if type(sent) is not int or not 0 <= sent <= task.total:
                raise TransferIntegrityError("Invalid forwarded upload offset")
            received = 0

            def relay(chunk: bytes) -> None:
                nonlocal sent, received
                skipped = max(0, sent - received)
                received += len(chunk)
                remaining = chunk[skipped:]
                if remaining:
                    response = upload.request(
                        "upload_file_chunk", upload_id=task.upload_id, offset=sent,
                        data=base64.b64encode(remaining).decode("ascii"),
                    )
                    sent += len(remaining)
                    if type(response.get("received")) is not int or response["received"] != sent:
                        raise TransferIntegrityError("Invalid forwarded upload acknowledgement")

            checksum = self._receive_file(download, task, relay, 0, hashlib.sha256(), "Forwarding…")
            upload.request("finish_file_upload", upload_id=task.upload_id, sha256=checksum)
        except (TransferCancelled, TransferIntegrityError):
            if task.upload_started:
                try:
                    upload.request("cancel_file_upload", upload_id=task.upload_id)
                except (APIError, OSError):
                    pass
            raise
        finally:
            self._release(download)

    def _upload(self, api: EnigmaAPI, task: TransferTask) -> None:
        if task.source_path is None or task.target is None or task.target_id is None:
            raise ValueError("Invalid upload task")
        mime_type = mimetypes.guess_type(task.file_name)[0] or "application/octet-stream"
        if task.upload_started and task.upload_id:
            started = api.request("resume_file_upload", upload_id=task.upload_id)
        else:
            task.upload_id = task.upload_id or secrets.token_urlsafe(24)
            started = api.request(
                "start_file_upload", target=task.target, target_id=task.target_id,
                file_name=task.file_name, mime_type=mime_type, size=task.total,
                upload_id=task.upload_id,
            )
            task.upload_id = str(started["upload_id"])
            task.upload_started = True
        upload_id = task.upload_id
        digest = hashlib.sha256()
        sent = int(started.get("received", 0))
        if sent > task.total or sent < 0:
            raise OSError("Invalid saved upload offset")
        try:
            self._update(task, "Uploading…", completed=sent)
            with task.source_path.open("rb") as source:
                remaining = sent
                while remaining:
                    prefix = source.read(min(TRANSFER_CHUNK_SIZE, remaining))
                    if not prefix:
                        raise OSError("The source file changed")
                    digest.update(prefix)
                    remaining -= len(prefix)
                while sent < task.total:
                    if task.cancel_event.is_set() or self.closed.is_set():
                        raise TransferCancelled()
                    chunk = source.read(TRANSFER_CHUNK_SIZE)
                    if not chunk:
                        raise OSError("The file changed while it was being sent")
                    digest.update(chunk)
                    api.request(
                        "upload_file_chunk",
                        upload_id=upload_id,
                        offset=sent,
                        data=base64.b64encode(chunk).decode("ascii"),
                    )
                    sent += len(chunk)
                    self._update(task, "Uploading…", completed=sent)
            api.request(
                "finish_file_upload", upload_id=upload_id, sha256=digest.hexdigest()
            )
        except TransferCancelled:
            try: api.request("cancel_file_upload", upload_id=upload_id)
            except Exception: pass
            raise
        except Exception:
            raise

    def _download(self, api: EnigmaAPI, task: TransferTask) -> None:
        if task.attachment_id is None:
            raise ValueError("Invalid download task")
        digest = hashlib.sha256()
        if task.preview:
            with BytesIO() as data:
                self._receive_file(api, task, data.write, 0, digest)
                data.seek(0)
                task.preview_data = decode_preview(data)
            return
        if task.destination_path is None:
            raise ValueError("No download destination")
        if task.partial_path is None:
            fd, name = tempfile.mkstemp(prefix=".enigma-", suffix=".part", dir=task.destination_path.parent)
            os.close(fd)
            task.partial_path = Path(name)
            task.partial_box = SecretBox(os.urandom(SecretBox.KEY_SIZE))
        assert task.partial_box is not None
        offset = 0
        with task.partial_path.open("rb") as source:
            for chunk in read_partial(source, task.partial_box, task.total):
                digest.update(chunk)
                offset += len(chunk)
        with task.partial_path.open("ab") as output:
            def append(chunk: bytes) -> None:
                nonlocal offset
                # Bind each independently encrypted record to its file offset.
                record = task.partial_box.encrypt(struct.pack("!Q", offset) + chunk)
                output.write(struct.pack("!I", len(record)) + record)
                offset += len(chunk)

            expected_hash = self._receive_file(api, task, append, offset, digest)
        if task.cancel_event.is_set() or self.closed.is_set():
            raise TransferCancelled()
        fd, name = tempfile.mkstemp(prefix=".enigma-save-", dir=task.destination_path.parent)
        staging = Path(name)
        try:
            checked = hashlib.sha256()
            with os.fdopen(fd, "wb") as target, task.partial_path.open("rb") as source:
                for chunk in read_partial(source, task.partial_box, task.total):
                    target.write(chunk)
                    checked.update(chunk)
            if checked.hexdigest() != expected_hash:
                raise TransferIntegrityError("Downloaded file changed before saving")
            os.replace(staging, task.destination_path)
        finally:
            staging.unlink(missing_ok=True)

    def _receive_file(self, api: EnigmaAPI, task: TransferTask, write: Callable[[bytes], Any],
                      offset: int, digest, status: str = "Downloading…") -> str:
        expected_hash = None
        self._update(task, status, completed=offset)
        while True:
            if task.cancel_event.is_set() or self.closed.is_set():
                raise TransferCancelled()
            result = api.request("download_file_chunk", attachment_id=task.attachment_id, offset=offset)
            encoded = result.get("data")
            advertised_hash = result.get("sha256")
            if (not isinstance(encoded, str) or len(encoded) > ((TRANSFER_CHUNK_SIZE + 2) // 3) * 4
                    or not isinstance(advertised_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", advertised_hash)
                    or (expected_hash is not None and advertised_hash != expected_hash)
                    or type(result.get("size")) is not int or result["size"] != task.total
                    or type(result.get("attachment_id")) is not int or result["attachment_id"] != task.attachment_id
                    or type(result.get("offset")) is not int or result["offset"] != offset):
                raise TransferIntegrityError("Invalid attachment frame metadata")
            expected_hash = advertised_hash
            try:
                raw = base64.b64decode(encoded, validate=True)
            except ValueError:
                raise TransferIntegrityError("Invalid attachment encoding") from None
            next_offset = offset + len(raw)
            done = next_offset == task.total
            if (len(raw) > TRANSFER_CHUNK_SIZE or next_offset > task.total
                    or (not raw and not done) or type(result.get("next_offset")) is not int
                    or next_offset != result["next_offset"] or result.get("done") is not done):
                raise TransferIntegrityError("Invalid attachment frame size")
            if raw:
                write(raw)
            digest.update(raw)
            offset = next_offset
            self._update(task, status, completed=offset)
            if done:
                break
        if expected_hash is None or digest.hexdigest() != expected_hash:
            raise TransferIntegrityError("Downloaded file integrity check failed")
        return expected_hash

    def _update(
        self,
        task: TransferTask,
        status: str,
        completed: int | None = None,
        final: bool = False,
    ) -> None:
        task.status = status
        task.final = final
        if completed is not None:
            task.completed = max(0, min(int(completed), max(0, task.total)))
        self.events.put(
            (
                "transfer_update",
                {
                    "task_id": task.task_id,
                    "status": task.status,
                    "completed": task.completed,
                    "total": task.total,
                    "final": final,
                    "direction": task.direction,
                    "file_name": task.file_name,
                },
            )
        )


def read_partial(source, box: SecretBox, limit: int):
    offset = 0
    overhead = SecretBox.NONCE_SIZE + SecretBox.MACBYTES + 8
    while header := source.read(4):
        if len(header) != 4:
            raise TransferIntegrityError("Incomplete encrypted download record")
        size = struct.unpack("!I", header)[0]
        if not overhead < size <= overhead + TRANSFER_CHUNK_SIZE:
            raise TransferIntegrityError("Invalid encrypted download record")
        try:
            payload = box.decrypt(source.read(size))
        except CryptoError:
            raise TransferIntegrityError("Partial download authentication failed") from None
        chunk = payload[8:]
        if len(payload) != size - overhead + 8 or payload[:8] != struct.pack("!Q", offset):
            raise TransferIntegrityError("Partial download offset is invalid")
        offset += len(chunk)
        if offset > limit:
            raise TransferIntegrityError("Partial download exceeds its size limit")
        yield chunk


def decode_preview(source: BytesIO) -> bytes:
    try:
        with Image.open(source, formats=["PNG", "JPEG", "GIF", "WEBP", "BMP"]) as original:
            width, height = original.size
            if not 0 < width <= 8192 or not 0 < height <= 8192 or width * height > 24_000_000:
                raise TransferIntegrityError("Image dimensions exceed the preview limit")
            image = ImageOps.exif_transpose(original)
            image.thumbnail((1600, 1600))
            with BytesIO() as encoded:
                image.convert("RGB").save(encoded, "JPEG", quality=86)
                return encoded.getvalue()
    except (OSError, ValueError, Image.DecompressionBombError):
        raise TransferIntegrityError("Unsupported or damaged preview") from None
