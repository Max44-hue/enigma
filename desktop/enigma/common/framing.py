from __future__ import annotations

import json
import socket
import struct
import time
from typing import Any

MAX_FRAME_SIZE = 2 * 1024 * 1024
FRAME_SECONDS = 30.0


class ProtocolError(Exception):
    pass


def recv_exact(sock: socket.socket, size: int, deadline: float) -> bytes:
    data = bytearray()
    while len(data) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Frame deadline exceeded")
        sock.settimeout(remaining)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Connection closed")
        data.extend(chunk)
    return bytes(data)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    if not 0 < len(payload) <= MAX_FRAME_SIZE:
        raise ProtocolError("Invalid frame size")
    sock.sendall(struct.pack("!I", len(payload)) + payload)


def recv_frame(sock: socket.socket, *, idle_timeout: float | None = None,
               frame_timeout: float = FRAME_SECONDS, max_size: int = MAX_FRAME_SIZE) -> bytes:
    saved_timeout = sock.gettimeout()
    try:
        # Keep idle time separate from the budget for a partially delivered frame.
        first = recv_exact(sock, 1, time.monotonic() + (idle_timeout or frame_timeout))
        deadline = time.monotonic() + frame_timeout
        size = struct.unpack("!I", first + recv_exact(sock, 3, deadline))[0]
        if not 0 < size <= max_size:
            raise ProtocolError("Invalid frame size")
        return recv_exact(sock, size, deadline)
    finally:
        try:
            sock.settimeout(saved_timeout)
        except OSError:
            pass


def decode_object(payload: bytes) -> dict[str, Any]:
    def reject_constant(value: str) -> None:
        raise ValueError(f"Non-finite JSON value: {value}")

    try:
        value = json.loads(payload, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        raise ProtocolError("Invalid JSON frame") from None
    if not isinstance(value, dict):
        raise ProtocolError("Expected a JSON object")
    return value


def send_json(sock: socket.socket, value: dict[str, Any]) -> None:
    send_frame(sock, json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8"))


def recv_json(sock: socket.socket) -> dict[str, Any]:
    return decode_object(recv_frame(sock, frame_timeout=10, max_size=4096))
