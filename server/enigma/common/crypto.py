from __future__ import annotations

import base64
import json
import os
import socket
import ssl
import struct
import threading
from typing import Any

from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_ABYTES,
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)
from nacl.exceptions import CryptoError

from .framing import ProtocolError, decode_object, recv_frame, recv_json, send_frame, send_json

PROTOCOL_VERSION = 2
ALPN = "enigma-rpc/2"
AAD = b"enigma-rpc-v2"


def b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def b64decode(value: str) -> bytes:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def check_tls(sock: ssl.SSLSocket) -> None:
    if sock.version() != "TLSv1.3" or sock.session_reused or sock.selected_alpn_protocol() != ALPN:
        raise ProtocolError("Unsupported TLS session or Enigma protocol")


class SecureChannel:
    """XChaCha20-Poly1305 framing inside an authenticated TLS 1.3 connection."""

    def __init__(self, sock: socket.socket, send_key: bytes, recv_key: bytes,
                 nonce_prefix: bytes, idle_timeout: float = 60) -> None:
        self.sock = sock
        self.send_key = send_key
        self.recv_key = recv_key
        self.nonce_prefix = nonce_prefix
        self.idle_timeout = idle_timeout
        self.send_counter = 0
        self.recv_counter = 0
        self.send_lock = threading.Lock()
        self.recv_lock = threading.Lock()
        self.failed = threading.Event()

    def close(self) -> None:
        self.failed.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()

    def _nonce(self, counter: int) -> bytes:
        if counter >= 1 << 64:
            raise ProtocolError("Nonce counter exhausted")
        return self.nonce_prefix + struct.pack("!Q", counter)

    def send(self, value: dict[str, Any]) -> None:
        plaintext = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")
        with self.send_lock:
            if self.failed.is_set():
                raise ProtocolError("Channel closed")
            try:
                nonce = self._nonce(self.send_counter)
                self.send_counter += 1
                ciphertext = crypto_aead_xchacha20poly1305_ietf_encrypt(
                    plaintext, AAD, nonce, self.send_key,
                )
                send_frame(self.sock, ciphertext)
            except BaseException:
                self.close()
                raise

    def recv(self) -> dict[str, Any]:
        with self.recv_lock:
            if self.failed.is_set():
                raise ProtocolError("Channel closed")
            try:
                ciphertext = recv_frame(self.sock, idle_timeout=self.idle_timeout)
                if len(ciphertext) < crypto_aead_xchacha20poly1305_ietf_ABYTES:
                    raise ProtocolError("Invalid encrypted frame")
                plaintext = crypto_aead_xchacha20poly1305_ietf_decrypt(
                    ciphertext, AAD, self._nonce(self.recv_counter), self.recv_key,
                )
                value = decode_object(plaintext)
                self.recv_counter += 1
                return value
            except CryptoError:
                self.close()
                raise ProtocolError("Invalid encrypted frame") from None
            except BaseException:
                self.close()
                raise


def client_channel(sock: ssl.SSLSocket) -> SecureChannel:
    check_tls(sock)
    ready = recv_json(sock)
    if ready.get("type") != "ready" or ready.get("version") != PROTOCOL_VERSION:
        raise ProtocolError("Unsupported Enigma protocol")
    material = ready.get("keys")
    try:
        keys = b64decode(material) if isinstance(material, str) else b""
    except ValueError:
        raise ProtocolError("Invalid channel keys") from None
    if len(keys) != 80 or keys[:32] == keys[32:64]:
        raise ProtocolError("Invalid channel keys")
    return SecureChannel(sock, keys[:32], keys[32:64], keys[64:])


def server_channel(sock: ssl.SSLSocket) -> SecureChannel:
    check_tls(sock)
    keys = os.urandom(80)
    send_json(sock, {"type": "ready", "version": PROTOCOL_VERSION, "keys": b64encode(keys)})
    return SecureChannel(sock, keys[32:64], keys[:32], keys[64:], idle_timeout=120)
