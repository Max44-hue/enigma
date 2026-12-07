from __future__ import annotations

import itertools
import secrets
import socket
import ssl
import hmac
import threading
from typing import Any, Callable

import socks

from enigma.common.address import EnigmaAddress, validate_onion_host
from enigma.common.crypto import ALPN, client_channel
from enigma.common.framing import ProtocolError


class OnionConnectError(OSError):
    pass


class APIError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class EnigmaAPI:
    def __init__(self) -> None:
        self.sock: socks.socksocket | None = None
        self.channel: Any = None
        self.ids = itertools.count(1)
        self.lock = threading.RLock()
        self.reconnect_target: tuple[EnigmaAddress, int] | None = None
        self.auth_token: str | None = None
        self.session_info: dict[str, Any] | None = None
        self.tor_alive = None

    def set_session(self, address: EnigmaAddress, socks_port: int, user: dict[str, Any]) -> None:
        self.reconnect_target = (address, socks_port)
        self.auth_token = str(user.get("auth_token") or "") or None
        self.session_info = user

    def connect(
        self, address: EnigmaAddress, socks_port: int, *, timeout: float = 60,
        new_circuit: bool = False, on_stage: Callable[[str], None] | None = None,
    ) -> None:
        if self.tor_alive is not None and not self.tor_alive():
            raise APIError("tor_stopped", "The local Tor process stopped")
        validate_onion_host(address.host)
        if not 0 < socks_port < 65536:
            raise OSError("Tor SOCKS port is unavailable")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.hostname_checks_common_name = False
        context.set_alpn_protocols([ALPN])
        context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(address.certificate))
        sock = socks.socksocket()
        tls = None
        try:
            credentials = {"username": "enigma", "password": secrets.token_hex(16)} if new_circuit else {}
            sock.set_proxy(socks.SOCKS5, "127.0.0.1", socks_port, rdns=True, **credentials)
            sock.settimeout(timeout)
            if on_stage is not None:
                on_stage("onion")
            try:
                sock.connect((address.host, address.port))
            except OSError as exc:
                raise OnionConnectError(str(exc)) from exc
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError:
                pass
            sock.settimeout(25)
            if on_stage is not None:
                on_stage("tls")
            tls = context.wrap_socket(sock, server_hostname=address.host)
            if not hmac.compare_digest(tls.getpeercert(binary_form=True) or b"", address.certificate):
                raise ProtocolError("The server certificate differs from the trusted link")
            if on_stage is not None:
                on_stage("session")
            channel = client_channel(tls)
            tls.settimeout(60)
            self.sock = tls
            self.channel = channel
        except BaseException:
            if tls is not None:
                tls.close()
            sock.close()
            raise

    def request(self, action: str, **payload: Any) -> dict[str, Any]:
        with self.lock:
            try:
                return self._exchange(action, payload)
            except ProtocolError:
                self.close()
                raise
            except (OSError, EOFError, APIError) as error:
                if isinstance(error, APIError) and error.code not in {"not_connected", "protocol_error"}:
                    raise
                self.close()
                if not self.reconnect_target or not self.auth_token:
                    raise
                address, port = self.reconnect_target
                try:
                    self.connect(address, port)
                    restored = self._exchange("resume_session", {"token": self.auth_token})
                    self.session_info = restored
                except APIError as resume_error:
                    self.close()
                    if resume_error.code == "session_expired":
                        raise resume_error from error
                    raise error
                except Exception:
                    self.close()
                    raise error
                # Only reads may be replayed automatically. A write may have
                # reached the server before its acknowledgement was lost.
                if action in {
                    "ping", "sync_head", "list_chats", "list_groups",
                    "list_chat_requests", "list_group_requests", "get_messages",
                    "get_group_messages", "get_chat_request_messages",
                    "list_group_members", "search_messages", "download_file_chunk", "list_devices",
                }:
                    try:
                        return self._exchange(action, payload)
                    except (ProtocolError, OSError, EOFError):
                        self.close()
                        raise
                raise error

    def _exchange(self, action: str, payload: dict[str, Any]) -> dict[str, Any]:
        if self.channel is None:
            raise APIError("not_connected", "Not connected")
        request_id = next(self.ids)
        self.channel.send({"id": request_id, "action": action, "payload": payload})
        response = self.channel.recv()
        if type(response.get("id")) is not int or response["id"] != request_id or type(response.get("ok")) is not bool:
            raise ProtocolError("Invalid RPC response envelope")
        if not response["ok"]:
            error = response.get("error")
            if (not isinstance(error, dict) or not isinstance(error.get("code"), str)
                    or not isinstance(error.get("message"), str) or len(error["message"]) > 512
                    or len(error["code"]) > 64):
                raise ProtocolError("Invalid RPC error")
            if error["code"] == "session_expired":
                self.end_session()
            raise APIError(error["code"], error["message"])
        result = response.get("result")
        if not isinstance(result, dict):
            raise ProtocolError("Invalid RPC result")
        lists = {
            "list_chats": ("chats",), "list_groups": ("groups",),
            "list_chat_requests": ("requests",), "list_group_requests": ("requests",),
            "get_messages": ("messages",), "get_group_messages": ("messages",),
            "get_chat_request_messages": ("messages",), "get_group_request_messages": ("messages",),
            "list_group_members": ("members",), "search_messages": ("matches",),
            "list_devices": ("devices",),
        }
        for field in lists.get(action, ()):
            if field in result:
                rows = result[field]
                if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                    raise ProtocolError("Invalid RPC result list")
        return result

    def close(self) -> None:
        channel, sock = self.channel, self.sock
        self.channel = self.sock = None
        if channel is not None:
            channel.close()
        elif sock is not None:
            sock.close()

    def end_session(self) -> None:
        with self.lock:
            self.close()
            self.auth_token = None
            self.session_info = None
            self.reconnect_target = None
