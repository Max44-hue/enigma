from __future__ import annotations

import socket
import socketserver
import ssl
import threading
from typing import Callable

from enigma.common.crypto import server_channel
from enigma.common.framing import ProtocolError

from .database import AppError, Database
from .service import SessionService


class BoundedWorkers:
    request_queue_size = 32
    max_workers = 32

    def process_request(self, request, client_address):
        if not self.worker_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.worker_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.worker_slots.release()


class EnigmaTCPServer(BoundedWorkers, socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address: tuple[str, int], database: Database, log: Callable[[str], None]):
        self.database = database
        self.log = log
        self.context: ssl.SSLContext | None = None
        self.worker_slots = threading.BoundedSemaphore(self.max_workers)
        self.handshake_slots = threading.BoundedSemaphore(8)
        super().__init__(address, EnigmaHandler)


class EnigmaHandler(socketserver.BaseRequestHandler):
    server: EnigmaTCPServer

    def handle(self) -> None:
        context = self.server.context
        if context is None or not self.server.handshake_slots.acquire(blocking=False):
            return
        try:
            self.request.settimeout(15)
            tls = context.wrap_socket(self.request, server_side=True)
        except OSError:
            return
        finally:
            self.server.handshake_slots.release()
        with tls:
            try:
                channel = server_channel(tls)
                tls.settimeout(30)
                service = SessionService(self.server.database, self.server.log)
                while True:
                    request = channel.recv()
                    request_id = request.get("id")
                    action = request.get("action")
                    payload = request.get("payload")
                    if (type(request_id) is not int or not 1 <= request_id < 1 << 63 or
                            not isinstance(action, str) or not 1 <= len(action) <= 64 or
                            not isinstance(payload, dict) or len(payload) > 24):
                        raise ProtocolError("Invalid RPC envelope")
                    try:
                        result = service.dispatch(action, payload)
                        response = {"id": request_id, "ok": True, "result": result}
                    except AppError as exc:
                        response = {"id": request_id, "ok": False,
                                    "error": {"code": exc.code, "message": exc.message}}
                    except (TypeError, ValueError, OverflowError):
                        response = {"id": request_id, "ok": False,
                                    "error": {"code": "invalid_request", "message": "Invalid request"}}
                    except Exception as exc:
                        self.server.log(f"RPC failed ({type(exc).__name__})")
                        response = {"id": request_id, "ok": False,
                                    "error": {"code": "server_error", "message": "Request failed"}}
                    channel.send(response)
            except (OSError, ProtocolError):
                return


class TCPRuntime:
    def __init__(self, database: Database, log: Callable[[str], None]) -> None:
        self.server = EnigmaTCPServer(("127.0.0.1", 0), database, log)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.maintenance_stop = threading.Event()
        self.maintenance = threading.Thread(target=self._maintain, daemon=True)

    def _maintain(self) -> None:
        service = SessionService(self.server.database, self.server.log)
        while not self.maintenance_stop.is_set():
            try:
                service.cleanup_uploads()
            except Exception as exc:
                self.server.log(f"Attachment cleanup failed ({type(exc).__name__})")
            if self.maintenance_stop.wait(900):
                break

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    def start(self, context: ssl.SSLContext) -> None:
        self.server.context = context
        self.thread.start()
        self.maintenance.start()

    def stop(self) -> None:
        self.maintenance_stop.set()
        if self.thread.is_alive():
            self.server.shutdown()
            self.thread.join()
        self.server.server_close()
