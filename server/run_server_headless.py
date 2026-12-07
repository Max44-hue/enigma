"""Headless Enigma server for Linux hosts such as Orange Pi."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import threading
import time
from pathlib import Path

from enigma.common.address import build_address
from enigma.server.tls import server_tls
from enigma.server.mailer import SMTPSettings
from enigma.common.tor import start_server_tor
from enigma.server.database import Database
from enigma.server.tcp import TCPRuntime


LOG = logging.getLogger("enigma-server")


def publish_ready(path: Path) -> None:
    """Publish readiness only after Tor and the onion service are ready."""
    payload = {
        "pid": os.getpid(),
        "invocation_id": os.environ.get("INVOCATION_ID", ""),
        "ready_at": int(time.time()),
    }
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("x", encoding="utf-8") as output:
            json.dump(payload, output)
            output.write("\n")
        temporary.chmod(0o644)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Enigma as a headless onion server")
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "data" / "server",
        help="Persistent directory for the database, files, TLS identity, and onion identity",
    )
    parser.add_argument(
        "--bridges-file",
        type=Path,
        help="UTF-8 file containing one obfs4 bridge per line; omit to use direct Tor",
    )
    parser.add_argument(
        "--status-file", type=Path,
        help="Write a non-secret readiness marker after Tor and onion startup",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        SMTPSettings.from_environment()
    except ValueError as exc:
        parser.error(str(exc))
    if args.bridges_file:
        bridge_text = args.bridges_file.read_text(encoding="utf-8")
    else:
        bridge_text = ""

    data_dir: Path = args.data_dir.expanduser().resolve()
    data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        data_dir.chmod(0o700)

    database = Database(data_dir / "enigma.sqlite3")
    tcp = TCPRuntime(database, LOG.info)
    tor = None
    stop_requested = threading.Event()

    def request_stop(_signum: int, _frame: object) -> None:
        stop_requested.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    try:
        LOG.info("Local encrypted protocol listening on 127.0.0.1:%s", tcp.port)
        tor, hostname = start_server_tor(
            data_dir / "tor",
            os.environ.get("ENIGMA_TOR_BINARY", "tor"),
            os.environ.get("ENIGMA_OBFS4PROXY", "obfs4proxy"),
            bridge_text,
            tcp.port,
            80,
            LOG.info,
            lambda percent, summary: LOG.info("Tor bootstrap %s%%: %s", percent, summary),
        )
        context, certificate = server_tls(data_dir, hostname)
        tcp.start(context)
        address = build_address(hostname, 80, certificate)
        link_path = data_dir / "connection_link.txt"
        link_path.write_text(address + "\n", encoding="ascii")
        if os.name == "posix":
            link_path.chmod(0o600)
        LOG.info("Enigma connection link saved in the service data directory")
        LOG.info("Waiting for clients")
        if args.status_file:
            try:
                publish_ready(args.status_file)
            except OSError as exc:
                LOG.warning("Could not publish panel readiness: %s", exc)
        while not stop_requested.wait(2):
            if tor.process is None or tor.process.poll() is not None:
                raise RuntimeError("Tor exited unexpectedly")
    finally:
        if args.status_file:
            try:
                args.status_file.unlink(missing_ok=True)
            except OSError as exc:
                LOG.warning("Could not remove panel readiness: %s", exc)
        LOG.info("Stopping Enigma server")
        if tor is not None:
            tor.stop()
        tcp.stop()


if __name__ == "__main__":
    main()
