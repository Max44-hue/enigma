from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Callable, Iterable

from stem.process import launch_tor_with_config


LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]


def find_free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def parse_bridges(text: str) -> list[str]:
    result: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("bridge "):
            line = line[7:].strip()
        if not line.startswith("obfs4 "):
            raise ValueError("Every bridge line must start with 'obfs4 '")
        result.append(line)
    return result


def resolve_binary(configured: str, fallback: str) -> str:
    candidate = configured.strip() or os.environ.get(
        "ENIGMA_TOR_BINARY" if fallback == "tor" else "ENIGMA_OBFS4PROXY", ""
    )
    resolved = shutil.which(candidate or fallback)
    if not resolved:
        raise FileNotFoundError(f"Could not find {fallback}; select its executable")
    return resolved


class TorInstance:
    def __init__(self, process: object, socks_port: int | None = None) -> None:
        self.process = process
        self.socks_port = socks_port

    def stop(self) -> None:
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except Exception:
                self.process.kill()
            self.process = None


def _bridge_config(bridges: list[str], obfs4_binary: str) -> dict[str, object]:
    if not bridges:
        return {}
    obfs = resolve_binary(obfs4_binary, "obfs4proxy")
    try:
        probe = subprocess.run(
            [obfs, "--version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    except OSError as exc:
        raise RuntimeError(f"Cannot start obfs4 transport: {obfs}: {exc}") from exc
    if probe.returncode != 0:
        details = (probe.stderr or probe.stdout).strip()
        raise RuntimeError(f"obfs4 transport check failed: {details or probe.returncode}")
    return {
        "UseBridges": "1",
        # Tor on Windows passes surrounding quotes to CreateProcess as part of
        # the executable name. Stem already passes this value as one torrc
        # option, so an absolute path without quotes is correct here.
        "ClientTransportPlugin": f"obfs4 exec {obfs}",
        "Bridge": bridges,
    }


def _launch(
    config: dict[str, object],
    tor_binary: str,
    on_log: LogCallback,
    on_progress: ProgressCallback,
) -> object:
    bootstrap_re = re.compile(r"Bootstrapped (\d+)%: (.*)")

    def init_handler(line: str) -> None:
        on_log(line)
        match = bootstrap_re.search(line)
        if match:
            on_progress(int(match.group(1)), match.group(2))

    return launch_tor_with_config(
        config=config,
        tor_cmd=resolve_binary(tor_binary, "tor"),
        init_msg_handler=init_handler,
        timeout=300 if os.name == "posix" else 90,
        take_ownership=True,
    )


def start_client_tor(
    data_dir: Path,
    tor_binary: str,
    obfs4_binary: str,
    bridge_text: str,
    on_log: LogCallback,
    on_progress: ProgressCallback,
) -> TorInstance:
    data_dir.mkdir(parents=True, exist_ok=True)
    socks_port = find_free_port()
    bridges = parse_bridges(bridge_text)
    config: dict[str, object] = {
        "DataDirectory": str(data_dir.resolve()),
        "SocksPort": str(socks_port),
        "Log": "notice stdout",
    }
    config.update(_bridge_config(bridges, obfs4_binary))
    process = _launch(config, tor_binary, on_log, on_progress)
    return TorInstance(process, socks_port)


def start_server_tor(
    data_dir: Path,
    tor_binary: str,
    obfs4_binary: str,
    bridge_text: str,
    local_port: int,
    virtual_port: int,
    on_log: LogCallback,
    on_progress: ProgressCallback,
) -> tuple[TorInstance, str]:
    data_dir.mkdir(parents=True, exist_ok=True)
    onion_dir = data_dir / "onion_service"
    onion_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        data_dir.chmod(0o700)
        onion_dir.chmod(0o700)
    bridges = parse_bridges(bridge_text)
    config: dict[str, object] = {
        "DataDirectory": str(data_dir.resolve()),
        "SocksPort": "0",
        "HiddenServiceDir": str(onion_dir.resolve()),
        "HiddenServiceVersion": "3",
        "HiddenServicePort": f"{virtual_port} 127.0.0.1:{local_port}",
        "Log": "notice stdout",
    }
    config.update(_bridge_config(bridges, obfs4_binary))
    process = _launch(config, tor_binary, on_log, on_progress)
    hostname_path = onion_dir / "hostname"
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        if hostname_path.exists():
            hostname = hostname_path.read_text(encoding="ascii").strip()
            if hostname.endswith(".onion"):
                return TorInstance(process), hostname
        time.sleep(0.25)
    process.terminate()
    raise TimeoutError("Tor did not publish the onion service hostname")

