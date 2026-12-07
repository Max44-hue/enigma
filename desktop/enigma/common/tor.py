from __future__ import annotations

import hashlib
import os
import queue
import re
import shutil
import socket
import subprocess
import time
import tempfile
import threading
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


class TorProfileBusy(RuntimeError):
    pass


class TorInstance:
    def __init__(self, process: object, socks_port: int | None = None,
                 temporary_profile: tempfile.TemporaryDirectory | None = None) -> None:
        self.process = process
        self.socks_port = socks_port
        self.temporary_profile = temporary_profile

    def alive(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def stop(self) -> None:
        process, self.process = self.process, None
        try:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        finally:
            if self.temporary_profile is not None:
                self.temporary_profile.cleanup()
                self.temporary_profile = None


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


APPROVED_BINARIES = {
    "tor.exe": "90bbdcafd586feeA608a5e9b7d3959f4ee194f7770755cfde8fab240e9773ad1".lower(),
    "lyrebird.exe": "6e218e85f9a7ae2481f5402ded822471a9a9d0c7e66b05db3842b93fa5c1f02e",
}


def bundled_binary(configured: str, name: str) -> str:
    location = Path(configured)
    if location.name.lower() != name or not location.is_absolute() or not location.is_file():
        raise ValueError(f"The bundled {name} is missing")
    with location.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    if digest != APPROVED_BINARIES[name]:
        raise ValueError(f"The bundled {name} failed its integrity check")
    return str(location)


def _launch(
    config: dict[str, object], tor_binary: str, on_log: LogCallback, on_progress: ProgressCallback,
) -> subprocess.Popen:
    bootstrap = re.compile(r"Bootstrapped (\d+)%(?: \([^)]+\))?:")
    stages = queue.Queue(maxsize=128)
    finished = threading.Event()
    locked = threading.Event()
    output_closed = threading.Event()
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False) as torrc:
        path = Path(torrc.name)
        for key, value in config.items():
            items = value if isinstance(value, list) else [value]
            for item in items:
                torrc.write(f"{key} {item}\n")
    process = None

    def drain() -> None:
        assert process is not None and process.stdout is not None
        try:
            for line in process.stdout:
                if finished.is_set():
                    continue
                if "another Tor process is running with the same data directory" in line:
                    locked.set()
                match = bootstrap.search(line)
                if match:
                    progress = int(match.group(1))
                    try:
                        stages.put_nowait(progress)
                    except queue.Full:
                        pass
        finally:
            process.stdout.close()
            output_closed.set()

    try:
        process = subprocess.Popen(
            [tor_binary, "-f", str(path), "__OwningControllerProcess", str(os.getpid())],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            text=True, encoding="utf-8", errors="replace",
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        threading.Thread(target=drain, daemon=True).start()
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            try:
                progress = stages.get(timeout=0.25)
            except queue.Empty:
                if process.poll() is not None:
                    output_closed.wait(0.5)
                    if locked.is_set():
                        raise TorProfileBusy("Tor profile is being used by another process")
                    raise RuntimeError(f"Tor stopped during startup (exit code {process.returncode})")
                continue
            on_log(f"Tor: {progress}%")
            on_progress(progress, "Tor")
            if progress == 100:
                return process
        raise TimeoutError("Tor did not finish starting within two minutes")
    except BaseException:
        if process is not None:
            TorInstance(process).stop()
        raise
    finally:
        finished.set()
        path.unlink(missing_ok=True)


def start_client_tor(
    data_dir: Path,
    tor_binary: str,
    obfs4_binary: str,
    bridge_text: str,
    on_log: LogCallback,
    on_progress: ProgressCallback,
) -> TorInstance:
    data_dir.mkdir(parents=True, exist_ok=True)
    bridges = parse_bridges(bridge_text)
    tor_binary = bundled_binary(tor_binary, "tor.exe")
    if bridges:
        obfs4_binary = bundled_binary(obfs4_binary, "lyrebird.exe")
    config = _bridge_config(bridges, obfs4_binary)

    def launch(profile: Path, temporary: tempfile.TemporaryDirectory | None = None) -> TorInstance:
        socks_port = find_free_port()
        options = {
            "DataDirectory": str(profile.resolve()),
            "SocksPort": f"127.0.0.1:{socks_port} IsolateSOCKSAuth",
            "Log": "notice stdout",
            **config,
        }
        process = _launch(options, tor_binary, on_log, on_progress)
        return TorInstance(process, socks_port, temporary)

    try:
        return launch(data_dir)
    except TorProfileBusy:
        on_log("tor_profile_busy")
        on_progress(0, "Tor")
        temporary = tempfile.TemporaryDirectory(prefix="tor-session-", dir=data_dir.parent)
        try:
            return launch(Path(temporary.name), temporary)
        except BaseException:
            temporary.cleanup()
            raise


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
    process = launch_tor_with_config(config=config, tor_cmd=resolve_binary(tor_binary, "tor"),
                                     init_msg_handler=on_log, take_ownership=True)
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

