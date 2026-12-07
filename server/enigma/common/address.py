from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from urllib.parse import parse_qs, urlencode, urlsplit

from .crypto import b64decode, b64encode

ONION_HOST = re.compile(r"[a-z2-7]{56}\.onion", re.ASCII)


def validate_onion_host(host: str) -> None:
    if not ONION_HOST.fullmatch(host):
        raise ValueError("A valid Tor v3 onion address is required")
    address = base64.b32decode(host[:56].upper())
    checksum = hashlib.sha3_256(b".onion checksum" + address[:32] + address[34:]).digest()[:2]
    if address[34] != 3 or address[32:34] != checksum:
        raise ValueError("Invalid Tor v3 onion address checksum")


@dataclass(frozen=True)
class EnigmaAddress:
    host: str
    port: int
    certificate: bytes


def build_address(host: str, port: int, certificate: bytes) -> str:
    validate_onion_host(host)
    query = urlencode({"v": "2", "cert": b64encode(certificate)})
    return f"enigma://{host}:{port}?{query}"


def parse_address(value: str) -> EnigmaAddress:
    if len(value) > 16000:
        raise ValueError("Server link is too long")
    parsed = urlsplit(value.strip())
    if parsed.scheme != "enigma" or not parsed.hostname or parsed.username is not None or parsed.path or parsed.fragment:
        raise ValueError("Use the Enigma v2 link provided by the server administrator")
    validate_onion_host(parsed.hostname)
    query = parse_qs(parsed.query, strict_parsing=True, max_num_fields=4)
    if query.get("v") != ["2"] or set(query) != {"v", "cert"} or len(query["cert"]) != 1:
        raise ValueError("This server link needs a v2 replacement from the administrator")
    certificate = b64decode(query["cert"][0])
    port = parsed.port if parsed.port is not None else 80
    if not 0 < port <= 65535 or not 1 <= len(certificate) <= 8192:
        raise ValueError("Invalid server link")
    return EnigmaAddress(parsed.hostname, port, certificate)
