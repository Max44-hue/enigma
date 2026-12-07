"""Fixed-length RGB avatar format shared by the client and server."""

import base64

AVATAR_SIDE = 96
AVATAR_BYTES = AVATAR_SIDE * AVATAR_SIDE * 3
AVATAR_WIRE_SIZE = 4 * ((AVATAR_BYTES + 2) // 3)
AVATAR_BATCH_SIZE = 12
DISPLAY_NAME_LENGTH = 48


def encode_avatar(pixels: bytes) -> str:
    if len(pixels) != AVATAR_BYTES:
        raise ValueError("Invalid avatar size")
    return base64.b64encode(pixels).decode("ascii")


def decode_avatar(value: object) -> bytes:
    if not isinstance(value, str) or len(value) != AVATAR_WIRE_SIZE:
        raise ValueError("Invalid avatar size")
    pixels = base64.b64decode(value, validate=True)
    if len(pixels) != AVATAR_BYTES:
        raise ValueError("Invalid avatar size")
    return pixels
