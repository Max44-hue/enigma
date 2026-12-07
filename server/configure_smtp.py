"""One-time interactive Gmail SMTP setup on the Orange Pi."""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path


ENV_FILE = Path("/etc/enigma/server.env")


def main() -> None:
    email = input("Gmail address used to send Enigma codes: ").strip()
    if not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", email):
        raise SystemExit("Invalid email address")

    password = input("Google app password (visible): ").replace(" ", "")
    if not re.fullmatch(r"[A-Za-z0-9]+", password):
        raise SystemExit("App password must contain letters and digits only")
    confirmation = input("Repeat app password (visible): ").replace(" ", "")
    if password != confirmation:
        raise SystemExit("Passwords did not match; no configuration was changed")

    ENV_FILE.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    content = (
        "ENIGMA_SMTP_HOST=smtp.gmail.com\n"
        "ENIGMA_SMTP_PORT=587\n"
        f"ENIGMA_SMTP_USERNAME={email}\n"
        f"ENIGMA_SMTP_PASSWORD={password}\n"
        f"ENIGMA_SMTP_FROM={email}\n"
        "ENIGMA_SMTP_STARTTLS=true\n"
    )
    temp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="ascii", dir=ENV_FILE.parent, delete=False
        ) as temp:
            temp_name = temp.name
            temp.write(content)
        os.chmod(temp_name, 0o600)
        os.replace(temp_name, ENV_FILE)
    finally:
        if temp_name is not None and os.path.exists(temp_name):
            os.unlink(temp_name)
    print(f"SMTP settings saved to {ENV_FILE} (mode 600).")


if __name__ == "__main__":
    main()
