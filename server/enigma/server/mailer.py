from __future__ import annotations

import os
import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Callable


@dataclass(frozen=True)
class SMTPSettings:
    host: str
    port: int
    username: str
    password: str
    sender: str
    implicit_tls: bool

    @classmethod
    def from_environment(cls) -> SMTPSettings:
        def enabled(key: str, default: str) -> bool:
            value = os.environ.get(key, default).strip().lower()
            if value not in {"1", "0", "true", "false", "yes", "no", "on", "off"}:
                raise ValueError(f"Invalid value in {key}")
            return value in {"1", "true", "yes", "on"}

        host = os.environ.get("ENIGMA_SMTP_HOST", "").strip()
        implicit_tls = enabled("ENIGMA_SMTP_SSL", "false")
        if not implicit_tls and not enabled("ENIGMA_SMTP_STARTTLS", "true"):
            raise ValueError("SMTP requires TLS")
        port = int(os.environ.get("ENIGMA_SMTP_PORT", "465" if implicit_tls else "587"))
        username = os.environ.get("ENIGMA_SMTP_USERNAME", "")
        password = os.environ.get("ENIGMA_SMTP_PASSWORD", "")
        sender = os.environ.get("ENIGMA_SMTP_FROM", username)
        if not host or not sender or not 1 <= port <= 65535 or bool(username) != bool(password):
            raise ValueError("SMTP configuration is incomplete")
        return cls(host, port, username, password, sender, implicit_tls)


class Mailer:
    def __init__(self, log: Callable[[str], None]) -> None:
        self.log = log

    def send_verification(self, recipient: str, code: str) -> None:
        self._send(recipient, "Enigma verification code",
                   f"Your Enigma verification code is {code}. It expires in 15 minutes.")
        self.log("Verification email sent")

    def send_password_recovery(self, recipient: str, code: str) -> None:
        self._send(recipient, "Enigma: Password recovery / Восстановление пароля",
                   f"Введите этот одноразовый код в приложении Enigma:\n\n{code}\n\n"
                   "Код действует 15 минут. Если вы не запрашивали восстановление, проигнорируйте письмо.\n\n"
                   "Enter this one-time code in Enigma. It expires in 15 minutes. "
                   "If you did not request password recovery, ignore this email.")
        self.log("Password recovery email sent")

    def _send(self, recipient: str, subject: str, body: str) -> None:
        settings = SMTPSettings.from_environment()
        context = ssl.create_default_context()
        if hasattr(context, "keylog_filename"):
            context.keylog_filename = None
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = settings.sender
        message["To"] = recipient
        message.set_content(body)
        factory = smtplib.SMTP_SSL if settings.implicit_tls else smtplib.SMTP
        options = {"context": context} if settings.implicit_tls else {}
        with factory(settings.host, settings.port, timeout=15, **options) as smtp:
            if not settings.implicit_tls:
                smtp.starttls(context=context)
            if settings.username:
                smtp.login(settings.username, settings.password)
            smtp.send_message(message)
