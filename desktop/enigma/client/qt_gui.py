from __future__ import annotations

import hashlib
import json
import os
import queue
import secrets
import shutil
import sys
import ssl
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from PyQt5.QtCore import QCoreApplication, QRectF, QObject, QRunnable, QSize, Qt, QTimer, pyqtSignal as Signal, pyqtSlot as Slot, QThreadPool
from PyQt5.QtGui import QColor, QFont, QIcon, QImage, QKeySequence, QPainter, QPainterPath, QPen, QPixmap
from PyQt5.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QColorDialog, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QFrame, QGridLayout,
    QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QMainWindow, QMenu, QMessageBox,
    QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QShortcut, QSizePolicy, QSpinBox, QStackedWidget,
    QTabWidget, QTextEdit, QVBoxLayout, QWidget,
)

from PIL import Image

from enigma.client.api import APIError, EnigmaAPI, OnionConnectError
from enigma.client.profile_crop import AvatarCrop, load_profile_photo
from enigma.client.transfers import TransferManager
from enigma.common.address import EnigmaAddress, parse_address
from enigma.common.profile import (
    AVATAR_BATCH_SIZE, AVATAR_BYTES, AVATAR_SIDE, DISPLAY_NAME_LENGTH, decode_avatar, encode_avatar,
)
from enigma.common.tor import TorInstance, start_client_tor


ROOT = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[2]
BRAND_COLOR = "#7c5cff"
DEFAULT_ACCENT_COLOR = "#ae2cba"
THEME_COLORS = {
    "light": ("#f5f7fb", "#ffffff", "#1d2433"),
    "blue": ("#e8f3fb", "#f7fcff", "#17324a"),
    "purple": ("#100d18", "#1c1529", "#f2eaff"),
    "dark": ("#171a21", "#222631", "#edf1f7"),
}
DEFAULT_CHAT_WALLPAPER = ROOT / "assets" / "chat_wallpaper.jpg"
INSTALL_PROFILE = hashlib.sha256(os.fsencode(str(ROOT))).hexdigest()[:16]
PROFILE_ROOT = Path(os.environ["LOCALAPPDATA"]) if os.name == "nt" and "LOCALAPPDATA" in os.environ else Path.home() / ".local" / "share"
CLIENT_DATA = PROFILE_ROOT / "Enigma" / INSTALL_PROFILE
PREFERENCES = CLIENT_DATA / "preferences.json"

TRANSLATIONS = {
    "Current password": "Текущий пароль",
    "New password": "Новый пароль",
    "Confirm password": "Повторите пароль",
    "Change password": "Сменить пароль",
    "Active devices": "Активные устройства",
    "Refresh devices": "Обновить список",
    "End selected session": "Завершить выбранный сеанс",
    "All devices will be signed out when you change your password.": "После смены пароля потребуется войти заново на всех устройствах.",
    "Account email": "Почта аккаунта",
    "Send recovery code": "Отправить код восстановления",
    "Recovery code": "Код восстановления",
    "Reset password": "Восстановить пароль",
    "Find a chat or group": "Поиск чатов и групп",
    "Display name": "Отображаемое имя",
    "Choose profile photo": "Выбрать фото",
    "Remove profile photo": "Удалить фото",
    "Copy ID": "Скопировать ID",
    "Save profile": "Сохранить профиль",
    "If empty, your registration name is shown.": "Если оставить поле пустым, будет отображаться имя при регистрации.",
    "Connect to Enigma": "Подключение к Enigma",
    "Paste the connection link from your server administrator.": "Вставьте ссылку, которую выдал администратор сервера.",
    "Server link": "Ссылка на сервер",
    "Paste": "Вставить",
    "obfs4 bridges": "Мосты obfs4",
    "Bridges are recommended for a more reliable connection. They help when Tor is blocked.": "Мосты рекомендуются для более надёжного подключения. Они помогают, если Tor заблокирован.",
    "Paste bridges, one per line": "Вставьте мосты, по одному в строке",
    "Connect": "Подключиться",
    "Connection log": "Журнал подключения",
    "Sign in": "Войти",
    "Register": "Регистрация",
    "Username": "Имя пользователя",
    "Password": "Пароль",
    "Email": "Почта",
    "Send verification code": "Отправить код",
    "Finish registration": "Завершить регистрацию",
    "Email code": "Код из письма",
    "6-digit code": "Код из шести цифр",
    "Chats & groups": "Чаты и группы",
    "Requests": "Заявки",
    "Transfers": "Передачи",
    "Select a chat": "Выберите переписку",
    "Members": "Участники",
    "Send": "Отправить",
    "Accept": "Принять",
    "Reject": "Отклонить",
    "Settings": "Настройки",
    "Back to chat": "Назад к чату",
    "Sign out": "Выйти из аккаунта",
    "Back": "Назад",
    "Light": "Светлая",
    "Dark": "Тёмная",
    "Pale blue": "Бледно-голубая",
    "Black-purple": "Чёрно-фиолетовая",
    "Custom colors": "Свой цвет",
    "Language": "Язык",
    "Set chat wallpaper": "Выбрать обои чата",
    "Clear": "Убрать обои",
    "New chat request": "Новая заявка в чат",
    "User ID": "ID пользователя",
    "Message": "Сообщение",
    "Send chat request": "Отправить заявку",
    "New group": "Новая группа",
    "Name": "Название",
    "Member IDs (comma-separated)": "ID участников через запятую",
    "Explanation": "Пояснение",
    "Create group and invite": "Создать группу и пригласить",
    "Group members": "Участники группы",
    "Write a message…": "Написать сообщение…",
    "Поиск по переписке": "Search conversation",
    "Слово или фраза": "Word or phrase",
    "Найти": "Search",
    "Назад": "Back",
    "Показать ещё результаты": "Show more results",
    "ID нового участника": "New member ID",
    "Пригласить": "Invite",
    "К непрочитанному": "Last unread",
    "К последним": "Latest",
    "1 новое сообщение": "1 new message",
    "Поиск": "Search",
    "Назад к чату": "Back to chat",
}


class PlainLabel(QLabel):
    def __init__(self, text: str = "") -> None:
        super().__init__()
        self.setTextFormat(Qt.PlainText)
        self.setTextInteractionFlags(Qt.NoTextInteraction)
        self.setOpenExternalLinks(False)
        self.setText(text)


class WorkerSignals(QObject):
    result = Signal(object)
    error = Signal(object)


class Worker(QRunnable):
    def __init__(self, fn: Callable[[], Any], signals: WorkerSignals | None = None) -> None:
        super().__init__()
        self.fn = fn
        self.signals = signals or WorkerSignals()

    @Slot()
    def run(self) -> None:
        try:
            self.signals.result.emit(self.fn())
        except Exception as exc:  # noqa: BLE001
            self.signals.error.emit(exc)


class GrowingTextEdit(QTextEdit):
    submitted = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.setAcceptRichText(False)
        self.setPlaceholderText("Write a message…")
        self.textChanged.connect(self._resize)
        self._resize()

    def _resize(self) -> None:
        lines = max(1, min(5, self.document().blockCount()))
        self.setFixedHeight(32 + lines * 21)

    def keyPressEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        if event.key() in (Qt.Key_Return, Qt.Key_Enter) and not (event.modifiers() & Qt.ShiftModifier):
            self.submitted.emit()
            event.accept()
            return
        super().keyPressEvent(event)


def local_message_time(value: object) -> tuple[str, str]:
    text = str(value or "")
    try:
        timestamp = datetime.fromisoformat(text)
    except ValueError:
        # Keep the short timestamps used by older history and test fixtures.
        return (text, text) if len(text) == 5 and text[2] == ":" else ("", "")
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    local = timestamp.astimezone()
    full = local.strftime("%d.%m.%Y %H:%M")
    return (local.strftime("%H:%M") if local.date() == datetime.now().date() else full, full)


class AvatarMark(QWidget):
    def __init__(self, size: int, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(size, size)
        self.label = "?"
        self.image = QPixmap()

    def set_profile(self, name: str, avatar: bytes | None = None) -> None:
        words = name.strip().split()
        self.label = "".join(word[0].upper() for word in words[:2])[:2] or "?"
        self.image = QPixmap()
        if avatar is not None and len(avatar) == AVATAR_BYTES:
            image = QImage(avatar, AVATAR_SIDE, AVATAR_SIDE, AVATAR_SIDE * 3, QImage.Format_RGB888)
            self.image = QPixmap.fromImage(image.copy())
        self.update()

    def paintEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        circle = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        if not self.image.isNull():
            clip = QPainterPath()
            clip.addEllipse(circle)
            painter.setClipPath(clip)
            painter.setRenderHint(QPainter.SmoothPixmapTransform)
            painter.drawPixmap(circle, self.image, QRectF(self.image.rect()))
            return
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(("#6545a0", "#7352a9", "#69567f", "#555393")[sum(map(ord, self.label)) % 4]))
        painter.drawEllipse(circle)
        font = painter.font()
        font.setBold(True)
        font.setPixelSize(max(13, self.width() // 3))
        painter.setFont(font)
        painter.setPen(QColor("#ffffff"))
        painter.drawText(self.rect(), Qt.AlignCenter, self.label)


class MessageReceipt(QWidget):
    def __init__(self, state: str, language: str, parent: QWidget) -> None:
        super().__init__(parent)
        self.state = state
        self.setObjectName("receipt_" + state)
        self.setFixedSize(21 if state == "read" else 15, 15)
        labels = {
            "pending": ("В очереди на отправку", "Waiting to send"),
            "failed": ("Не отправлено", "Not sent"),
            "sent": ("Доставлено до сервера", "Delivered to the server"),
            "read": ("Прочитано", "Read"),
        }
        label = labels[state][0 if language == "ru" else 1]
        self.setToolTip(label)
        self.setAccessibleName(label)

    def paintEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        pen = QPen(QColor("#83ebd4" if self.state == "read" else "#e2e5eb"), 1.6)
        pen.setCapStyle(Qt.RoundCap)
        pen.setJoinStyle(Qt.RoundJoin)
        painter.setPen(pen)
        if self.state in {"pending", "failed"}:
            painter.drawEllipse(2, 2, 10, 10)
            painter.drawLine(7, 4, 7, 7)
            painter.drawLine(7, 7, 9, 8)
        else:
            for x in (0, 6) if self.state == "read" else (0,):
                painter.drawLine(2 + x, 8, 5 + x, 11)
                painter.drawLine(5 + x, 11, 12 + x, 4)


@dataclass
class OutgoingText:
    action: str
    payload: dict[str, Any]
    conversation: tuple[str, int]
    created_at: str


class Bubble(QFrame):
    def __init__(self, message: dict[str, Any], own: bool, area: "MessageArea", photo: bytes | None = None) -> None:
        super().__init__(area)
        self.setObjectName("bubbleOwn" if own else "bubbleOther")
        self.message = message
        self.area = area
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 8, 12, 8)
        sender = str(message.get("sender_display_name") or message.get("sender_username") or message.get("sender_public_id") or "")
        heading = QHBoxLayout()
        if sender and not own:
            who = PlainLabel(sender)
            who.setObjectName("bubbleSender")
            heading.addWidget(who)
        heading.addStretch()
        menu_button = QPushButton("⋮")
        menu_button.setObjectName("messageMenuButton")
        menu_button.setFixedSize(24, 24)
        menu_button.setToolTip("Действия с сообщением" if area.language == "ru" else "Message actions")
        menu_button.clicked.connect(lambda: self._show_menu(menu_button.mapToGlobal(menu_button.rect().bottomLeft())))
        heading.addWidget(menu_button)
        layout.addLayout(heading)
        if message.get("reply_to_id"):
            quote = QFrame()
            quote.setObjectName("replyQuote")
            quote_layout = QVBoxLayout(quote)
            quote_layout.setContentsMargins(10, 5, 8, 5)
            reply_sender = (message.get("reply_sender_display_name") or message.get("reply_sender_username")
                            or message.get("reply_sender_public_id"))
            reply_text = message.get("reply_body") or message.get("reply_file_name")
            quoted = reply_text if reply_sender else ("Сообщение удалено" if area.language == "ru" else "Message deleted")
            if reply_sender:
                reply_name = PlainLabel(str(reply_sender))
                reply_name.setObjectName("replySender")
                quote_layout.addWidget(reply_name)
            preview = PlainLabel(str(quoted)[:160])
            preview.setWordWrap(True)
            quote_layout.addWidget(preview)
            layout.addWidget(quote)
        attachment = message.get("file_name")
        text = str(message.get("body") or "")
        if text:
            label = PlainLabel(text)
            label.setWordWrap(True)
            label.setTextInteractionFlags(Qt.NoTextInteraction)
            layout.addWidget(label)
        if attachment:
            size = int(message.get("attachment_size") or 0)
            title = PlainLabel(f"📎 {attachment} ({size / 1048576:.1f} MB)")
            title.setWordWrap(True)
            layout.addWidget(title)
            is_photo = Path(str(attachment)).suffix.lower() in {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"} and size <= 25 * 1024 * 1024
            if is_photo and photo:
                pix = QPixmap()
                pix.loadFromData(photo, "JPEG")
                if not pix.isNull():
                    preview = PlainLabel()
                    preview.setPixmap(pix.scaled(430, 320, Qt.KeepAspectRatio, Qt.SmoothTransformation))
                    preview.setCursor(Qt.PointingHandCursor)
                    preview.mousePressEvent = lambda event, data=photo: area.photo_open.emit(data)
                    layout.addWidget(preview)
            elif is_photo and message.get("attachment_id"):
                load = QPushButton("Показать фото" if area.language == "ru" else "Show photo")
                load.clicked.connect(lambda: area.photo_preview.emit(message))
                layout.addWidget(load)
            if message.get("attachment_id"):
                save = QPushButton("Сохранить как…" if area.language == "ru" else "Save to…")
                save.clicked.connect(lambda: area.attachment_save.emit(message))
                layout.addWidget(save)
        short, full = local_message_time(message.get("created_at"))
        footer = QHBoxLayout()
        footer.setSpacing(5)
        footer.addStretch()
        timestamp = PlainLabel(short)
        timestamp.setObjectName("bubbleTime")
        timestamp.setToolTip(full)
        footer.addWidget(timestamp)
        if own:
            state = "sent"
            if message.get("_pending"):
                state = "failed" if message.get("_failed") else "pending"
            elif message.get("delivery_status") == "read":
                state = "read"
            footer.addWidget(MessageReceipt(state, area.language, self))
        layout.addLayout(footer)

    def _show_menu(self, position) -> None:  # type: ignore[no-untyped-def]
        menu = QMenu(self)
        language = self.area.language
        reply = menu.addAction("Ответить" if language == "ru" else "Reply")
        pending = bool(self.message.get("_pending"))
        reply.setEnabled(self.area.can_reply and not pending)
        copy = menu.addAction("Копировать весь текст" if language == "ru" else "Copy all text")
        copy.setEnabled(bool(str(self.message.get("body") or "")))
        forward = menu.addAction("Переслать" if language == "ru" else "Forward")
        forward.setEnabled(not pending and bool(self.message.get("body") or self.message.get("attachment_id")))
        delete = menu.addAction("Удалить" if language == "ru" else "Delete")
        delete.setEnabled(not pending)
        chosen = menu.exec_(position)
        if chosen is reply:
            self.area.message_reply.emit(self.message)
        elif chosen is copy:
            QApplication.clipboard().setText(str(self.message.get("body") or ""))
        elif chosen is forward:
            self.area.message_forward.emit(self.message)
        elif chosen is delete:
            self.area.message_delete.emit(self.message)

    def contextMenuEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        self._show_menu(event.globalPos())
        event.accept()


class MessageCanvas(QWidget):
    def __init__(self, area: "MessageArea") -> None:
        super().__init__(area)
        self.area = area
        self.setObjectName("messageCanvas")

    def paintEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        painter = QPainter(self)
        painter.fillRect(self.rect(), self.area.background_color)
        wallpaper = self.area.wallpaper
        if wallpaper and not wallpaper.isNull():
            viewport_size = self.area.viewport().size()
            scaled = wallpaper.scaled(viewport_size, Qt.KeepAspectRatioByExpanding, Qt.SmoothTransformation)
            x = (self.width() - scaled.width()) // 2
            y = self.area.verticalScrollBar().value() + (viewport_size.height() - scaled.height()) // 2
            painter.drawPixmap(x, y, scaled)


class MessageArea(QScrollArea):
    attachment_save = Signal(object)
    photo_preview = Signal(object)
    photo_open = Signal(bytes)
    load_older = Signal()
    message_reply = Signal(object)
    message_delete = Signal(object)
    message_forward = Signal(object)
    bottom_state_changed = Signal(bool)

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("messageArea")
        self.wallpaper: QPixmap | None = None
        self.background_color = QColor("#171a21")
        self.language = "ru"
        self.can_reply = True
        self._follow_bottom = True
        self._restoring = False
        self._restore_mode = "bottom"
        self._restore_value = 0
        self._restore_max = 0
        self.setWidgetResizable(True)
        self.container = MessageCanvas(self)
        self.box = QVBoxLayout(self.container)
        self.box.setAlignment(Qt.AlignTop)
        self.box.setContentsMargins(16, 16, 16, 16)
        self.setWidget(self.container)
        bar = self.verticalScrollBar()
        bar.valueChanged.connect(self._scroll_changed)
        bar.rangeChanged.connect(self._range_changed)

    def at_bottom(self) -> bool:
        bar = self.verticalScrollBar()
        return bar.maximum() - bar.value() <= 4

    def reset_scroll(self) -> None:
        self._follow_bottom = True
        self._restoring = False
        self.bottom_state_changed.emit(True)

    def scroll_to_bottom(self) -> None:
        self._follow_bottom = True
        bar = self.verticalScrollBar()
        bar.setValue(bar.maximum())
        QTimer.singleShot(0, lambda: bar.setValue(bar.maximum()) if self._follow_bottom else None)
        self.bottom_state_changed.emit(True)

    def _scroll_changed(self, _: int) -> None:
        self.container.update()
        if self._restoring:
            return
        at_bottom = self.at_bottom()
        if at_bottom != self._follow_bottom:
            self._follow_bottom = at_bottom
            self.bottom_state_changed.emit(at_bottom)

    def _range_changed(self, _: int, maximum: int) -> None:
        if self._restoring:
            self._restore_scroll(maximum)
        elif self._follow_bottom:
            self.verticalScrollBar().setValue(maximum)

    def _restore_scroll(self, maximum: int) -> None:
        bar = self.verticalScrollBar()
        if self._restore_mode == "bottom":
            bar.setValue(maximum)
        elif self._restore_mode == "prepend":
            bar.setValue(max(0, self._restore_value + maximum - self._restore_max))
        else:
            bar.setValue(min(self._restore_value, maximum))

    def _finish_scroll_restore(self) -> None:
        self._restore_scroll(self.verticalScrollBar().maximum())
        self._restoring = False
        self._follow_bottom = self._restore_mode == "bottom" or self.at_bottom()
        self.bottom_state_changed.emit(self._follow_bottom)

    def set_wallpaper(self, path: str | None) -> None:
        self.wallpaper = QPixmap(path) if path and Path(path).is_file() else None
        self.container.update()

    def set_background_color(self, color: str) -> None:
        self.background_color = QColor(color)
        self.container.update()

    def clear_messages(self) -> None:
        while self.box.count():
            item = self.box.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

    def show_messages(
        self, messages: list[dict[str, Any]], own_id: str,
        has_more: bool = False, photos: dict[int, bytes] | None = None,
        keep_position: bool = False,
    ) -> None:
        bar = self.verticalScrollBar()
        previous_value, previous_max = bar.value(), bar.maximum()
        self._restore_mode = "prepend" if keep_position else "bottom" if self._follow_bottom else "preserve"
        self._restore_value, self._restore_max = previous_value, previous_max
        self._restoring = True
        self.clear_messages()
        if has_more:
            older = QPushButton("Загрузить более ранние сообщения" if self.language == "ru" else "Load older messages")
            older.clicked.connect(self.load_older.emit)
            self.box.addWidget(older)
        for message in messages:
            own = str(message.get("sender_public_id")) == own_id
            row = QWidget()
            row.setObjectName("messageRow")
            row_layout = QHBoxLayout(row)
            row_layout.setContentsMargins(0, 2, 0, 2)
            bubble = Bubble(message, own, self, (photos or {}).get(int(message.get("attachment_id") or 0)))
            bubble.setMaximumWidth(620)
            row_layout.addStretch(1 if own else 0)
            row_layout.addWidget(bubble)
            row_layout.addStretch(0 if own else 1)
            self.box.addWidget(row)
        QTimer.singleShot(0, lambda: QTimer.singleShot(0, self._finish_scroll_restore))


class MessagePane(QWidget):
    def __init__(self, area: MessageArea, jump_button: QPushButton) -> None:
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(area)
        jump_button.setParent(self)
        jump_button.hide()
        self.jump_button = jump_button

    def position_jump_button(self) -> None:
        self.jump_button.adjustSize()
        self.jump_button.move(
            (self.width() - self.jump_button.width()) // 2,
            self.height() - self.jump_button.height() - 14,
        )
        self.jump_button.raise_()

    def resizeEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        super().resizeEvent(event)
        self.position_jump_button()


class AuthPage(QWidget):
    authenticated = Signal(dict)

    def __init__(self, window: "ClientWindow") -> None:
        super().__init__()
        self.window = window
        self.verification_token = ""
        self.setObjectName("authPage")
        self.setAttribute(Qt.WA_StyledBackground, True)
        self._build()

    def _build(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(40, 40, 40, 40)
        root.addStretch(1)
        card = QFrame()
        card.setObjectName("authCard")
        card.setMaximumWidth(680)
        card.setMinimumWidth(460)
        card_layout = QVBoxLayout(card)
        title = PlainLabel("Enigma")
        title.setObjectName("authTitle")
        card_layout.addWidget(title)
        self.tabs = QTabWidget()
        login = QWidget(); lf = QFormLayout(login)
        self.login_user = QLineEdit(); self.login_user.setPlaceholderText("Username")
        self.login_pass = QLineEdit(); self.login_pass.setEchoMode(QLineEdit.Password); self.login_pass.setPlaceholderText("Password")
        lf.addRow("Username", self.login_user); lf.addRow("Password", self.login_pass)
        btn = QPushButton("Sign in"); btn.clicked.connect(self.login); lf.addRow(btn)
        self.tabs.addTab(login, "Sign in")
        register = QWidget(); rf = QFormLayout(register)
        self.reg_user = QLineEdit(); self.reg_pass = QLineEdit(); self.reg_pass.setEchoMode(QLineEdit.Password); self.reg_email = QLineEdit()
        rf.addRow("Username", self.reg_user); rf.addRow("Password", self.reg_pass); rf.addRow("Email", self.reg_email)
        rbtn = QPushButton("Send verification code"); rbtn.clicked.connect(self.register); rf.addRow(rbtn)
        self.tabs.addTab(register, "Register")
        recovery = QWidget()
        recovery_form = QFormLayout(recovery)
        self.recovery_name = QLineEdit()
        self.recovery_email = QLineEdit()
        self.recovery_code = QLineEdit()
        self.recovery_code.setMaxLength(40)
        self.recovery_code.setEchoMode(QLineEdit.Password)
        self.recovery_password = QLineEdit()
        self.recovery_confirm = QLineEdit()
        for field in (self.recovery_password, self.recovery_confirm):
            field.setEchoMode(QLineEdit.Password)
        recovery_form.addRow("Username", self.recovery_name)
        recovery_form.addRow("Account email", self.recovery_email)
        send_code = QPushButton("Send recovery code")
        send_code.clicked.connect(self.request_recovery)
        recovery_form.addRow(send_code)
        recovery_form.addRow("Recovery code", self.recovery_code)
        recovery_form.addRow("New password", self.recovery_password)
        recovery_form.addRow("Confirm password", self.recovery_confirm)
        reset = QPushButton("Reset password")
        reset.clicked.connect(self.reset_password)
        recovery_form.addRow(reset)
        self.tabs.addTab(recovery, "Forgot password?")
        card_layout.addWidget(self.tabs)
        self.verify_box = QWidget(); vf = QFormLayout(self.verify_box)
        self.verify_code = QLineEdit(); self.verify_code.setPlaceholderText("6-digit code")
        vbtn = QPushButton("Finish registration"); vbtn.clicked.connect(self.verify)
        vf.addRow("Email code", self.verify_code); vf.addRow(vbtn)
        self.verify_box.hide(); card_layout.addWidget(self.verify_box)
        self.tabs.currentChanged.connect(
            lambda index: self.verify_box.setVisible(index == 1 and bool(self.verification_token))
        )
        self.status = PlainLabel(); self.status.setWordWrap(True); card_layout.addWidget(self.status)
        root.addWidget(card, alignment=Qt.AlignHCenter)
        root.addStretch(1)

    def login(self) -> None:
        username, password = self.login_user.text(), self.login_pass.text()
        self.login_pass.clear()
        self.window.run_api(lambda: self.window.api.request("login", username=username, password=password,
                                                           platform="windows"),
                            self.authenticated.emit, self.show_error)

    def request_recovery(self) -> None:
        username, email = self.recovery_name.text().strip(), self.recovery_email.text().strip()
        if not username or not email:
            self.show_error(self.window._t("Введите логин и почту аккаунта.", "Enter the username and account email."))
            return
        self.window.run_api(
            lambda: self.window.api.request("request_password_reset", username=username, email=email),
            lambda _: self.show_error(self.window._t(
                "Если данные совпадают, на почту придёт код. Он действует 15 минут.",
                "If the information matches, a code will be emailed. It expires in 15 minutes.",
            )), self.show_error,
        )

    def reset_password(self) -> None:
        code = self.recovery_code.text().strip()
        password = self.recovery_password.text()
        if not code or not self.window._password_matches(password, self.recovery_confirm.text(), self.show_error):
            if not code:
                self.show_error(self.window._t("Вставьте код из письма.", "Enter the code from the email."))
            return
        self.recovery_password.clear()
        self.recovery_confirm.clear()

        def complete(_: dict[str, Any]) -> None:
            self.login_user.setText(self.recovery_name.text())
            self.recovery_code.clear()
            self.tabs.setCurrentIndex(0)
            self.show_error(self.window._t("Пароль восстановлен. Войдите с новым паролем.",
                                           "Password reset. Sign in with the new password."))

        self.window.run_api(
            lambda: self.window.api.request("reset_password", code=code, new_password=password),
            complete, self.show_error,
        )

    def register(self) -> None:
        username, password, email = self.reg_user.text(), self.reg_pass.text(), self.reg_email.text()
        self.reg_pass.clear()
        self.window.run_api(lambda: self.window.api.request("register", username=username, password=password,
                                                            email=email), self._registered, self.show_error)

    def _registered(self, result: dict[str, Any]) -> None:
        self.verification_token = str(result.get("token", ""))
        self.verify_box.setVisible(self.tabs.currentIndex() == 1)
        sent = self.window._t("Код отправлен на почту.", "Code sent to your email.")
        self.show_error(sent)

    def verify(self) -> None:
        self.window.run_api(lambda: self.window.api.request("verify_registration", token=self.verification_token, code=self.verify_code.text()), self._verified, self.show_error)

    def _verified(self, _: dict[str, Any]) -> None:
        self.verification_token = ""
        self.verify_code.clear()
        self.show_error(self.window._t("Регистрация завершена. Теперь можно войти.", "Registration complete. You can sign in."))
        self.tabs.setCurrentIndex(0)

    def show_error(self, error: object) -> None:
        self.status.setText(self.window._account_error_text(error))


class ClientWindow(QMainWindow):
    tor_log = Signal(str)
    tor_progress = Signal(int, str)
    connection_stage = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("Enigma")
        self.resize(1920, 1080)
        self.api = EnigmaAPI()
        self.address: EnigmaAddress | None = None
        self.tor: TorInstance | None = None
        self.user: dict[str, Any] = {}
        self.thread_pool = QThreadPool.globalInstance()
        self.events: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.transfer_manager: TransferManager | None = None
        self.current: dict[str, Any] | None = None
        self.loaded_messages: list[dict[str, Any]] = []
        self.has_older = False
        self.view_anchor: int | None = None
        self.new_message_count = 0
        self.latest_known_id = 0
        self.last_message_signature = ""
        self.poll_busy = False
        self.sync_head = ""
        self.outbox: list[OutgoingText] = []
        self.failed_outbox: list[OutgoingText] = []
        self.outbox_busy = False
        self.last_receipt: tuple[str, int, int] | None = None
        self.delivered_cache: dict[tuple[str, int], int] = {}
        self.search_before_id: int | None = None
        self.search_query = ""
        self.preview_paths: dict[int, bytes] = {}
        self.preview_pending: set[int] = set()
        self.preview_tasks: dict[str, int] = {}
        self.transfer_items: dict[str, QListWidgetItem] = {}
        self.profile_loaded = False
        self.profile_busy = False
        self.profile_pixels: bytes | None = None
        self.profile_photo_changed = False
        self.chat_avatar_cache: dict[str, tuple[str, bytes]] = {}
        self.chat_avatar_attempted: set[tuple[str, str]] = set()
        self.chat_avatar_busy = False
        self.chat_avatar_widgets: dict[str, tuple[str, str, AvatarMark]] = {}
        self.prefs = self._load_prefs()
        self.reply_target: dict[str, Any] | None = None
        self.delete_overlay: QWidget | None = None
        self.forward_overlay: QWidget | None = None
        self.profile_crop_overlay: QFrame | None = None
        self.stack = QStackedWidget(); self.setCentralWidget(self.stack)
        self.tor_log.connect(self._display_tor_log)
        self.tor_progress.connect(self._display_tor_progress)
        self.connect_page = self._build_connect_page(); self.stack.addWidget(self.connect_page)
        self.connection_stage.connect(self.connect_status.setText)
        self.auth_page = AuthPage(self); self.auth_page.authenticated.connect(self._on_login); self.stack.addWidget(self.auth_page)
        self.main_page = self._build_main_page(); self.stack.addWidget(self.main_page)
        self.stack.setCurrentWidget(self.connect_page)
        self._chat_unread_total = 0
        self._request_unread_total = 0
        self._capture_language_widgets()
        self._apply_language()
        self.transfer_timer = QTimer(self); self.transfer_timer.timeout.connect(self._drain_transfers)
        self.transfer_timer.start(250)
        self.poll_timer = QTimer(self); self.poll_timer.timeout.connect(self._poll)
        self.poll_timer.start(3000)
        self.heartbeat_timer = QTimer(self); self.heartbeat_timer.timeout.connect(self._heartbeat)
        self.heartbeat_timer.start(45000)
        self.setStyleSheet(self._style())

    def _load_prefs(self) -> dict[str, Any]:
        defaults = {"theme": "dark", "language": "ru", "wallpaper": str(DEFAULT_CHAT_WALLPAPER)}
        legacy = ROOT / "data" / "client" / "preferences.json"
        source = PREFERENCES if PREFERENCES.is_file() else legacy
        try:
            values = json.loads(source.read_text(encoding="utf-8-sig"))
            if not isinstance(values, dict):
                return defaults
        except (OSError, ValueError):
            return defaults
        filters = {"theme", "language", "wallpaper", "accent", "custom_colors"}
        preferences = defaults | {name: value for name, value in values.items() if name in filters}
        if source == legacy and any(key in values for key in ("address", "bridges")):
            try:
                self._write_preferences(legacy, preferences)
            except OSError:
                pass
        return preferences

    @staticmethod
    def _write_preferences(path: Path, values: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as output:
            staged = Path(output.name)
            try:
                json.dump(values, output, ensure_ascii=False, indent=2)
                output.close()
                staged.replace(path)
            finally:
                staged.unlink(missing_ok=True)

    def _save_prefs(self) -> None:
        self._write_preferences(PREFERENCES, self.prefs)

    def _t(self, russian: str, english: str) -> str:
        return russian if self.prefs.get("language", "ru") == "ru" else english

    def _capture_language_widgets(self) -> None:
        lookup: dict[str, tuple[str, str]] = {}
        for key, value in TRANSLATIONS.items():
            if any("\u0400" <= char <= "\u04ff" for char in key):
                lookup[key] = (value, key)
            else:
                lookup[key] = (key, value)
        self._language_targets: list[tuple[QWidget, str, str, bool]] = []
        dynamic = {self.connect_status, self.user_label, self.chat_title,
                   self.send_status, self.search_status, self.chats_btn, self.requests_btn,
                   self.jump_button}
        for kind in (QLabel, QPushButton):
            for widget in self.stack.findChildren(kind):
                if widget in dynamic:
                    continue
                pair = lookup.get(widget.text())
                if pair:
                    self._language_targets.append((widget, *pair, False))
        for kind in (QLineEdit, QPlainTextEdit, QTextEdit):
            for widget in self.stack.findChildren(kind):
                pair = lookup.get(widget.placeholderText())
                if pair:
                    self._language_targets.append((widget, *pair, True))

    def _apply_language(self) -> None:
        russian = self.prefs.get("language", "ru") == "ru"
        for widget, english, translated, placeholder in self._language_targets:
            value = translated if russian else english
            if placeholder:
                widget.setPlaceholderText(value)
            else:
                widget.setText(value)
        for index, (ru, en) in enumerate((
            ("Профиль", "Profile"), ("Персонализация", "Personalization"), ("Создать", "Create"),
            ("Безопасность", "Security"),
        )):
            self.settings_tabs.setTabText(index, self._t(ru, en))
        for index in range(self.chat_list.count()):
            item = self.chat_list.item(index)
            entry = self.chat_list.itemWidget(item)
            if entry is not None:
                entry.findChild(QLabel, "sidebarDetail").setText(self._sidebar_detail(item.data(Qt.UserRole)))
        self.auth_page.tabs.setTabText(0, self._t("Войти", "Sign in"))
        self.auth_page.tabs.setTabText(1, self._t("Регистрация", "Register"))
        self.auth_page.tabs.setTabText(2, self._t("Забыли пароль?", "Forgot password?"))
        wanted_index = 1 if russian else 0
        if self.language.currentIndex() != wanted_index:
            self.language.blockSignals(True)
            self.language.setCurrentIndex(wanted_index)
            self.language.blockSignals(False)
        self.messages.language = "ru" if russian else "en"
        self.send_status.clear()
        self.search_status.clear()
        self._set_sidebar_titles()
        for index in range(self.request_list.count()):
            item = self.request_list.item(index)
            item.setText(self._request_text(item.data(Qt.UserRole)))
        self._refresh_chat_title()
        self._update_jump_button()
        if self.current:
            self._render_messages()

    def _set_sidebar_titles(self) -> None:
        for button, title, count in (
            (self.chats_btn, self._t("Чаты", "Chats"), self._chat_unread_total),
            (self.requests_btn, self._t("Заявки", "Requests"), self._request_unread_total),
        ):
            button.setText(f"{title} ({count})" if count else title)

    def run_api(self, fn: Callable[[], Any], ok: Callable[[Any], None], err: Callable[[object], None]) -> None:
        account = self.user

        def succeeded(result: Any) -> None:
            if not account or self.user is account:
                ok(result)

        def failed(error: object) -> None:
            if account and self.user is not account:
                return
            if account and isinstance(error, APIError) and error.code in {"session_expired", "authentication_required"}:
                self._leave_account(self._t("Сеанс завершён. Подключитесь и войдите снова.",
                                           "Session ended. Reconnect and sign in again."), log_out=False)
                return
            err(error)

        signals = WorkerSignals(); signals.result.connect(succeeded); signals.error.connect(failed)
        self.thread_pool.start(Worker(fn, signals))

    def _build_connect_page(self) -> QWidget:
        page = QScrollArea()
        page.setObjectName("connectScroll")
        page.setFrameShape(QFrame.NoFrame)
        page.setWidgetResizable(True)
        page.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)

        canvas = QWidget()
        canvas.setObjectName("connectCanvas")
        page.setWidget(canvas)
        layout = QVBoxLayout(canvas)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.addStretch(1)

        centered = QHBoxLayout()
        centered.addStretch()
        card = QFrame()
        card.setObjectName("connectCard")
        card.setMaximumWidth(600)
        centered.addWidget(card, 1)
        centered.addStretch()
        layout.addLayout(centered)
        layout.addStretch(1)

        form = QVBoxLayout(card)
        form.setContentsMargins(28, 26, 28, 24)
        form.setSpacing(9)
        title = PlainLabel("Connect to Enigma")
        title.setObjectName("pageTitle")
        form.addWidget(title)
        lead = PlainLabel("Paste the connection link from your server administrator.")
        lead.setObjectName("connectHint")
        lead.setWordWrap(True)
        form.addWidget(lead)
        form.addSpacing(8)

        address_label = PlainLabel("Server link")
        address_label.setObjectName("connectFieldLabel")
        form.addWidget(address_label)
        link_row = QHBoxLayout()
        self.address_edit = QLineEdit()
        self.address_edit.setPlaceholderText("enigma://…")
        self.address_edit.returnPressed.connect(self.connect_to_server)
        self.address_edit.setMinimumHeight(40)
        address_label.setBuddy(self.address_edit)
        self.paste_link_button = QPushButton("Paste")
        self.paste_link_button.setObjectName("connectSecondary")
        self.paste_link_button.setMinimumHeight(40)
        self.paste_link_button.clicked.connect(self._paste_server_link)
        link_row.addWidget(self.address_edit, 1)
        link_row.addWidget(self.paste_link_button)
        form.addLayout(link_row)
        form.addSpacing(8)

        bridges_label = PlainLabel("obfs4 bridges")
        bridges_label.setObjectName("connectFieldLabel")
        form.addWidget(bridges_label)
        bridge_hint = PlainLabel("Bridges are recommended for a more reliable connection. They help when Tor is blocked.")
        bridge_hint.setObjectName("connectHint")
        bridge_hint.setWordWrap(True)
        form.addWidget(bridge_hint)
        self.bridges_edit = QPlainTextEdit()
        self.bridges_edit.setPlaceholderText("Paste bridges, one per line")
        self.bridges_edit.setFixedHeight(90)
        self.bridges_edit.setTabChangesFocus(True)
        bridges_label.setBuddy(self.bridges_edit)
        form.addWidget(self.bridges_edit)
        form.addSpacing(5)

        self.connect_btn = QPushButton("Connect")
        self.connect_btn.setObjectName("connectPrimary")
        self.connect_btn.setMinimumHeight(42)
        self.connect_btn.clicked.connect(self.connect_to_server)
        form.addWidget(self.connect_btn)

        self.connect_progress = QProgressBar()
        self.connect_progress.setObjectName("connectProgress")
        self.connect_progress.setRange(0, 100)
        self.connect_progress.setValue(0)
        self.connect_progress.setFixedHeight(8)
        self.connect_progress.setTextVisible(False)
        self.connect_progress.hide()
        form.addWidget(self.connect_progress)
        self.connect_status = PlainLabel()
        self.connect_status.setObjectName("connectStatus")
        self.connect_status.setWordWrap(True)
        self.connect_status.hide()
        form.addWidget(self.connect_status)

        self.connect_log_toggle = QPushButton("Connection log")
        self.connect_log_toggle.setObjectName("connectSecondary")
        self.connect_log_toggle.setCheckable(True)
        form.addWidget(self.connect_log_toggle, 0, Qt.AlignLeft)
        self.connect_log = QPlainTextEdit()
        self.connect_log.setReadOnly(True)
        self.connect_log.setFixedHeight(120)
        self.connect_log.document().setMaximumBlockCount(250)
        self.connect_log.hide()
        form.addWidget(self.connect_log)
        self.connect_log_toggle.toggled.connect(self.connect_log.setVisible)
        return page

    def _paste_server_link(self) -> None:
        text = QApplication.clipboard().text().strip()
        if text:
            self.address_edit.setText(text)
        self.address_edit.setFocus()

    def connect_to_server(self) -> None:
        if not self.connect_btn.isEnabled():
            return
        link = self.address_edit.text().strip()
        if not link:
            self.connect_status.setText(self._t("Вставьте ссылку на сервер.", "Paste the server link."))
            self.connect_status.show()
            self.address_edit.setFocus()
            return
        try:
            self.address = parse_address(link)
        except ValueError:
            self.connect_status.setText(self._t(
                "Проверьте ссылку. Нужна полная ссылка Enigma v2 от администратора.",
                "Check the link. You need the full Enigma v2 link from the administrator.",
            ))
            self.connect_status.show()
            self.address_edit.setFocus()
            return
        self.connect_btn.setEnabled(False)
        self.connect_log.clear()
        self.connect_progress.setValue(0)
        self.connect_progress.show()
        self.connect_status.setText(self._t("Запускаю Tor…", "Starting Tor…"))
        self.connect_status.show()
        tor_path = str(ROOT / "Plug" / "tor.exe")
        obfs_path = str(ROOT / "Plug" / "lyrebird.exe")
        bridge_text = self.bridges_edit.toPlainText()
        address = self.address

        def start() -> tuple[TorInstance, EnigmaAddress]:
            tor = start_client_tor(CLIENT_DATA / "tor", tor_path, obfs_path, bridge_text,
                                   self._tor_log, self._tor_progress)
            self.api.tor_alive = tor.alive
            try:
                for attempt, timeout in enumerate((35, 50), start=1):
                    def report_stage(stage: str) -> None:
                        stages = {
                            "onion": self._t("Подключаюсь к onion", "Connecting to the onion service"),
                            "tls": self._t("Проверяю сертификат сервера", "Verifying the server certificate"),
                            "session": self._t("Открываю защищённый сеанс", "Opening an encrypted session"),
                        }
                        self.connection_stage.emit(f"{stages[stage]} ({attempt}/2)…")

                    try:
                        self.api.connect(address, int(tor.socks_port or 0), timeout=timeout,
                                         new_circuit=attempt > 1, on_stage=report_stage)
                        return tor, address
                    except (OnionConnectError, TimeoutError, ConnectionResetError):
                        if attempt == 2:
                            raise
                        self.connection_stage.emit(self._t(
                            "Соединение не завершилось. Пробую другую цепочку Tor…",
                            "Connection did not complete. Trying another Tor circuit…",
                        ))
                        time.sleep(2)
            except BaseException:
                tor.stop()
                raise
            raise RuntimeError("Connection attempts exhausted")
        self.run_api(start, self._connected, self._connect_failed)

    def _tor_log(self, line: str) -> None:
        self.tor_log.emit(line)

    def _tor_progress(self, value: int, text: str) -> None:
        self.tor_progress.emit(value, text)

    @Slot(str)
    def _display_tor_log(self, line: str) -> None:
        if line == "tor_profile_busy":
            line = self._t("Профиль Tor занят. Запускаю отдельный сеанс.",
                           "The Tor profile is busy. Starting a separate session.")
        self.connect_log.appendPlainText(line)

    @Slot(int, str)
    def _display_tor_progress(self, value: int, text: str) -> None:
        self.connect_progress.setValue(value)
        if value < 100:
            self.connect_status.setText(f"Tor: {value}% — {text}")

    def _connected(self, result: tuple[TorInstance, EnigmaAddress]) -> None:
        self.bridges_edit.clear()
        self.connect_progress.hide()
        self.tor, self.address = result; self.connect_status.setText(self._t("Подключено. Войдите или зарегистрируйтесь.", "Connected. Sign in or register.")); self.stack.setCurrentWidget(self.auth_page)

    def _connect_failed(self, error: object) -> None:
        self.connect_btn.setEnabled(True)
        self.connect_progress.hide()
        if isinstance(error, ssl.SSLCertVerificationError):
            detail = self._t("Сертификат не соответствует ссылке v2. Вставьте действующую ссылку.",
                             "The certificate does not match the v2 link. Paste the current link.")
        elif isinstance(error, OnionConnectError):
            detail = self._t("Onion-сервис не ответил через Tor.", "The onion service did not respond through Tor.")
            if str(error):
                self.connect_log.appendPlainText(str(error))
        else:
            detail = str(error)
        self.connect_status.setText(f"{self._t('Не удалось подключиться', 'Connection failed')}: {detail}")

    def _on_login(self, user: dict[str, Any]) -> None:
        self.user = {key: value for key, value in user.items() if key in {"id", "username", "public_id"}}
        if self.address and self.tor:
            self.api.set_session(self.address, int(self.tor.socks_port or 0), user)
        self.delivered_cache.clear()
        self._reset_profile_view()
        self.profile_id.setText(str(user.get("public_id") or ""))
        self.profile_name.setPlaceholderText(str(user.get("username") or ""))
        self.profile_avatar.set_profile(str(user.get("username") or ""))
        self._setup_transfers(); self.stack.setCurrentWidget(self.main_page); self.refresh_all()

    def _setup_transfers(self) -> None:
        if self.address and self.tor and self.api.auth_token:
            self.transfer_manager = TransferManager(self.address, int(self.tor.socks_port or 0),
                                                    self.api.request, self.tor.alive, self.events)

    def _build_main_page(self) -> QWidget:
        page = QWidget(); outer = QHBoxLayout(page); outer.setContentsMargins(0, 0, 0, 0)
        sidebar = QFrame(); sidebar.setObjectName("sidebar")
        sidebar.setMinimumWidth(280); sidebar.setMaximumWidth(360)
        sl = QVBoxLayout(sidebar); sl.setContentsMargins(12, 12, 12, 12); sl.setSpacing(9)
        top = QHBoxLayout()
        self.user_label = PlainLabel("Enigma")
        self.user_label.setObjectName("sidebarTitle")
        top.addWidget(self.user_label); top.addStretch()
        gear = QPushButton("⚙"); gear.setObjectName("sidebarGear"); gear.setFixedSize(36, 34)
        gear.setAccessibleName(self._t("Настройки", "Settings"))
        gear.clicked.connect(self.show_settings); top.addWidget(gear); sl.addLayout(top)
        tabs = QHBoxLayout()
        self.chats_btn = QPushButton("Chats"); self.requests_btn = QPushButton("Requests")
        for button, key in ((self.chats_btn, "chats"), (self.requests_btn, "requests")):
            button.setObjectName("sidebarTab"); button.setCheckable(True)
            button.clicked.connect(lambda _, section=key: self.switch_sidebar(section))
            tabs.addWidget(button)
        self.chats_btn.setChecked(True)
        sl.addLayout(tabs)
        self.chat_filter = QLineEdit()
        self.chat_filter.setObjectName("chatFilter")
        self.chat_filter.setPlaceholderText("Find a chat or group")
        self.chat_filter.textChanged.connect(self._filter_chats)
        sl.addWidget(self.chat_filter)
        self.list_stack = QStackedWidget()
        self.list_stack.setObjectName("sidebarLists")
        self.chat_list = QListWidget(); self.chat_list.setObjectName("sidebarChats")
        self.chat_list.setSpacing(2); self.chat_list.itemClicked.connect(self.open_item)
        self.chat_list.itemActivated.connect(self.open_item)
        self.request_list = QListWidget(); self.request_list.setObjectName("sidebarRequests")
        self.request_list.itemClicked.connect(self.open_item)
        self.list_stack.addWidget(self.chat_list); self.list_stack.addWidget(self.request_list)
        sl.addWidget(self.list_stack, 1)
        transfer_btn = QPushButton("Transfers"); transfer_btn.clicked.connect(self.show_transfers); sl.addWidget(transfer_btn)
        outer.addWidget(sidebar)
        self.content = QStackedWidget(); self.conversation = self._build_conversation(); self.settings = self._build_settings(); self.transfers = self._build_transfers(); self.members = self._build_members(); self.search_page = self._build_search()
        for widget in (self.conversation, self.settings, self.transfers, self.members, self.search_page): self.content.addWidget(widget)
        outer.addWidget(self.content, 1)
        return page

    def _build_conversation(self) -> QWidget:
        page = QWidget(); layout = QVBoxLayout(page); layout.setContentsMargins(0, 0, 0, 0)
        header = QHBoxLayout(); self.chat_title = PlainLabel("Select a chat"); self.chat_title.setObjectName("chatTitle"); header.addWidget(self.chat_title); header.addStretch()
        self.unread_btn = QPushButton("К непрочитанному"); self.unread_btn.clicked.connect(self.jump_to_unread); self.unread_btn.hide(); header.addWidget(self.unread_btn)
        search = QPushButton("Поиск"); search.clicked.connect(self.show_search); header.addWidget(search)
        self.members_btn = QPushButton("Members"); self.members_btn.clicked.connect(self.show_members); self.members_btn.hide(); header.addWidget(self.members_btn); layout.addLayout(header)
        self.messages = MessageArea(); self.messages.attachment_save.connect(self.save_attachment); self.messages.photo_preview.connect(self.load_photo); self.messages.photo_open.connect(self.open_photo); self.messages.load_older.connect(self.load_older_messages); self.messages.message_reply.connect(self.start_reply); self.messages.message_delete.connect(self.confirm_delete_message); self.messages.message_forward.connect(self.choose_forward_recipients); self.messages.bottom_state_changed.connect(self._message_bottom_changed); self.messages.set_wallpaper(str(self.prefs.get("wallpaper", str(DEFAULT_CHAT_WALLPAPER)) or ""))
        self.jump_button = QPushButton("К последним"); self.jump_button.setObjectName("jumpButton"); self.jump_button.clicked.connect(self.jump_to_latest)
        self.message_pane = MessagePane(self.messages, self.jump_button); layout.addWidget(self.message_pane, 1)
        self.send_status = PlainLabel(""); layout.addWidget(self.send_status)
        self.reply_bar = QFrame(); self.reply_bar.setObjectName("replyComposer"); reply_layout = QHBoxLayout(self.reply_bar); reply_layout.setContentsMargins(12, 5, 8, 5); self.reply_label = PlainLabel(""); self.reply_label.setWordWrap(True); reply_layout.addWidget(self.reply_label, 1); self.cancel_reply_button = QPushButton("×"); self.cancel_reply_button.setFixedWidth(30); self.cancel_reply_button.clicked.connect(self.cancel_reply); reply_layout.addWidget(self.cancel_reply_button); layout.addWidget(self.reply_bar); self.reply_bar.hide()
        controls = QHBoxLayout(); self.attach_btn = QPushButton("📎"); self.attach_btn.setFixedWidth(42); self.attach_btn.clicked.connect(self.attach_file); controls.addWidget(self.attach_btn); self.input = GrowingTextEdit(); self.input.submitted.connect(self.send_message); controls.addWidget(self.input, 1); self.send_btn = QPushButton("Send"); self.send_btn.clicked.connect(self.send_message); controls.addWidget(self.send_btn); layout.addLayout(controls)
        self.request_controls = QHBoxLayout(); self.accept_btn = QPushButton("Accept"); self.accept_btn.clicked.connect(lambda: self.respond_request(True)); self.reject_btn = QPushButton("Reject"); self.reject_btn.clicked.connect(lambda: self.respond_request(False)); self.request_controls.addWidget(self.accept_btn); self.request_controls.addWidget(self.reject_btn); layout.addLayout(self.request_controls)
        self.accept_btn.hide(); self.reject_btn.hide()
        self.attach_btn.hide(); self.input.hide(); self.send_btn.hide()
        return page

    def _build_settings(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        header = QHBoxLayout()
        title = PlainLabel("Settings")
        title.setObjectName("pageTitle")
        header.addWidget(title)
        header.addStretch()
        back = QPushButton("Назад к чату")
        back.clicked.connect(lambda: self.content.setCurrentWidget(self.conversation))
        header.addWidget(back)
        layout.addLayout(header)

        self.settings_tabs = QTabWidget()
        self.settings_tabs.setObjectName("settingsTabs")
        self.settings_tabs.addTab(self._build_profile_settings(), "Profile")
        self.settings_tabs.addTab(self._build_personalization(), "Personalization")
        self.settings_tabs.addTab(self._build_create_settings(), "Create")
        self.settings_tabs.addTab(self._build_security_settings(), "Security")
        self.settings_tabs.currentChanged.connect(lambda index: self._load_devices() if index == 3 else None)
        layout.addWidget(self.settings_tabs, 1)
        return page

    def _build_profile_settings(self) -> QWidget:
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(22, 24, 22, 24)
        form = QWidget()
        form.setMaximumWidth(620)
        layout = QVBoxLayout(form)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        top = QHBoxLayout()
        self.profile_avatar = AvatarMark(88)
        top.addWidget(self.profile_avatar)
        photo_actions = QVBoxLayout()
        self.profile_pick = QPushButton("Choose profile photo")
        self.profile_pick.clicked.connect(self._choose_profile_photo)
        self.profile_remove = QPushButton("Remove profile photo")
        self.profile_remove.clicked.connect(self._remove_profile_photo)
        photo_actions.addWidget(self.profile_pick)
        photo_actions.addWidget(self.profile_remove)
        top.addLayout(photo_actions)
        top.addStretch()
        layout.addLayout(top)
        fields = QFormLayout()
        self.profile_name = QLineEdit()
        self.profile_name.setMaxLength(DISPLAY_NAME_LENGTH)
        self.profile_name.textChanged.connect(self._preview_profile_name)
        fields.addRow("Display name", self.profile_name)
        fallback = PlainLabel("If empty, your registration name is shown.")
        fallback.setWordWrap(True)
        fields.addRow(fallback)
        id_row = QHBoxLayout()
        self.profile_id = QLineEdit()
        self.profile_id.setReadOnly(True)
        id_row.addWidget(self.profile_id)
        copy = QPushButton("Copy ID")
        copy.clicked.connect(self._copy_profile_id)
        id_row.addWidget(copy)
        fields.addRow("User ID", id_row)
        layout.addLayout(fields)
        self.profile_save = QPushButton("Save profile")
        self.profile_save.clicked.connect(self._save_profile)
        layout.addWidget(self.profile_save, alignment=Qt.AlignLeft)
        self.profile_status = PlainLabel()
        self.profile_status.setWordWrap(True)
        layout.addWidget(self.profile_status)
        logout = QPushButton("Sign out")
        logout.clicked.connect(self.sign_out)
        layout.addWidget(logout, alignment=Qt.AlignLeft)
        outer.addWidget(form)
        outer.addStretch()
        self._set_profile_controls()
        return page

    def _build_personalization(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(22, 24, 22, 24)
        theme = QGridLayout()
        for index, (name, label) in enumerate((
            ("light", "Light"), ("dark", "Dark"), ("blue", "Pale blue"), ("purple", "Black-purple"),
        )):
            button = QPushButton(label)
            button.clicked.connect(lambda _, value=name: self.set_theme(value))
            theme.addWidget(button, index // 2, index % 2)
        custom = QPushButton("Custom colors")
        custom.clicked.connect(self.custom_color)
        theme.addWidget(custom, 2, 0, 1, 2)
        layout.addLayout(theme)
        row = QHBoxLayout()
        row.addWidget(PlainLabel("Language"))
        self.language = QComboBox()
        self.language.addItems(["English", "Русский"])
        self.language.setCurrentIndex(1 if self.prefs.get("language") == "ru" else 0)
        self.language.currentIndexChanged.connect(lambda i: self.set_language("ru" if i else "en"))
        row.addWidget(self.language)
        row.addStretch()
        layout.addLayout(row)
        wallpaper = QHBoxLayout()
        choose = QPushButton("Set chat wallpaper")
        choose.clicked.connect(self.choose_wallpaper)
        clear = QPushButton("Clear")
        clear.clicked.connect(self.clear_wallpaper)
        wallpaper.addWidget(choose)
        wallpaper.addWidget(clear)
        layout.addLayout(wallpaper)
        layout.addStretch()
        return page

    def _build_create_settings(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(22, 24, 22, 24)
        layout.addWidget(PlainLabel("New chat request"))
        chat = QFormLayout()
        self.peer_id = QLineEdit()
        self.request_message = QTextEdit()
        self.request_message.setMaximumHeight(70)
        send = QPushButton("Send chat request")
        send.clicked.connect(self.create_chat_request)
        chat.addRow("User ID", self.peer_id)
        chat.addRow("Message", self.request_message)
        chat.addRow(send)
        layout.addLayout(chat)
        layout.addSpacing(20)
        layout.addWidget(PlainLabel("New group"))
        group = QFormLayout()
        self.group_name = QLineEdit()
        self.group_members = QLineEdit()
        self.group_message = QTextEdit()
        self.group_message.setMaximumHeight(70)
        create = QPushButton("Create group and invite")
        create.clicked.connect(self.create_group_request)
        group.addRow("Name", self.group_name)
        group.addRow("Member IDs (comma-separated)", self.group_members)
        group.addRow("Explanation", self.group_message)
        group.addRow(create)
        layout.addLayout(group)
        layout.addStretch()
        return page

    def _build_security_settings(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(22, 24, 22, 24)
        fields = QFormLayout()
        self.current_password = QLineEdit()
        self.new_password = QLineEdit()
        self.confirm_password = QLineEdit()
        for label, field in (("Current password", self.current_password), ("New password", self.new_password),
                             ("Confirm password", self.confirm_password)):
            field.setEchoMode(QLineEdit.Password)
            fields.addRow(label, field)
        change = QPushButton("Change password")
        change.clicked.connect(self._change_password)
        fields.addRow(change)
        layout.addLayout(fields)
        notice = PlainLabel("All devices will be signed out when you change your password.")
        notice.setWordWrap(True)
        layout.addWidget(notice)
        layout.addWidget(PlainLabel("Active devices"))
        self.devices_list = QListWidget()
        layout.addWidget(self.devices_list, 1)
        actions = QHBoxLayout()
        refresh = QPushButton("Refresh devices")
        refresh.clicked.connect(self._load_devices)
        self.end_device = QPushButton("End selected session")
        self.end_device.setEnabled(False)
        self.end_device.clicked.connect(self._terminate_device)
        self.devices_list.currentItemChanged.connect(
            lambda item, _: self.end_device.setEnabled(item is not None and not item.data(Qt.UserRole)["is_current"])
        )
        actions.addWidget(refresh)
        actions.addWidget(self.end_device)
        layout.addLayout(actions)
        self.security_status = PlainLabel()
        self.security_status.setWordWrap(True)
        layout.addWidget(self.security_status)
        return page

    def _account_error_text(self, error: object) -> str:
        if isinstance(error, APIError):
            messages = {
                "unknown_action": ("Обновите сервер для доступа к этой функции.", "This feature requires a server update."),
                "bad_credentials": ("Неверный логин или пароль.", "Incorrect username or password."),
                "invalid_recovery_code": ("Код недействителен или просрочен.", "Recovery code is invalid or has expired."),
                "rate_limited": ("Слишком много попыток. Попробуйте позже.", "Too many attempts. Try again later."),
            }
            if error.code in messages:
                return self._t(*messages[error.code])
        return str(error)

    def _security_error(self, error: object) -> None:
        self.security_status.setText(self._account_error_text(error))

    def _password_matches(self, password: str, confirmation: str, on_error: Callable[[object], None]) -> bool:
        if not 10 <= len(password) <= 256:
            on_error(self._t("Пароль должен содержать от 10 до 256 символов.", "Use 10–256 characters for the password."))
        elif password != confirmation:
            on_error(self._t("Пароли не совпадают.", "Passwords do not match."))
        else:
            return True
        return False

    def _load_devices(self) -> None:
        if self.user:
            self.run_api(lambda: self.api.request("list_devices"), self._fill_devices, self._security_error)

    def _fill_devices(self, result: dict[str, Any]) -> None:
        self.devices_list.clear()
        for device in result.get("devices", []):
            name = {"windows": "Windows", "android": "Android"}.get(
                device.get("platform"), self._t("Неизвестное устройство", "Unknown device")
            )
            if device.get("is_current"):
                name += self._t(" · Этот сеанс", " · This session")
            last_seen = local_message_time(device.get("last_seen") or device.get("started_at"))[1]
            if last_seen:
                name += f"  ·  {last_seen}"
            self._add_item(self.devices_list, device, name)
        self.security_status.clear()

    def _terminate_device(self) -> None:
        item = self.devices_list.currentItem()
        if item is None or item.data(Qt.UserRole).get("is_current"):
            return
        session_id = item.data(Qt.UserRole)["session_id"]
        self.run_api(lambda: self.api.request("terminate_device", session_id=session_id),
                     lambda _: self._load_devices(), self._security_error)

    def _change_password(self) -> None:
        current = self.current_password.text()
        password = self.new_password.text()
        if not current:
            self._security_error(self._t("Введите текущий пароль.", "Enter the current password."))
            return
        if not self._password_matches(password, self.confirm_password.text(), self._security_error):
            return
        for field in (self.current_password, self.new_password, self.confirm_password):
            field.clear()
        self.run_api(
            lambda: self.api.request("change_password", current_password=current, new_password=password),
            lambda _: self._leave_account(self._t("Пароль изменён. Подключитесь и войдите с новым паролем.",
                                                 "Password changed. Reconnect and sign in with the new password."),
                                          log_out=False),
            self._security_error,
        )

    def _set_profile_controls(self) -> None:
        enabled = self.profile_loaded and not self.profile_busy
        for widget in (self.profile_name, self.profile_pick, self.profile_save):
            widget.setEnabled(enabled)
        self.profile_remove.setEnabled(enabled and self.profile_pixels is not None)

    def _reset_profile_view(self) -> None:
        self._close_profile_crop()
        self.profile_loaded = self.profile_busy = self.profile_photo_changed = False
        self.profile_pixels = None
        self.profile_name.clear()
        self.profile_id.clear()
        self.profile_status.clear()
        self._preview_profile_name()
        self._set_profile_controls()
        self.chat_avatar_cache.clear()
        self.chat_avatar_attempted.clear()
        self.chat_avatar_widgets.clear()
        self.chat_avatar_busy = False

    def _preview_profile_name(self) -> None:
        name = self.profile_name.text().strip() or str(self.user.get("username") or "")
        self.profile_avatar.set_profile(name, self.profile_pixels)

    def _copy_profile_id(self) -> None:
        if self.profile_id.text():
            QApplication.clipboard().setText(self.profile_id.text())
            self.profile_status.setText(self._t("ID скопирован.", "ID copied."))

    def _choose_profile_photo(self) -> None:
        if not self.profile_loaded or self.profile_busy or self.profile_crop_overlay is not None:
            return
        path, _ = QFileDialog.getOpenFileName(self, self._t("Фото профиля", "Profile photo"),
                                              filter="Images (*.png *.jpg *.jpeg *.webp *.bmp *.gif)")
        if not path:
            return
        try:
            photo = load_profile_photo(Path(path))
        except (OSError, ValueError):
            self.profile_status.setText(self._t("Не удалось открыть фото. Выберите изображение до 20 МБ и 24 Мп.",
                                                "Could not open the photo. Choose an image up to 20 MB and 24 MP."))
            return
        self._show_profile_crop(photo)

    def _show_profile_crop(self, photo: Image.Image) -> None:
        overlay = QFrame(self.stack)
        overlay.setObjectName("profileCropOverlay")
        overlay.setGeometry(self.stack.rect())
        layout = QVBoxLayout(overlay)
        layout.setContentsMargins(24, 18, 24, 18)
        layout.setSpacing(12)
        hint = PlainLabel(self._t("Перетащите рамку или потяните за угол.",
                                 "Move the selection or drag a corner to resize it."))
        hint.setWordWrap(True)
        hint.setAlignment(Qt.AlignCenter)
        layout.addWidget(hint)
        crop = AvatarCrop(photo, overlay)
        layout.addWidget(crop, 1)

        buttons = QHBoxLayout()
        buttons.addStretch()
        cancel = QPushButton(self._t("Отмена", "Cancel"))
        cancel.setObjectName("profileCropCancel")
        accept = QPushButton(self._t("Принять", "Apply"))
        accept.setObjectName("profileCropApply")
        for button in (cancel, accept):
            button.setMinimumWidth(118)
            buttons.addWidget(button)
        buttons.addStretch()
        layout.addLayout(buttons)
        cancel.clicked.connect(self._close_profile_crop)

        def apply() -> None:
            self.profile_pixels = crop.avatar_pixels()
            self.profile_photo_changed = True
            self._close_profile_crop()
            self.profile_status.clear()
            self._preview_profile_name()
            self._set_profile_controls()

        accept.clicked.connect(apply)
        escape = QShortcut(QKeySequence(Qt.Key_Escape), overlay)
        escape.setContext(Qt.WidgetWithChildrenShortcut)
        escape.activated.connect(self._close_profile_crop)
        self.profile_crop_overlay = overlay
        self.main_page.setEnabled(False)
        overlay.show()
        overlay.raise_()
        cancel.setFocus()

    def _close_profile_crop(self) -> None:
        if self.profile_crop_overlay is not None:
            self.profile_crop_overlay.hide()
            self.profile_crop_overlay.deleteLater()
            self.profile_crop_overlay = None
            self.main_page.setEnabled(True)
            self.profile_pick.setFocus()

    def _remove_profile_photo(self) -> None:
        self.profile_pixels = None
        self.profile_photo_changed = True
        self._preview_profile_name()
        self._set_profile_controls()

    def _load_profile(self) -> None:
        if not self.user or self.profile_loaded or self.profile_busy:
            return
        self._request_profile("get_profile", {})

    def _save_profile(self) -> None:
        if not self.profile_loaded or self.profile_busy:
            return
        payload: dict[str, Any] = {"display_name": self.profile_name.text()}
        if self.profile_photo_changed:
            payload["avatar"] = encode_avatar(self.profile_pixels) if self.profile_pixels is not None else None
        self._request_profile("update_profile", payload)

    def _request_profile(self, action: str, payload: dict[str, Any]) -> None:
        account = self.user
        self.profile_busy = True
        self._set_profile_controls()
        saving = action == "update_profile"
        self.profile_status.setText(self._t("Сохраняю…", "Saving…") if saving
                                    else self._t("Загружаю профиль…", "Loading profile…"))

        def failed(error: object) -> None:
            if self.user is not account:
                return
            self.profile_busy = False
            self._set_profile_controls()
            self.profile_status.setText(
                self._t("Профиль доступен после обновления сервера.", "Profiles require a server update.")
                if isinstance(error, APIError) and error.code == "unknown_action" else str(error)
            )

        def applied(result: dict[str, Any]) -> None:
            if self.user is not account:
                return
            name = result.get("display_name")
            if not isinstance(name, str) or result.get("public_id") != account.get("public_id"):
                failed(self._t("Сервер вернул неверный профиль.", "Invalid server profile."))
                return
            try:
                raw_avatar = result.get("avatar")
                pixels = decode_avatar(raw_avatar) if raw_avatar is not None else None
            except ValueError:
                failed(self._t("Сервер вернул неверное фото.", "Invalid profile photo."))
                return
            self.profile_loaded, self.profile_busy, self.profile_photo_changed = True, False, False
            self.profile_pixels = pixels
            account["display_name"] = name or str(account.get("username") or "")
            self.profile_name.setText(name)
            self._preview_profile_name()
            self._set_profile_controls()
            self.profile_status.setText(self._t("Профиль сохранён.", "Profile saved.") if saving else "")

        self.run_api(lambda: self.api.request(action, **payload), applied, failed)

    def _build_search(self) -> QWidget:
        page = QWidget(); layout = QVBoxLayout(page)
        top = QHBoxLayout(); top.addWidget(PlainLabel("Поиск по переписке")); self.search_input = QLineEdit(); self.search_input.setPlaceholderText("Слово или фраза"); self.search_input.returnPressed.connect(self.search_current); top.addWidget(self.search_input, 1)
        button = QPushButton("Найти"); button.clicked.connect(self.search_current); top.addWidget(button)
        back = QPushButton("Назад"); back.clicked.connect(lambda: self.content.setCurrentWidget(self.conversation)); top.addWidget(back); layout.addLayout(top)
        self.search_results = QListWidget(); self.search_results.itemClicked.connect(self.open_search_result); layout.addWidget(self.search_results, 1)
        self.search_more = QPushButton("Показать ещё результаты")
        self.search_more.clicked.connect(lambda: self.search_current(more=True))
        self.search_more.hide(); layout.addWidget(self.search_more)
        self.search_status = PlainLabel(""); layout.addWidget(self.search_status)
        return page

    def _build_transfers(self) -> QWidget:
        page = QWidget(); self.transfer_list = QListWidget(); layout = QVBoxLayout(page); title = PlainLabel("Transfers"); title.setObjectName("pageTitle"); layout.addWidget(title); layout.addWidget(self.transfer_list); back = QPushButton("Back"); back.clicked.connect(lambda: self.content.setCurrentWidget(self.conversation)); layout.addWidget(back); return page

    def _build_members(self) -> QWidget:
        page = QWidget(); layout = QVBoxLayout(page); title = PlainLabel("Group members"); title.setObjectName("pageTitle"); layout.addWidget(title); self.member_list = QListWidget(); layout.addWidget(self.member_list)
        invite = QHBoxLayout(); self.invite_id = QLineEdit(); self.invite_id.setPlaceholderText("ID нового участника"); invite.addWidget(self.invite_id)
        add = QPushButton("Пригласить"); add.clicked.connect(self.invite_group_member); invite.addWidget(add); layout.addLayout(invite)
        back = QPushButton("Back to chat"); back.clicked.connect(lambda: self.content.setCurrentWidget(self.conversation)); layout.addWidget(back); return page

    def switch_sidebar(self, which: str) -> None:
        chats = which == "chats"
        self.list_stack.setCurrentIndex(0 if chats else 1)
        self.chats_btn.setChecked(chats)
        self.requests_btn.setChecked(not chats)
        self.chat_filter.setVisible(chats)
        if not chats:
            self.refresh_requests()

    def refresh_all(self) -> None:
        self.refresh_chats(); self.refresh_requests()

    def _poll(self) -> None:
        if not self.user or self.poll_busy or self.stack.currentWidget() is not self.main_page:
            return
        self._load_chat_avatars()
        self.poll_busy = True
        if self.outbox:
            self._flush_outbox()
        row = self.current if self.content.currentWidget() is self.conversation else None
        def load() -> dict[str, Any]:
            head = str(self.api.request("sync_head").get("head", ""))
            if head == self.sync_head:
                return {"head": head, "unchanged": True}
            result = {
                "chats": self.api.request("list_chats").get("chats", []),
                "groups": self.api.request("list_groups").get("groups", []),
                "requests": [
                    *[{**r, "_kind": "chat"} for r in self.api.request("list_chat_requests").get("requests", [])],
                    *[{**r, "_kind": "group"} for r in self.api.request("list_group_requests").get("requests", [])],
                ],
            }
            if row:
                action, payload, _, _ = self._conversation_request(row)
                result["messages"] = self.api.request(action, **payload, limit=100)
            result["head"] = head
            return result
        def applied(result: dict[str, Any]) -> None:
            self.poll_busy = False
            if result.get("unchanged"):
                return
            self.sync_head = str(result.get("head", ""))
            self._fill_chats(result)
            self._fill_requests(result["requests"])
            if row is self.current and "messages" in result:
                if self.view_anchor is None:
                    self._got_messages(row, result["messages"])
                else:
                    self._count_newer_messages(result["messages"])
        def failed(_: object) -> None:
            self.poll_busy = False
            if self.current:
                self.send_status.setText(self._t("Связь прервана — повторная попытка через несколько секунд", "Connection interrupted — retrying in a few seconds"))
        self.run_api(load, applied, failed)

    def _heartbeat(self) -> None:
        if self.address and not self.user and self.stack.currentWidget() is self.auth_page:
            self.run_api(lambda: self.api.request("ping"), lambda _: None, lambda _: None)

    def refresh_chats(self) -> None:
        def load() -> dict[str, Any]:
            return {"chats": self.api.request("list_chats").get("chats", []), "groups": self.api.request("list_groups").get("groups", [])}
        self.run_api(load, self._fill_chats, self.show_error)

    def _sidebar_name(self, row: dict[str, Any]) -> str:
        if row["_kind"] == "group":
            return str(row.get("name") or self._t("Группа", "Group"))
        return str(row.get("peer_display_name") or row.get("peer_username") or row.get("peer_public_id") or "")

    def _sidebar_detail(self, row: dict[str, Any]) -> str:
        preview = str(row.get("last_body") or "").strip().splitlines()
        if preview:
            return preview[0]
        if row.get("last_at"):
            return local_message_time(row["last_at"])[0]
        if row["_kind"] == "group" and row.get("member_count") is not None:
            count = int(row["member_count"])
            if count % 10 == 1 and count % 100 != 11:
                word = "участник"
            elif 2 <= count % 10 <= 4 and not 12 <= count % 100 <= 14:
                word = "участника"
            else:
                word = "участников"
            return f"{count} {self._t(word, 'member' if count == 1 else 'members')}"
        return self._t("Пока нет сообщений", "No messages yet")

    def _filter_chats(self) -> None:
        query = self.chat_filter.text().strip().casefold()
        for index in range(self.chat_list.count()):
            item = self.chat_list.item(index)
            row = item.data(Qt.UserRole)
            names = (self._sidebar_name(row), row.get("peer_username"), row.get("peer_public_id"))
            item.setHidden(bool(query) and not any(query in str(value or "").casefold() for value in names))

    def _fill_chats(self, result: dict[str, Any]) -> None:
        previous_scroll = self.chat_list.verticalScrollBar().value()
        self.chat_avatar_widgets.clear()
        self.chat_list.clear()
        rows = [{**r, "_kind": "chat"} for r in result.get("chats", [])]
        rows += [{**r, "_kind": "group"} for r in result.get("groups", [])]
        rows.sort(key=lambda r: str(r.get("last_at") or r.get("created_at") or ""), reverse=True)
        for row in rows:
            name, detail = self._sidebar_name(row), self._sidebar_detail(row)
            unread = int(row.get("unread_count") or 0)
            item = QListWidgetItem()
            item.setData(Qt.UserRole, row)
            item.setData(Qt.AccessibleTextRole, f"{name}, {detail}")
            item.setSizeHint(QSize(0, 60))
            self.chat_list.addItem(item)

            widget = QWidget()
            widget.setObjectName("sidebarChatRow")
            widget.setAttribute(Qt.WA_TransparentForMouseEvents)
            entry = QHBoxLayout(widget)
            entry.setContentsMargins(8, 5, 8, 5)
            entry.setSpacing(10)
            avatar = AvatarMark(38)
            avatar.setObjectName("sidebarAvatar")
            entry.addWidget(avatar)
            public_id = str(row.get("peer_public_id") or "")
            revision = str(row.get("peer_avatar_revision") or "")
            if public_id and revision:
                self.chat_avatar_widgets[public_id] = (name, revision, avatar)
            cached_revision, pixels = self.chat_avatar_cache.get(public_id, ("", None))
            avatar.set_profile(name, pixels if revision == cached_revision else None)

            labels = QVBoxLayout()
            labels.setSpacing(2)
            labels.setAlignment(Qt.AlignVCenter)
            for label_text, object_name in ((name, "sidebarName"), (detail, "sidebarDetail")):
                label = PlainLabel(label_text)
                label.setObjectName(object_name)
                label.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
                labels.addWidget(label)
            entry.addLayout(labels, 1)
            if unread:
                badge = PlainLabel(str(unread))
                badge.setObjectName("sidebarUnread")
                badge.setAlignment(Qt.AlignCenter)
                entry.addWidget(badge, 0, Qt.AlignVCenter)
            self.chat_list.setItemWidget(item, widget)
            if self.current and not self.current.get("direction") and self.current.get("_kind") == row["_kind"] and self.current.get("id") == row.get("id"):
                self.current.update(row)
                self.chat_list.setCurrentItem(item)
                self._refresh_chat_title()
        self.chat_avatar_cache = {
            public_id: cached for public_id, cached in self.chat_avatar_cache.items()
            if public_id in self.chat_avatar_widgets and self.chat_avatar_widgets[public_id][1] == cached[0]
        }
        self.chat_avatar_attempted.intersection_update(
            (public_id, revision) for public_id, (_, revision, _) in self.chat_avatar_widgets.items()
        )
        self._filter_chats()
        self.chat_list.verticalScrollBar().setValue(previous_scroll)
        self._chat_unread_total = sum(int(r.get("unread_count") or 0) for r in rows)
        self._set_sidebar_titles()
        self.unread_btn.setVisible(bool(self.current and self.current.get("last_unread_id")))
        self._mark_delivered(rows)
        self._load_chat_avatars()

    def _load_chat_avatars(self) -> None:
        if not self.user or self.chat_avatar_busy:
            return
        pending = {
            public_id: revision for public_id, (_, revision, _) in self.chat_avatar_widgets.items()
            if (public_id, revision) not in self.chat_avatar_attempted
        }
        batch = dict(list(pending.items())[:AVATAR_BATCH_SIZE])
        if not batch:
            return
        account = self.user
        self.chat_avatar_busy = True

        def applied(result: dict[str, Any]) -> None:
            if self.user is not account:
                return
            self.chat_avatar_busy = False
            for public_id, revision in batch.items():
                widget = self.chat_avatar_widgets.get(public_id)
                if widget is not None and widget[1] == revision:
                    self.chat_avatar_attempted.add((public_id, revision))
            for entry in result.get("avatars", []):
                public_id = entry.get("public_id")
                revision = entry.get("avatar_revision")
                widget = self.chat_avatar_widgets.get(public_id)
                if not widget or revision != batch.get(public_id) or revision != widget[1]:
                    continue
                try:
                    pixels = decode_avatar(entry.get("avatar"))
                except ValueError:
                    continue
                if hashlib.sha256(pixels).hexdigest() != revision:
                    continue
                self.chat_avatar_cache[public_id] = (revision, pixels)
                widget[2].set_profile(widget[0], pixels)
            QTimer.singleShot(0, self._load_chat_avatars)

        def failed(_: object) -> None:
            if self.user is account:
                self.chat_avatar_busy = False

        self.run_api(lambda: self.api.request("get_chat_avatars", public_ids=list(batch)), applied, failed)

    def refresh_requests(self) -> None:
        def load() -> list[dict[str, Any]]:
            chats = self.api.request("list_chat_requests").get("requests", [])
            groups = self.api.request("list_group_requests").get("requests", [])
            return [{**r, "_kind": "chat"} for r in chats] + [{**r, "_kind": "group"} for r in groups]
        self.run_api(load, self._fill_requests, self.show_error)

    def _fill_requests(self, rows: list[dict[str, Any]]) -> None:
        self.request_list.clear()
        rows.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
        for row in rows:
            self._add_item(self.request_list, row, self._request_text(row))
            if self.current and self.current.get("direction") and self.current.get("_kind") == row["_kind"] and self.current.get("id") == row.get("id"):
                self.current.update(row)
        self._request_unread_total = sum(int(r.get("unread_count") or 0) for r in rows)
        self._set_sidebar_titles()
        self.unread_btn.setVisible(bool(self.current and self.current.get("last_unread_id")))
        self._mark_delivered([row for row in rows if row.get("direction") == "incoming"])

    def _request_text(self, row: dict[str, Any]) -> str:
        label = self._t("Чат", "Chat") if row["_kind"] == "chat" else self._t("Группа", "Group")
        direction = self._t("входящая", "incoming") if row.get("direction", "incoming") == "incoming" else self._t("исходящая", "outgoing")
        name = row.get("name") or row.get("requester_username") or row.get("requester_public_id") or row.get("recipient_names") or self._t("заявка", "request")
        unread = int(row.get("unread_count") or 0)
        badge = f"  ● {unread}" if unread else ""
        return f"{label} · {direction}{badge}\n{name}"

    def _mark_delivered(self, rows: list[dict[str, Any]]) -> None:
        receipts = []
        for row in rows:
            message_id = int(row.get("last_message_id") or 0)
            if not message_id:
                continue
            kind = str(row.get("_kind")) + ("_request" if row.get("direction") else "")
            conversation_id = int(row.get("group_id") or row["id"]) if kind == "group_request" else int(row["id"])
            key = (kind, conversation_id)
            if message_id > self.delivered_cache.get(key, 0):
                receipts.append({"kind": kind, "conversation_id": conversation_id, "message_id": message_id})
        if not receipts:
            return
        for start in range(0, len(receipts), 100):
            batch = receipts[start:start + 100]
            self.run_api(
                lambda batch=batch: self.api.request("mark_delivered_batch", receipts=batch),
                lambda _, batch=batch: self.delivered_cache.update({
                    (item["kind"], item["conversation_id"]): item["message_id"] for item in batch
                }),
                lambda _: None,
            )

    @staticmethod
    def _add_item(widget: QListWidget, data: dict[str, Any], text: str) -> None:
        item = QListWidgetItem(text); item.setData(Qt.UserRole, data); widget.addItem(item)

    def open_item(self, item: QListWidgetItem) -> None:
        self.current = item.data(Qt.UserRole); self.content.setCurrentWidget(self.conversation)
        self.close_forward_overlay()
        self.cancel_reply()
        self.view_anchor = None; self.loaded_messages = []; self.has_older = False; self.last_message_signature = ""; self.last_receipt = None
        self.new_message_count = 0; self.latest_known_id = 0; self.messages.reset_scroll(); self._update_jump_button()
        self.search_before_id = None; self.search_query = ""; self.search_results.clear()
        self._render_messages()
        if self.current.get("_kind") == "chat": self._load_chat_request_or_chat()
        elif self.current.get("_kind") == "group": self._load_group()

    def _load_chat_request_or_chat(self) -> None:
        row = self.current or {}; request = "requester_id" in row or "direction" in row
        if request:
            self.members_btn.hide(); incoming = row.get("direction", "incoming") == "incoming"; self._set_request_mode(incoming, True)
        else:
            self.members_btn.hide(); self._set_request_mode(False, False)
        self._refresh_chat_title()
        self.unread_btn.setVisible(bool(row.get("last_unread_id")))
        self._load_current_messages()

    def _load_group(self) -> None:
        row = self.current or {}; request = row.get("direction") in ("incoming", "outgoing") and "group_id" in row
        self.members_btn.setVisible(not request or row.get("direction") == "outgoing"); self._set_request_mode(request and row.get("direction") == "incoming", request)
        self._refresh_chat_title()
        self.unread_btn.setVisible(bool(row.get("last_unread_id")))
        self._load_current_messages()

    def _set_request_mode(self, incoming: bool, request: bool) -> None:
        self.accept_btn.setVisible(incoming); self.reject_btn.setVisible(incoming); self.input.setVisible(not incoming); self.send_btn.setVisible(not incoming); self.attach_btn.setVisible(not request); self.input.clear()
        self.messages.can_reply = not incoming
        self.reply_bar.setVisible(bool(self.reply_target) and not incoming)

    def _refresh_chat_title(self) -> None:
        row = self.current
        if not row:
            self.chat_title.setText(self._t("Выберите переписку", "Select a chat"))
        elif row.get("_kind") == "group":
            self.chat_title.setText(f"{self._t('Группа', 'Group')} · {row.get('name') or row.get('group_id') or row.get('id')}")
        elif row.get("direction"):
            name = row.get("requester_username") or row.get("requester_public_id") or row.get("recipient_names")
            self.chat_title.setText(f"{self._t('Заявка в чат', 'Chat request')} · {name or ''}")
        else:
            self.chat_title.setText(f"{self._t('Чат', 'Chat')} · {row.get('peer_display_name') or row.get('peer_username') or row.get('peer_public_id') or ''}")

    @staticmethod
    def _conversation_request(row: dict[str, Any]) -> tuple[str, dict[str, Any], str, int]:
        kind = str(row.get("_kind"))
        request = bool(row.get("direction"))
        if kind == "chat" and request:
            return "get_chat_request_messages", {"request_id": row["id"]}, "chat_request", int(row["id"])
        if kind == "chat":
            return "get_messages", {"chat_id": row["id"]}, "chat", int(row["id"])
        group_id = int(row.get("group_id") or row["id"])
        return ("get_group_request_messages" if request else "get_group_messages",
                {"group_id": group_id}, "group_request" if request else "group", group_id)

    def _load_current_messages(self, older: bool = False) -> None:
        row = self.current
        if not row:
            return
        action, payload, _, _ = self._conversation_request(row)
        if older and self.loaded_messages:
            payload["before_id"] = min(int(m["id"]) for m in self.loaded_messages)
        elif self.view_anchor is not None:
            payload["before_id"] = self.view_anchor
        self.send_status.setText(self._t("Загрузка сообщений…", "Loading messages…"))
        self.run_api(
            lambda: self.api.request(action, **payload, limit=100),
            lambda result: self._got_messages(row, result, older),
            self.show_error,
        )

    def _got_messages(self, row: dict[str, Any], result: dict[str, Any], older: bool = False) -> None:
        if self.current is not row:
            return
        page = list(result.get("messages", []))
        previously_loaded = self.loaded_messages
        preserved_prefix = False
        if older:
            merged = {int(m["id"]): m for m in previously_loaded}
            merged.update({int(m["id"]): m for m in page})
            self.loaded_messages = [merged[key] for key in sorted(merged)]
        elif self.view_anchor is None and page and previously_loaded:
            first_page_id = min(int(m["id"]) for m in page)
            preserved = {int(m["id"]): m for m in previously_loaded if int(m["id"]) < first_page_id}
            preserved_prefix = bool(preserved)
            preserved.update({int(m["id"]): m for m in page})
            self.loaded_messages = [preserved[key] for key in sorted(preserved)]
        else:
            self.loaded_messages = page
        if not preserved_prefix:
            self.has_older = bool(result.get("has_more"))
        if self.view_anchor is None and page:
            new_ids = [int(m["id"]) for m in page if int(m["id"]) > self.latest_known_id]
            if self.latest_known_id and not self.messages._follow_bottom:
                self.new_message_count += len(new_ids)
            self.latest_known_id = max(self.latest_known_id, max(int(m["id"]) for m in page))
        signature = repr([
            (m.get("id"), m.get("body"), m.get("sender_display_name"), m.get("reply_body"),
             m.get("reply_file_name"), m.get("reply_sender_display_name"), m.get("delivery_status"), m.get("delivery"))
            for m in self.loaded_messages
        ])
        if signature != self.last_message_signature or older:
            self.last_message_signature = signature
            self._render_messages(keep_position=older)
        self._update_jump_button()
        self.send_status.setText(self._t("Сообщения обновлены", "Messages updated"))
        if self.loaded_messages and self.view_anchor is None and self.messages._follow_bottom:
            self._acknowledge(row, int(self.loaded_messages[-1]["id"]))
        self._auto_load_photos()

    def _render_messages(self, *, keep_position: bool = False) -> None:
        visible = list(self.loaded_messages)
        user_id = str(self.user.get("public_id", ""))
        if self.current and self.view_anchor is None:
            _, _, kind, conversation_id = self._conversation_request(self.current)
            for entry in self.failed_outbox + self.outbox:
                if entry.conversation != (kind, conversation_id):
                    continue
                visible.append({
                    "_pending": True, "_failed": entry in self.failed_outbox,
                    "body": entry.payload["message"], "created_at": entry.created_at,
                    "sender_public_id": user_id,
                })
            if self.transfer_manager is not None:
                for task in self.transfer_manager.tasks.copy().values():
                    if (task.direction in {"Upload", "Forward"}
                            and (task.target, task.target_id) == (kind, conversation_id)
                            and task.status not in {"Completed", "Cancelled"}):
                        visible.append({
                            "_pending": True, "_failed": task.final, "file_name": task.file_name,
                            "attachment_size": task.total, "created_at": task.created_at,
                            "sender_public_id": user_id,
                        })
        self.messages.show_messages(visible, user_id, self.has_older, self.preview_paths,
                                    keep_position=keep_position)

    def _count_newer_messages(self, result: dict[str, Any]) -> None:
        page = result.get("messages", [])
        newer = [int(m["id"]) for m in page if int(m["id"]) > self.latest_known_id]
        if self.latest_known_id:
            self.new_message_count += len(newer)
        if newer:
            self.latest_known_id = max(newer)
        self._update_jump_button()

    def _message_bottom_changed(self, at_bottom: bool) -> None:
        if at_bottom and self.view_anchor is None:
            self.new_message_count = 0
            if self.current and self.loaded_messages:
                self._acknowledge(self.current, int(self.loaded_messages[-1]["id"]))
        self._update_jump_button()

    def _update_jump_button(self) -> None:
        visible = bool(self.current) and (self.view_anchor is not None or not self.messages.at_bottom())
        if not visible:
            self.jump_button.hide()
            return
        count = self.new_message_count
        if count:
            if self.prefs.get("language", "ru") == "ru":
                ending = "новое сообщение" if count % 10 == 1 and count % 100 != 11 else \
                    "новых сообщения" if count % 10 in (2, 3, 4) and count % 100 not in (12, 13, 14) else \
                    "новых сообщений"
                label = f"{count} {ending}"
            else:
                label = f"{count} new message{'s' if count != 1 else ''}"
        else:
            label = self._t("К последним", "Latest")
        self.jump_button.setText(label)
        self.jump_button.show()
        self.message_pane.position_jump_button()

    def _acknowledge(self, row: dict[str, Any], message_id: int) -> None:
        _, _, kind, conversation_id = self._conversation_request(row)
        token = (kind, conversation_id, message_id)
        if self.last_receipt == token:
            return
        self.run_api(
            lambda: self.api.request("mark_conversation", kind=kind, conversation_id=conversation_id,
                                     delivered_id=message_id, read_id=message_id),
            lambda _: (setattr(self, "last_receipt", token),
                       self.delivered_cache.__setitem__((kind, conversation_id), message_id)),
            lambda _: None,
        )

    def load_older_messages(self) -> None:
        if self.has_older:
            self._load_current_messages(older=True)

    def jump_to_unread(self) -> None:
        row = self.current or {}
        target = int(row.get("last_unread_id") or 0)
        if target:
            self.view_anchor = target + 1
            self.loaded_messages = []
            self.last_message_signature = ""
            self._update_jump_button()
            self._load_current_messages()

    def jump_to_latest(self) -> None:
        self.new_message_count = 0
        if self.view_anchor is None and self.loaded_messages:
            self.messages.scroll_to_bottom()
            self._update_jump_button()
            return
        self.view_anchor = None
        self.loaded_messages = []
        self.last_message_signature = ""
        self.messages.reset_scroll()
        self._update_jump_button()
        self._load_current_messages()

    def show_search(self) -> None:
        if self.current:
            self.content.setCurrentWidget(self.search_page)
            self.search_input.setFocus()

    def search_current(self, more: bool = False) -> None:
        row = self.current
        query = self.search_input.text().strip()
        if not row or len(query) < 2:
            self.search_status.setText(self._t("Введите хотя бы два символа", "Enter at least two characters"))
            return
        if not more or query != self.search_query:
            self.search_query = query
            self.search_before_id = None
            self.search_results.clear()
        _, _, kind, conversation_id = self._conversation_request(row)
        self.search_status.setText(self._t("Поиск…", "Searching…"))
        self.run_api(
            lambda: self.api.request("search_messages", kind=kind, conversation_id=conversation_id, query=query,
                                     before_id=self.search_before_id, limit=30),
            lambda result: self._show_search_results(row, result), self.show_error,
        )

    def _show_search_results(self, row: dict[str, Any], result: dict[str, Any]) -> None:
        if self.current is not row:
            return
        matches = result.get("matches", [])
        for match in matches:
            excerpt = str(match.get("body") or match.get("file_name") or "")[:160]
            sender = match.get("sender_display_name") or match.get("sender_username") or ""
            self._add_item(self.search_results, match, f"{sender} · {match.get('created_at')}\n{excerpt}")
        self.search_before_id = min(int(m["id"]) for m in matches) if matches else None
        self.search_more.setVisible(bool(result.get("has_more") and self.search_before_id))
        self.search_status.setText(f"{self._t('Найдено', 'Found')}: {self.search_results.count()}")

    def open_search_result(self, item: QListWidgetItem) -> None:
        match = item.data(Qt.UserRole)
        self.view_anchor = int(match["id"]) + 1
        self.loaded_messages = []
        self.last_message_signature = ""
        self.content.setCurrentWidget(self.conversation)
        self._update_jump_button()
        self._load_current_messages()

    def start_reply(self, message: dict[str, Any]) -> None:
        if not self.current or self.current.get("direction") == "incoming":
            return
        self.reply_target = message
        sender = str(message.get("sender_display_name") or message.get("sender_username") or message.get("sender_public_id") or "")
        excerpt = str(message.get("body") or message.get("file_name") or "")
        self.reply_label.setText(f"{self._t('Ответ', 'Reply')} · {sender}\n{excerpt[:160]}")
        self.reply_bar.show()
        self.input.setFocus()

    def cancel_reply(self) -> None:
        self.reply_target = None
        self.reply_bar.hide()

    def choose_forward_recipients(self, message: dict[str, Any]) -> None:
        if message.get("_pending") or not (message.get("body") or message.get("attachment_id")):
            return
        self.close_delete_overlay()
        self.close_forward_overlay()
        overlay = QWidget(self.stack)
        overlay.setObjectName("forwardOverlay")
        overlay.setAttribute(Qt.WA_StyledBackground, True)
        overlay.setGeometry(self.stack.rect())
        layout = QVBoxLayout(overlay)
        layout.addStretch()
        card = QFrame(overlay)
        card.setObjectName("forwardCard")
        card.setFixedWidth(min(440, max(280, self.stack.width() - 32)))
        contents = QVBoxLayout(card)
        contents.setContentsMargins(18, 18, 18, 16)
        contents.setSpacing(10)
        title = PlainLabel(self._t("Кому переслать?", "Forward to"))
        title.setObjectName("forwardTitle")
        contents.addWidget(title)

        destinations = QListWidget()
        destinations.setObjectName("forwardRecipients")
        seen: set[tuple[str, int]] = set()
        for index in range(self.chat_list.count()):
            row = self.chat_list.item(index).data(Qt.UserRole)
            kind, identifier = row.get("_kind"), row.get("id")
            if kind not in {"chat", "group"} or type(identifier) is not int or identifier <= 0:
                continue
            key = (kind, identifier)
            if key in seen:
                continue
            seen.add(key)
            if kind == "group":
                name = str(row.get("name") or identifier)
                caption = self._t("Группа", "Group")
            else:
                name = str(row.get("peer_display_name") or row.get("peer_username") or row.get("peer_public_id") or identifier)
                caption = self._t("Чат", "Chat")
            item = QListWidgetItem(f"{name}  ·  {caption}")
            item.setData(Qt.UserRole, key)
            item.setCheckState(Qt.Unchecked)
            item.setFlags(item.flags() & ~Qt.ItemIsUserCheckable)
            destinations.addItem(item)
        if seen:
            destinations.setFixedHeight(min(282, 14 + destinations.count() * 37))
            contents.addWidget(destinations)
        else:
            empty = PlainLabel(self._t("Нет чатов или групп для пересылки.", "No chats or groups to forward to."))
            empty.setWordWrap(True)
            contents.addWidget(empty)

        buttons = QHBoxLayout()
        buttons.addStretch()
        cancel = QPushButton(self._t("Отмена", "Cancel"))
        cancel.clicked.connect(self.close_forward_overlay)
        buttons.addWidget(cancel)
        forward = QPushButton()
        forward.setObjectName("forwardConfirm")
        buttons.addWidget(forward)
        contents.addLayout(buttons)
        layout.addWidget(card, alignment=Qt.AlignHCenter)
        layout.addStretch()

        def selected() -> list[tuple[str, int]]:
            return [destinations.item(i).data(Qt.UserRole) for i in range(destinations.count())
                    if destinations.item(i).checkState() == Qt.Checked]

        def toggle(item: QListWidgetItem | None) -> None:
            if item is not None:
                item.setCheckState(Qt.Unchecked if item.checkState() == Qt.Checked else Qt.Checked)

        def refresh_count() -> None:
            count = len(selected())
            forward.setText(self._t(f"Переслать ({count})", f"Forward ({count})"))
            forward.setEnabled(count > 0)

        def submit() -> None:
            recipients = selected()
            if recipients:
                self.close_forward_overlay()
                self._forward_message(message, recipients)

        destinations.itemChanged.connect(lambda _: refresh_count())
        destinations.itemClicked.connect(toggle)
        space = QShortcut(QKeySequence(Qt.Key_Space), destinations)
        space.setContext(Qt.WidgetShortcut)
        space.activated.connect(lambda: toggle(destinations.currentItem()))
        escape = QShortcut(QKeySequence(Qt.Key_Escape), overlay)
        escape.setContext(Qt.WidgetWithChildrenShortcut)
        escape.activated.connect(self.close_forward_overlay)
        forward.clicked.connect(submit)
        refresh_count()
        self.forward_overlay = overlay
        overlay.show()
        overlay.raise_()
        (destinations if seen else cancel).setFocus()

    def close_forward_overlay(self) -> None:
        if self.forward_overlay is not None:
            self.forward_overlay.hide()
            self.forward_overlay.deleteLater()
            self.forward_overlay = None

    def _forward_message(self, message: dict[str, Any], recipients: list[tuple[str, int]]) -> None:
        body = str(message.get("body") or "")
        attachment = message.get("attachment_id")
        if attachment and self.transfer_manager is None:
            self.show_error(self._t("Передача файлов недоступна.", "File transfers are unavailable."))
            return
        try:
            for kind, conversation_id in recipients:
                if attachment and self.transfer_manager:
                    self.transfer_manager.add_forward(
                        int(attachment), str(message.get("file_name") or "file"),
                        int(message.get("attachment_size") or 0),
                        str(message.get("mime_type") or "application/octet-stream"),
                        kind, conversation_id,
                    )
                if body:
                    action = "send_message" if kind == "chat" else "send_group_message"
                    self._queue_text(action, {f"{kind}_id": conversation_id, "message": body},
                                     (kind, conversation_id))
        except (ValueError, RuntimeError) as error:
            self.show_error(error)
        self._render_messages()
        self._flush_outbox()

    def confirm_delete_message(self, message: dict[str, Any]) -> None:
        if not self.current:
            return
        self.close_delete_overlay()
        self.close_forward_overlay()
        own = str(message.get("sender_public_id")) == str(self.user.get("public_id"))
        overlay = QWidget(self.stack)
        overlay.setObjectName("deleteOverlay")
        overlay.setAttribute(Qt.WA_StyledBackground, True)
        overlay.setGeometry(self.stack.rect())
        outer = QVBoxLayout(overlay)
        outer.addStretch()
        card = QFrame(overlay)
        card.setObjectName("deleteCard")
        card.setMaximumWidth(360)
        box = QVBoxLayout(card)
        box.setContentsMargins(22, 20, 22, 18)
        box.setSpacing(14)
        box.addWidget(PlainLabel(self._t("Удалить это сообщение?", "Delete this message?")))
        everyone = QCheckBox(self._t("Также удалить для всех", "Also delete for everyone"))
        everyone.setObjectName("deleteEveryone")
        everyone.setVisible(own)
        box.addWidget(everyone)
        buttons = QHBoxLayout()
        buttons.addStretch()
        cancel = QPushButton(self._t("Отмена", "Cancel"))
        cancel.setObjectName("deleteCancel")
        cancel.clicked.connect(self.close_delete_overlay)
        buttons.addWidget(cancel)
        delete = QPushButton(self._t("Удалить", "Delete"))
        delete.setObjectName("deleteConfirm")
        buttons.addWidget(delete)
        box.addLayout(buttons)
        outer.addWidget(card, alignment=Qt.AlignHCenter)
        outer.addStretch()
        self.delete_overlay = overlay
        overlay.show()
        overlay.raise_()
        def accepted() -> None:
            for_everyone = own and everyone.isChecked()
            self.close_delete_overlay()
            self._delete_message(message, for_everyone)
        delete.clicked.connect(accepted)

    def close_delete_overlay(self) -> None:
        if self.delete_overlay is not None:
            self.delete_overlay.hide()
            self.delete_overlay.deleteLater()
            self.delete_overlay = None

    def _delete_message(self, message: dict[str, Any], for_everyone: bool) -> None:
        if not self.current:
            return
        _, _, kind, conversation_id = self._conversation_request(self.current)
        message_id = int(message["id"])
        def deleted(_: Any) -> None:
            if self.reply_target and int(self.reply_target["id"]) == message_id:
                self.cancel_reply()
            self.last_message_signature = ""
            self._load_current_messages()
            self.refresh_chats()
        self.run_api(
            lambda: self.api.request("delete_message", kind=kind,
                conversation_id=conversation_id, message_id=message_id,
                for_everyone=for_everyone),
            deleted, self.show_error,
        )

    def resizeEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        super().resizeEvent(event)
        if self.delete_overlay is not None:
            self.delete_overlay.setGeometry(self.stack.rect())
        if self.forward_overlay is not None:
            self.forward_overlay.setGeometry(self.stack.rect())
        if self.profile_crop_overlay is not None:
            self.profile_crop_overlay.setGeometry(self.stack.rect())

    def send_message(self) -> None:
        body = self.input.toPlainText().strip()
        row = self.current
        if not body or not row or row.get("direction") == "incoming":
            return
        _, target, kind, conversation_id = self._conversation_request(row)
        action = {
            "chat": "send_message", "group": "send_group_message",
            "chat_request": "send_chat_request_message", "group_request": "send_group_invitation_message",
        }[kind]
        payload = {**target, "message": body}
        if self.reply_target:
            payload["reply_to_id"] = int(self.reply_target["id"])
        self._queue_text(action, payload, (kind, conversation_id))
        self.input.clear()
        self.cancel_reply()
        self._render_messages()
        self.send_status.setText(self._t("В очереди на отправку", "Queued for sending"))
        self._flush_outbox()

    def _queue_text(self, action: str, payload: dict[str, Any], conversation: tuple[str, int]) -> None:
        payload = {**payload, "client_id": secrets.token_urlsafe(16)}
        self.outbox.append(OutgoingText(action, payload, conversation, datetime.now(timezone.utc).isoformat()))

    def _flush_outbox(self) -> None:
        if self.outbox_busy or not self.outbox:
            return
        self.outbox_busy = True
        entry = self.outbox[0]

        def has_entry() -> bool:
            return bool(self.outbox and self.outbox[0] is entry)

        def sent(result: dict[str, Any]) -> None:
            if not has_entry():
                return
            self.outbox.pop(0)
            self.outbox_busy = False
            self.send_status.setText(self._t("Записано сервером", "Saved by server"))
            self.sync_head = ""
            current = self.current
            if (current and self.view_anchor is None
                    and self._conversation_request(current)[2:] == entry.conversation):
                message_id = result.get("id")
                if type(message_id) is int and not any(m["id"] == message_id for m in self.loaded_messages):
                    message = {
                        "id": message_id, "body": entry.payload["message"],
                        "created_at": result.get("created_at") or entry.created_at,
                        "sender_public_id": str(self.user.get("public_id", "")),
                        "sender_username": str(self.user.get("username", "")),
                        "delivery_status": "sent",
                    }
                    if "reply_to_id" in entry.payload:
                        message["reply_to_id"] = entry.payload["reply_to_id"]
                        reply = next((row for row in self.loaded_messages if row["id"] == message["reply_to_id"]), {})
                        message.update(reply_body=reply.get("body"), reply_file_name=reply.get("file_name"),
                                       reply_sender_username=reply.get("sender_username"),
                                       reply_sender_display_name=reply.get("sender_display_name"),
                                       reply_sender_public_id=reply.get("sender_public_id"))
                    self.loaded_messages = sorted([*self.loaded_messages, message], key=lambda m: m["id"])
            self._render_messages()
            self._flush_outbox()

        def failed(error: object) -> None:
            if not has_entry():
                return
            self.outbox_busy = False
            if isinstance(error, (OSError, EOFError)) or isinstance(error, APIError) and error.code == "not_connected":
                self.send_status.setText(self._t("Нет связи — сообщение в очереди", "Offline — message queued"))
                return
            self.failed_outbox.append(self.outbox.pop(0))
            del self.failed_outbox[:-50]
            self._render_messages()
            self.send_status.setText(self._t("Ошибка отправки", "Send failed"))
            self.show_error(error)
            self._flush_outbox()

        self.run_api(lambda: self.api.request(entry.action, **entry.payload), sent, failed)

    def respond_request(self, accept: bool) -> None:
        row = self.current or {}
        if row.get("_kind") == "chat": action, payload = "respond_chat_request", {"request_id": row.get("id"), "accept": accept}
        else: action, payload = "respond_group_invite", {"invite_id": row.get("id"), "accept": accept}
        def done(_: Any) -> None:
            self.current = None; self.messages.clear_messages(); self.chat_title.setText("Выберите переписку")
            self._refresh_chat_title()
            self.accept_btn.hide(); self.reject_btn.hide(); self.attach_btn.hide(); self.input.hide(); self.send_btn.hide()
            self.switch_sidebar("chats" if accept else "requests")
            self.refresh_all()
        self.run_api(lambda: self.api.request(action, **payload), done, self.show_error)

    def create_chat_request(self) -> None:
        self.run_api(lambda: self.api.request("create_chat", peer_id=self.peer_id.text(), message=self.request_message.toPlainText()), lambda _: (self.switch_sidebar("requests"), self.refresh_requests()), self.show_error)

    def create_group_request(self) -> None:
        ids = [v.strip() for v in self.group_members.text().split(",") if v.strip()]
        self.run_api(lambda: self.api.request("create_group", name=self.group_name.text(), member_ids=ids, message=self.group_message.toPlainText()), lambda _: (self.switch_sidebar("requests"), self.refresh_requests()), self.show_error)

    def show_settings(self) -> None:
        self.settings_tabs.setCurrentIndex(0)
        self.content.setCurrentWidget(self.settings)
        self._load_profile()
    def show_transfers(self) -> None: self.content.setCurrentWidget(self.transfers)

    def show_members(self) -> None:
        row = self.current or {}; group_id = row.get("group_id", row.get("id")); self.run_api(lambda: self.api.request("list_group_members", group_id=group_id), self._fill_members, self.show_error); self.content.setCurrentWidget(self.members)
    def _fill_members(self, result: dict[str, Any]) -> None:
        self.member_list.clear()
        for member in result.get("members", []): self.member_list.addItem(f"{member.get('display_name') or member.get('username')} · {member.get('public_id')} ({member.get('role')})")

    def invite_group_member(self) -> None:
        row = self.current or {}
        if row.get("_kind") != "group" or row.get("direction"):
            return
        public_id = self.invite_id.text().strip()
        if not public_id:
            return
        group_id = int(row["id"])
        self.run_api(
            lambda: self.api.request("add_group_members", group_id=group_id, member_ids=[public_id]),
            lambda _: (self.invite_id.clear(), self.show_members()), self.show_error,
        )

    def attach_file(self) -> None:
        row = self.current or {}
        if not row or row.get("direction"):
            return
        target = "group" if row.get("_kind") == "group" else "chat"; target_id = row.get("group_id", row.get("id")); path, _ = QFileDialog.getOpenFileName(self, "Attach file");
        if path and self.transfer_manager:
            try: self.transfer_manager.add_upload(Path(path), target, int(target_id)); self.show_transfers()
            except Exception as exc: self.show_error(exc)

    def save_attachment(self, message: dict[str, Any]) -> None:
        if not self.transfer_manager:
            return
        name = Path(str(message.get("file_name") or "file")).name
        destination, _ = QFileDialog.getSaveFileName(self, self._t("Сохранить файл", "Save file"), name)
        if destination:
            try:
                self.transfer_manager.add_download(
                    int(message["attachment_id"]), name,
                    int(message.get("attachment_size") or 0), Path(destination),
                )
                self.show_transfers()
            except Exception as exc:
                self.show_error(exc)

    def load_photo(self, message: dict[str, Any]) -> None:
        if not self.transfer_manager:
            return
        attachment_id = int(message.get("attachment_id") or 0)
        if not attachment_id or attachment_id in self.preview_pending or attachment_id in self.preview_paths:
            return
        suffix = Path(str(message.get("file_name") or "")).suffix.lower()
        if suffix not in {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"}:
            return
        try:
            task = self.transfer_manager.add_download(
                attachment_id, str(message.get("file_name")),
                int(message.get("attachment_size") or 0), None, preview=True,
            )
            self.preview_pending.add(attachment_id)
            self.preview_tasks[task.task_id] = attachment_id
        except Exception as exc:
            self.show_error(exc)

    def _auto_load_photos(self) -> None:
        budget = 64 * 1024 * 1024
        images = [m for m in self.loaded_messages if m.get("attachment_id")
                  and Path(str(m.get("file_name") or "")).suffix.lower() in {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"}
                  and 0 < int(m.get("attachment_size") or 0) <= 25 * 1024 * 1024]
        for message in reversed(images[-8:]):
            size = int(message.get("attachment_size") or 0)
            if size > budget:
                continue
            budget -= size
            self.load_photo(message)

    def open_photo(self, data: bytes) -> None:
        pix = QPixmap()
        if not pix.loadFromData(data, "JPEG"):
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(self._t("Фотография", "Photo"))
        dialog.resize(min(1200, self.width() - 80), min(850, self.height() - 80))
        layout = QVBoxLayout(dialog)
        image = PlainLabel()
        image.setAlignment(Qt.AlignCenter)
        image.setPixmap(pix.scaled(dialog.size(), Qt.KeepAspectRatio, Qt.SmoothTransformation))
        layout.addWidget(image)
        dialog.exec_()

    def _drain_transfers(self) -> None:
        while True:
            try: kind, data = self.events.get_nowait()
            except queue.Empty: return
            if kind == "transfer_added":
                item = QListWidgetItem(f"{data.direction}: {data.file_name} — в очереди")
                self.transfer_list.addItem(item)
                self.transfer_items[data.task_id] = item
                if data.direction in {"Upload", "Forward"}:
                    self._render_messages()
            elif kind == "transfer_update":
                item = self.transfer_items.get(str(data["task_id"]))
                if item:
                    total = int(data.get("total") or 0)
                    percent = round(100 * int(data.get("completed") or 0) / total) if total else 0
                    item.setText(f"{data['direction']}: {data['file_name']} — {data['status']} {percent}%")
                if data.get("final"):
                    if data.get("direction") in {"Upload", "Forward"}:
                        self._render_messages()
                    attachment_id = self.preview_tasks.pop(str(data["task_id"]), None)
                    if attachment_id is not None:
                        self.preview_pending.discard(attachment_id)
                        if data.get("status") == "Completed" and self.transfer_manager:
                            task = self.transfer_manager.tasks.get(str(data["task_id"]))
                            if task and task.preview_data:
                                if len(self.preview_paths) >= 24:
                                    del self.preview_paths[next(iter(self.preview_paths))]
                                self.preview_paths[attachment_id] = task.preview_data
                                task.preview_data = None
                                self._render_messages()
                    elif data.get("direction") in {"Upload", "Forward"} and data.get("status") == "Completed":
                        self.refresh_chats()
                        if self.current and self.content.currentWidget() is self.conversation:
                            self._load_current_messages()

    def choose_wallpaper(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, self._t("Обои чата", "Chat wallpaper"),
            filter="Images (*.png *.jpg *.jpeg *.bmp *.webp)",
        )
        if not path:
            return
        if QPixmap(path).isNull():
            self.show_error(self._t("Не удалось открыть изображение", "Could not open the image"))
            return
        try:
            CLIENT_DATA.mkdir(parents=True, exist_ok=True)
            source = Path(path).resolve()
            target = CLIENT_DATA / ("wallpaper" + source.suffix.lower())
            if source != target.resolve():
                shutil.copy2(source, target)
            self.prefs["wallpaper"] = str(target)
            self._save_prefs()
            self.messages.set_wallpaper(str(target))
            self.content.setCurrentWidget(self.conversation)
        except OSError as exc:
            self.show_error(exc)

    def clear_wallpaper(self) -> None:
        self.prefs["wallpaper"] = ""
        self._save_prefs()
        self.messages.set_wallpaper(None)

    def set_theme(self, theme: str) -> None:
        self.prefs["theme"] = theme
        self._save_prefs()
        self.setStyleSheet(self._style())
    def _accent_color(self) -> QColor:
        color = QColor(self.prefs.get("accent", DEFAULT_ACCENT_COLOR))
        return color if color.isValid() else QColor(DEFAULT_ACCENT_COLOR)

    def _theme_colors(self) -> tuple[str, str, str]:
        return THEME_COLORS.get(self.prefs.get("theme", "dark"), THEME_COLORS["dark"])

    def _build_color_dialog(self) -> QColorDialog:
        dialog = QColorDialog(self._accent_color(), self)
        dialog.setOption(QColorDialog.DontUseNativeDialog)
        dialog.setWindowTitle(self._t("Цвет кнопок", "Button color"))

        def translate(label: str) -> str:
            return QCoreApplication.translate("QColorDialog", label)

        picker_text = translate("&Pick Screen Color")
        for button in dialog.findChildren(QPushButton):
            if button.text() == picker_text:
                button.setEnabled(False)
                button.hide()
            elif button.text() == translate("&Add to Custom Colors"):
                button.setText(self._t("Добавить в палитру", "Add to palette"))

        names = {
            "&Basic colors": ("Основные цвета", "Basic colors"),
            "&Custom colors": ("Свои цвета", "Custom colors"),
            "Hu&e:": ("Оттенок:", "Hue:"),
            "&Sat:": ("Насыщенность:", "Saturation:"),
            "&Val:": ("Яркость:", "Value:"),
            "&Red:": ("Красный:", "Red:"),
            "&Green:": ("Зелёный:", "Green:"),
            "Bl&ue:": ("Синий:", "Blue:"),
            "&HTML:": ("HEX:", "HEX:"),
        }
        labels = {translate(source): values for source, values in names.items()}
        for label in dialog.findChildren(QLabel):
            title = labels.get(label.text())
            if title is not None:
                label.setText(self._t(*title))

        controls = dialog.findChild(QDialogButtonBox)
        if controls is not None:
            controls.button(QDialogButtonBox.Ok).setText(self._t("Применить", "Apply"))
            controls.button(QDialogButtonBox.Cancel).setText(self._t("Отмена", "Cancel"))

        field, panel, text = self._theme_colors()
        border = "#8190a4" if self.prefs.get("theme") in {"light", "blue"} else "#66738a"
        dialog.setStyleSheet(f"""
            QColorDialog {{ background: {panel}; }}
            QLabel {{ background: transparent; color: {text}; }}
            QLineEdit, QSpinBox {{
                background: {field}; color: {text}; border: 1px solid {border};
                selection-background-color: #38476c; selection-color: white;
                border-radius: 4px; padding: 3px 4px; min-height: 23px;
            }}
            QSpinBox {{ min-width: 62px; }}
            QSpinBox QLineEdit {{ border: none; padding: 0px; }}
            QPushButton {{
                background: {field}; color: {text}; border: 1px solid {border};
                border-radius: 6px; padding: 6px 12px;
            }}
            QPushButton:hover, QPushButton:focus {{ border-color: {self._accent_color().name()}; }}
        """)
        return dialog

    def custom_color(self) -> None:
        dialog = self._build_color_dialog()
        try:
            if dialog.exec_() != QDialog.Accepted:
                return
            color = dialog.selectedColor()
            if color.isValid():
                self.prefs["accent"] = color.name()
                self._save_prefs()
                self.setStyleSheet(self._style())
        finally:
            dialog.deleteLater()

    def set_language(self, language: str) -> None:
        self.prefs["language"] = language
        self._save_prefs()
        self._apply_language()
    def show_error(self, error: object) -> None:
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Warning)
        box.setWindowTitle("Enigma")
        box.setTextFormat(Qt.PlainText)
        box.setText(str(error))
        box.exec_()

    def _style(self) -> str:
        theme = self.prefs.get("theme", "dark")
        accent_color = self._accent_color()
        accent = accent_color.name()
        bg, panel, fg = self._theme_colors()
        self.messages.set_background_color(bg)
        button_text = "#111827" if accent_color.lightness() > 165 else "#ffffff"
        connect_muted = "#455269" if theme in {"light", "blue"} else "#b1b9cc"
        connect_border = "#c8d1de" if theme in {"light", "blue"} else "#3d4658"
        connect_hover = accent_color.lighter(115)

        def contrasting_text(color: QColor) -> str:
            rgb = (color.redF(), color.greenF(), color.blueF())
            linear = (part / 12.92 if part <= 0.04045 else ((part + 0.055) / 1.055) ** 2.4
                      for part in rgb)
            luminance = sum(weight * part for weight, part in zip((0.2126, 0.7152, 0.0722), linear))
            return "#000000" if luminance >= 0.179 else "#ffffff"

        selected_tab = accent_color.darker(165).name()
        bubble_start = accent_color.darker(185)
        bubble_end = accent_color.darker(230)
        sidebar_selected = f"rgba({accent_color.red()}, {accent_color.green()}, {accent_color.blue()}, 48)"
        return f"""
        QWidget {{ color: {fg}; font-size: 14px; }}
        QMainWindow, QStackedWidget {{ background: {bg}; }}
        QWidget#authPage {{ background: {BRAND_COLOR}; }}
        QWidget#messageCanvas, QWidget#messageRow {{ background: transparent; }}
        QLabel {{ background: transparent; }}
        QScrollArea#connectScroll, QWidget#connectCanvas {{ background: {bg}; border: none; }}
        QFrame#connectCard {{ background: {panel}; border: 1px solid {connect_border}; border-radius: 16px; }}
        QFrame#connectCard QLineEdit, QFrame#connectCard QPlainTextEdit {{
            background: {bg}; border: 1px solid {connect_border};
        }}
        QFrame#connectCard QLineEdit:focus, QFrame#connectCard QPlainTextEdit:focus {{
            border: 1px solid {accent};
        }}
        QLabel#connectHint {{ color: {connect_muted}; }}
        QLabel#connectFieldLabel {{ font-weight: 600; }}
        QLabel#connectStatus {{ color: {fg}; }}
        QPushButton#connectPrimary {{ font-weight: 600; color: {contrasting_text(accent_color)}; }}
        QPushButton#connectPrimary:hover {{ color: {contrasting_text(connect_hover)}; }}
        QPushButton#connectPrimary:disabled {{ color: #e7eaf0; }}
        QPushButton#connectSecondary {{
            background: {bg}; color: {fg}; border: 1px solid {connect_border};
        }}
        QPushButton#connectSecondary:hover, QPushButton#connectSecondary:focus,
        QPushButton#connectSecondary:checked {{ border: 1px solid {accent}; }}
        QProgressBar#connectProgress {{ background: {bg}; border: none; border-radius: 4px; }}
        QProgressBar#connectProgress::chunk {{ background: {accent}; border-radius: 4px; }}
        QFrame#sidebar {{ background: {panel}; }}
        QFrame#authCard {{ background: {panel}; border: 1px solid #596070; border-radius: 12px; }}
        QLineEdit, QTextEdit, QPlainTextEdit, QListWidget {{ background: {panel}; border: 1px solid #4a5161; border-radius: 8px; padding: 7px; }}
        QComboBox {{ background: {panel}; color: {fg}; border: 1px solid #596070; border-radius: 6px; padding: 5px 9px; }}
        QAbstractItemView {{ background: {panel}; color: {fg}; selection-background-color: {selected_tab}; }}
        QPushButton {{ background: {accent}; color: {button_text}; border: none; border-radius: 8px; padding: 8px 12px; }}
        QPushButton:hover {{ background: {accent_color.lighter(115).name()}; }}
        QPushButton:disabled {{ background: #596070; color: #e7eaf0; }}
        QTabWidget::pane {{ border: 1px solid #596070; border-radius: 8px; background: {panel}; }}
        QTabBar::tab {{ background: {panel}; color: {fg}; border: 1px solid #596070; border-bottom: none; padding: 9px 18px; min-width: 90px; }}
        QTabBar::tab:selected {{ background: {selected_tab}; color: white; }}
        QTabBar::tab:!selected {{ background: {panel}; color: {fg}; }}
        QFrame#profileCropOverlay {{ background: {bg}; }}
        QPushButton#profileCropCancel {{ background: {panel}; color: {fg}; border: 1px solid {connect_border}; }}
        QPushButton#profileCropCancel:hover, QPushButton#profileCropCancel:focus {{ border-color: {accent}; }}
        QPushButton#profileCropApply:focus {{ border: 1px solid {fg}; }}
        QLabel#sidebarTitle {{ font-size: 19px; font-weight: 700; }}
        QPushButton#sidebarGear, QPushButton#sidebarTab {{
            background: transparent; color: {fg}; padding: 6px 9px;
        }}
        QPushButton#sidebarGear {{ font-size: 17px; }}
        QPushButton#sidebarGear:hover, QPushButton#sidebarTab:hover {{
            background: {sidebar_selected};
        }}
        QPushButton#sidebarTab:checked {{
            background: {selected_tab}; color: {contrasting_text(QColor(selected_tab))}; font-weight: 600;
        }}
        QLineEdit#chatFilter {{ background: {bg}; border-color: {connect_border}; }}
        QLineEdit#chatFilter:focus {{ border-color: {accent}; }}
        QStackedWidget#sidebarLists, QListWidget#sidebarChats, QListWidget#sidebarRequests {{
            background: {panel}; border: 0; padding: 0;
        }}
        QListWidget#sidebarChats::item {{ border-radius: 8px; }}
        QListWidget#sidebarChats::item:selected, QListWidget#sidebarChats::item:hover {{
            background: {sidebar_selected};
        }}
        QWidget#sidebarChatRow {{ background: transparent; }}
        QLabel#sidebarName {{ font-weight: 600; }}
        QLabel#sidebarDetail {{ font-size: 12px; color: {connect_muted}; }}
        QLabel#sidebarUnread {{
            background: {selected_tab}; color: {contrasting_text(QColor(selected_tab))};
            border-radius: 9px; padding: 2px 6px; min-width: 10px;
        }}
        QProgressBar {{ border-radius: 6px; text-align: center; }} QProgressBar::chunk {{ background: {accent}; }}
        QScrollArea#messageArea {{ border: none; background: transparent; }}
        QPushButton#jumpButton {{ background: {panel}; color: {fg}; border: 1px solid {accent}; border-radius: 17px; padding: 8px 18px; font-weight: 600; }}
        QPushButton#jumpButton:hover {{ background: {selected_tab}; color: white; }}
        QFrame#bubbleOwn {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 rgba({bubble_start.red()}, {bubble_start.green()}, {bubble_start.blue()}, 235), stop:1 rgba({bubble_end.red()}, {bubble_end.green()}, {bubble_end.blue()}, 195)); border-radius: 14px; }}
        QFrame#bubbleOther {{ background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 rgba(15, 18, 26, 235), stop:1 rgba(15, 18, 26, 185)); border-radius: 14px; }}
        QFrame#bubbleOwn QLabel, QFrame#bubbleOther QLabel {{ background: transparent; color: #f7f8fb; border: none; }}
        QFrame#bubbleOwn QPushButton, QFrame#bubbleOther QPushButton {{ background: rgba(255, 255, 255, 28); color: white; border: 1px solid rgba(255, 255, 255, 70); }}
        QFrame#bubbleOwn QPushButton#messageMenuButton, QFrame#bubbleOther QPushButton#messageMenuButton {{ background: transparent; color: white; border: none; font-size: 19px; padding: 0; }}
        QFrame#bubbleOwn QPushButton#messageMenuButton:hover, QFrame#bubbleOther QPushButton#messageMenuButton:hover {{ background: rgba(255, 255, 255, 45); }}
        QFrame#replyQuote, QFrame#replyComposer {{ background: rgba(15, 18, 26, 105); border: none; border-left: 3px solid #65d6a0; border-radius: 5px; }}
        QFrame#replyQuote QLabel {{ color: white; background: transparent; border: none; }}
        QLabel#replySender {{ color: #90e7b9; font-weight: 600; }}
        QMenu {{ background: {panel}; color: {fg}; border: 1px solid #596070; padding: 5px; }}
        QMenu::item {{ padding: 7px 22px; }}
        QMenu::item:selected {{ background: {accent}; color: {button_text}; }}
        QWidget#forwardOverlay {{ background: rgba(0, 0, 0, 165); }}
        QFrame#forwardCard {{ background: {panel}; border: 1px solid #596070; border-radius: 12px; }}
        QFrame#forwardCard QLabel {{ color: {fg}; background: transparent; border: none; }}
        QLabel#forwardTitle {{ font-weight: 700; font-size: 19px; }}
        QListWidget#forwardRecipients {{ background: {bg}; padding: 3px; }}
        QListWidget#forwardRecipients::item {{ min-height: 35px; padding-left: 8px; }}
        QWidget#deleteOverlay {{ background: rgba(0, 0, 0, 165); }}
        QFrame#deleteCard {{ background: {panel}; border: 1px solid #596070; border-radius: 12px; }}
        QFrame#deleteCard QLabel, QFrame#deleteCard QCheckBox {{ color: {fg}; background: transparent; border: none; font-size: 15px; }}
        QFrame#deleteCard QPushButton {{ color: {button_text}; background: {accent}; }}
        QFrame#deleteCard QPushButton:hover {{ background: {accent_color.lighter(115).name()}; }}
        QLabel#pageTitle, QLabel#authTitle {{ font-size: 28px; font-weight: 700; }}
        QLabel#chatTitle {{ font-size: 21px; font-weight: 600; padding: 14px; }}
        QLabel#bubbleSender {{ color: #b7e5b3; font-weight: 600; }}
        QLabel#bubbleTime {{ color: #c9cdd7; font-size: 11px; }}
        """

    def sign_out(self) -> None:
        self._leave_account(self._t("Сеанс завершён.", "Signed out."), log_out=True)

    def _leave_account(self, message: str, *, log_out: bool) -> None:
        if self.transfer_manager:
            self.transfer_manager.close()
            self.transfer_manager = None
        self.user = {}
        self._reset_profile_view()
        self.chat_list.clear()
        self.request_list.clear()
        self.chat_filter.clear()
        self.devices_list.clear()
        self.security_status.clear()
        for field in (self.current_password, self.new_password, self.confirm_password):
            field.clear()
        self.poll_busy = False
        self.sync_head = ""
        self.delivered_cache.clear()
        self.outbox.clear()
        self.failed_outbox.clear()
        self.outbox_busy = False
        self.close_forward_overlay()
        self.current = None
        self.loaded_messages.clear()
        self.preview_paths.clear()
        self.preview_tasks.clear()
        self.preview_pending.clear()
        self.messages.show_messages([], "")
        self.stack.setCurrentWidget(self.connect_page)
        self.connect_btn.setEnabled(False)

        def release() -> None:
            try:
                if log_out:
                    self.api.request("logout")
            finally:
                self.api.end_session()
                if self.tor:
                    self.tor.stop()
                    self.tor = None

        def done(_: object) -> None:
            self.connect_btn.setEnabled(True)
            self.connect_status.setText(message)
            self.connect_status.show()

        self.run_api(release, done, done)

    def closeEvent(self, event) -> None:  # type: ignore[no-untyped-def]
        self.poll_timer.stop()
        self.heartbeat_timer.stop()
        self.transfer_timer.stop()
        if self.transfer_manager:
            self.transfer_manager.close()
        if self.tor:
            self.tor.stop()
        self.api.close()
        self.api.end_session()
        self.auth_page.verification_token = ""
        self.user = {}
        self.preview_paths.clear()
        event.accept()


def main() -> None:
    app = QApplication(sys.argv)
    app.setApplicationName("Enigma")
    window = ClientWindow(); window.show(); sys.exit(app.exec_())


if __name__ == "__main__":
    main()
