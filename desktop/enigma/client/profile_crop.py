from pathlib import Path

from PIL import Image, ImageOps
from PyQt5.QtCore import QPointF, QRectF, Qt
from PyQt5.QtGui import QColor, QImage, QMouseEvent, QPainter, QPainterPath, QPaintEvent, QPen, QPixmap
from PyQt5.QtWidgets import QWidget

from enigma.common.profile import AVATAR_SIDE


def load_profile_photo(path: Path) -> Image.Image:
    if path.stat().st_size > 20 * 1024**2:
        raise ValueError("Photo exceeds 20 MB")
    try:
        with Image.open(path, formats=["JPEG", "PNG", "WEBP", "BMP", "GIF"]) as source:
            if source.width * source.height > 24_000_000:
                raise ValueError("Photo is too large")
            return ImageOps.exif_transpose(source).convert("RGB")
    except Image.DecompressionBombError as error:
        raise ValueError("Photo is too large") from error


class AvatarCrop(QWidget):
    """Keep the crop in original image coordinates while displaying it scaled to fit."""

    def __init__(self, photo: Image.Image, parent: QWidget) -> None:
        super().__init__(parent)
        self._photo = photo
        side = min(photo.size)
        self._selection = QRectF((photo.width - side) / 2, (photo.height - side) / 2, side, side)
        self._minimum_side = max(1.0, side / 10)
        self._drag_start: QPointF | None = None
        self._drag_rect = QRectF()
        self._drag_corner: tuple[int, int] | None = None
        preview = photo.copy()
        preview.thumbnail((1600, 1600), Image.Resampling.LANCZOS)
        image = QImage(preview.tobytes(), preview.width, preview.height, preview.width * 3, QImage.Format_RGB888)
        self._preview = QPixmap.fromImage(image.copy())
        self.setMouseTracking(True)

    def avatar_pixels(self) -> bytes:
        area = self._selection
        box = (area.left(), area.top(), min(self._photo.width, area.right()), min(self._photo.height, area.bottom()))
        return self._photo.resize((AVATAR_SIDE, AVATAR_SIDE), Image.Resampling.LANCZOS, box=box).tobytes()

    def _view(self) -> tuple[QRectF, QRectF, float]:
        scale = min(max(1, self.width() - 48) / self._photo.width, max(1, self.height() - 32) / self._photo.height)
        width, height = self._photo.width * scale, self._photo.height * scale
        photo = QRectF((self.width() - width) / 2, (self.height() - height) / 2, width, height)
        side = self._selection.width() * scale
        crop = QRectF(photo.left() + self._selection.left() * scale,
                      photo.top() + self._selection.top() * scale, side, side)
        return photo, crop, scale

    @staticmethod
    def _corners(crop: QRectF) -> tuple[tuple[QPointF, int, int], ...]:
        return ((crop.topLeft(), -1, -1), (crop.topRight(), 1, -1),
                (crop.bottomLeft(), -1, 1), (crop.bottomRight(), 1, 1))

    def _corner_at(self, point: QPointF, crop: QRectF) -> tuple[int, int] | None:
        radius = min(16, crop.width() * 0.45)
        for corner, horizontal, vertical in self._corners(crop):
            if abs(point.x() - corner.x()) <= radius and abs(point.y() - corner.y()) <= radius:
                return horizontal, vertical
        return None

    def paintEvent(self, event: QPaintEvent) -> None:
        painter = QPainter(self)
        painter.setRenderHints(QPainter.Antialiasing | QPainter.SmoothPixmapTransform)
        painter.fillRect(self.rect(), QColor("#12141b"))
        photo, crop, _ = self._view()
        painter.drawPixmap(photo, self._preview, QRectF(self._preview.rect()))

        mask = QPainterPath()
        mask.setFillRule(Qt.OddEvenFill)
        mask.addRect(photo)
        mask.addEllipse(crop)
        painter.fillPath(mask, QColor(0, 0, 0, 145))
        painter.setPen(QPen(QColor(255, 255, 255, 160), 1.0))
        painter.drawEllipse(crop)

        handles = QPainterPath()
        arm = min(21, crop.width() * 0.24)
        for corner, horizontal, vertical in self._corners(crop):
            handles.moveTo(corner - QPointF(horizontal * arm, 0))
            handles.lineTo(corner)
            handles.lineTo(corner - QPointF(0, vertical * arm))
        for color, thickness in ((QColor(0, 0, 0, 170), 5.0), (QColor("#ffffff"), 2.5)):
            pen = QPen(color, thickness)
            pen.setCapStyle(Qt.FlatCap)
            painter.setPen(pen)
            painter.drawPath(handles)

    def mousePressEvent(self, event: QMouseEvent) -> None:
        _, crop, _ = self._view()
        corner = self._corner_at(event.localPos(), crop)
        if event.button() != Qt.LeftButton or (corner is None and not crop.contains(event.localPos())):
            event.ignore()
            return
        self._drag_start = event.localPos()
        self._drag_rect = QRectF(self._selection)
        self._drag_corner = corner
        self._update_cursor(corner, inside=True)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        if self._drag_start is not None:
            self._drag_to(event.localPos())
        else:
            _, crop, _ = self._view()
            self._update_cursor(self._corner_at(event.localPos(), crop), crop.contains(event.localPos()))

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:
        if event.button() == Qt.LeftButton and self._drag_start is not None:
            self._drag_to(event.localPos())
            self._drag_start = None
            _, crop, _ = self._view()
            self._update_cursor(self._corner_at(event.localPos(), crop), crop.contains(event.localPos()))

    def _update_cursor(self, corner: tuple[int, int] | None, inside: bool) -> None:
        if corner is not None:
            self.setCursor(Qt.SizeFDiagCursor if corner[0] == corner[1] else Qt.SizeBDiagCursor)
        elif self._drag_start is not None:
            self.setCursor(Qt.ClosedHandCursor)
        elif inside:
            self.setCursor(Qt.OpenHandCursor)
        else:
            self.unsetCursor()

    def _drag_to(self, point: QPointF) -> None:
        if self._drag_start is None:
            return
        _, _, scale = self._view()
        delta = (point - self._drag_start) / scale
        original = self._drag_rect
        side = original.width()
        if self._drag_corner is None:
            left = max(0.0, min(original.x() + delta.x(), self._photo.width - side))
            top = max(0.0, min(original.y() + delta.y(), self._photo.height - side))
        else:
            horizontal, vertical = self._drag_corner
            anchor_x = original.right() if horizontal < 0 else original.left()
            anchor_y = original.bottom() if vertical < 0 else original.top()
            available_width = anchor_x if horizontal < 0 else self._photo.width - anchor_x
            available_height = anchor_y if vertical < 0 else self._photo.height - anchor_y
            projected_change = (horizontal * delta.x() + vertical * delta.y()) / 2
            side = min(available_width, available_height, max(self._minimum_side, side + projected_change))
            left = anchor_x - side if horizontal < 0 else anchor_x
            top = anchor_y - side if vertical < 0 else anchor_y
        self._selection = QRectF(left, top, side, side)
        self.update()
