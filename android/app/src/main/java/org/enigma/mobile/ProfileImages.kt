package org.enigma.mobile

import android.content.ContentResolver
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.ImageDecoder
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.net.Uri
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View
import java.util.Base64
import kotlin.math.max
import kotlin.math.min
import kotlin.math.roundToInt

private const val AVATAR_SIDE = 96
private const val AVATAR_BYTES = AVATAR_SIDE * AVATAR_SIDE * 3

internal fun decodePersonalImage(resolver: ContentResolver, uri: Uri, maxSide: Int): Bitmap =
    ImageDecoder.decodeBitmap(ImageDecoder.createSource(resolver, uri)) { decoder, info, _ ->
        val (width, height) = info.size.let { it.width to it.height }
        require(width.toLong() * height in 1..100_000_000L) { "Image dimensions are too large" }
        val scale = min(1f, maxSide.toFloat() / max(width, height))
        decoder.setAllocator(ImageDecoder.ALLOCATOR_SOFTWARE)
        decoder.setTargetSize(max(1, (width * scale).roundToInt()), max(1, (height * scale).roundToInt()))
    }

internal fun decodeAvatar(value: String): Bitmap? {
    if (value.length != (AVATAR_BYTES / 3) * 4) return null
    val rgb = runCatching { Base64.getDecoder().decode(value) }.getOrNull() ?: return null
    if (rgb.size != AVATAR_BYTES) return null
    val colors = IntArray(AVATAR_SIDE * AVATAR_SIDE) { index ->
        val offset = index * 3
        Color.rgb(rgb[offset].toInt() and 255, rgb[offset + 1].toInt() and 255, rgb[offset + 2].toInt() and 255)
    }
    return Bitmap.createBitmap(colors, AVATAR_SIDE, AVATAR_SIDE, Bitmap.Config.ARGB_8888)
}

internal class AvatarCrop(context: Context, private val photo: Bitmap) : View(context) {
    private val image = RectF()
    private val crop = RectF()
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.FILTER_BITMAP_FLAG)
    private var side = min(photo.width, photo.height).toFloat()
    private var x = (photo.width - side) / 2f
    private var y = (photo.height - side) / 2f
    private var fit = 1f
    private var lastX = 0f
    private var lastY = 0f
    private var moving = false
    private val gesture = ScaleGestureDetector(context, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
        override fun onScale(detector: ScaleGestureDetector): Boolean {
            val centerX = x + side / 2
            val centerY = y + side / 2
            val largest = min(photo.width, photo.height).toFloat()
            side = (side / detector.scaleFactor).coerceIn(max(1f, largest / 12), largest)
            moveTo(centerX - side / 2, centerY - side / 2)
            return true
        }
    })

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        fit = min(w.toFloat() / photo.width, h.toFloat() / photo.height).coerceAtLeast(0.001f)
        val imageWidth = photo.width * fit
        val imageHeight = photo.height * fit
        image.set((w - imageWidth) / 2, (h - imageHeight) / 2, (w + imageWidth) / 2, (h + imageHeight) / 2)
        updateCrop()
    }

    override fun onDraw(canvas: Canvas) {
        canvas.drawColor(Color.rgb(20, 20, 24))
        paint.color = Color.WHITE
        canvas.drawBitmap(photo, null, image, paint)
        val shade = Path().apply {
            fillType = Path.FillType.EVEN_ODD
            addRect(image, Path.Direction.CW)
            addOval(crop, Path.Direction.CW)
        }
        paint.color = 0x99000000.toInt()
        canvas.drawPath(shade, paint)
        paint.color = Color.WHITE
        paint.strokeWidth = resources.displayMetrics.density
        paint.style = Paint.Style.STROKE
        canvas.drawOval(crop, paint)
        paint.style = Paint.Style.FILL
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        gesture.onTouchEvent(event)
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                moving = crop.contains(event.x, event.y)
                lastX = event.x
                lastY = event.y
                parent.requestDisallowInterceptTouchEvent(true)
            }
            MotionEvent.ACTION_POINTER_UP -> moving = false
            MotionEvent.ACTION_MOVE -> if (event.pointerCount == 1 && moving) {
                moveTo(x + (event.x - lastX) / fit, y + (event.y - lastY) / fit)
                lastX = event.x
                lastY = event.y
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                parent.requestDisallowInterceptTouchEvent(false)
                moving = false
                if (event.actionMasked == MotionEvent.ACTION_UP) performClick()
            }
        }
        return true
    }

    override fun performClick(): Boolean {
        super.performClick()
        return true
    }

    private fun moveTo(left: Float, top: Float) {
        x = left.coerceIn(0f, photo.width - side)
        y = top.coerceIn(0f, photo.height - side)
        updateCrop()
    }

    private fun updateCrop() {
        crop.set(image.left + x * fit, image.top + y * fit,
            image.left + (x + side) * fit, image.top + (y + side) * fit)
        invalidate()
    }

    fun encodedAvatar(): String {
        val bitmap = Bitmap.createBitmap(AVATAR_SIDE, AVATAR_SIDE, Bitmap.Config.ARGB_8888)
        val scale = AVATAR_SIDE / side
        Canvas(bitmap).apply {
            drawColor(Color.WHITE)
            drawBitmap(photo, null, RectF(-x * scale, -y * scale,
                (photo.width - x) * scale, (photo.height - y) * scale), Paint(Paint.FILTER_BITMAP_FLAG))
        }
        val pixels = IntArray(AVATAR_SIDE * AVATAR_SIDE)
        bitmap.getPixels(pixels, 0, AVATAR_SIDE, 0, 0, AVATAR_SIDE, AVATAR_SIDE)
        val rgb = ByteArray(AVATAR_BYTES)
        pixels.forEachIndexed { index, color ->
            rgb[index * 3] = Color.red(color).toByte()
            rgb[index * 3 + 1] = Color.green(color).toByte()
            rgb[index * 3 + 2] = Color.blue(color).toByte()
        }
        return Base64.getEncoder().encodeToString(rgb)
    }
}
