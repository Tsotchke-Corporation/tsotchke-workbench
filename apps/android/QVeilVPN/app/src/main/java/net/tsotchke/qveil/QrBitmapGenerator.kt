package net.tsotchke.qveil

import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.EnumMap

/**
 * Native Apache-2.0 ZXing QR bitmap renderer for My Contact Invite QRs,
 * 60-Digit Safety Number QRs, and Multi-Device Linking QRs.
 */
object QrBitmapGenerator {
    fun renderQrBitmap(
        content: String,
        sizePx: Int = 512,
        ecc: ErrorCorrectionLevel = ErrorCorrectionLevel.M,
        darkColor: Int = Color.parseColor("#070B12"),
        lightColor: Int = Color.WHITE
    ): Bitmap? {
        val trimmed = content.trim()
        if (trimmed.isEmpty() || sizePx <= 0) return null
        return try {
            val hints = EnumMap<EncodeHintType, Any>(EncodeHintType::class.java).apply {
                put(EncodeHintType.ERROR_CORRECTION, ecc)
                put(EncodeHintType.CHARACTER_SET, "UTF-8")
                put(EncodeHintType.MARGIN, 2)
            }
            val matrix = QRCodeWriter().encode(trimmed, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
            val width = matrix.width
            val height = matrix.height
            val pixels = IntArray(width * height)
            for (y in 0 until height) {
                val offset = y * width
                for (x in 0 until width) {
                    pixels[offset + x] = if (matrix.get(x, y)) darkColor else lightColor
                }
            }
            Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888).apply {
                setPixels(pixels, 0, width, 0, 0, width, height)
            }
        } catch (_: Exception) {
            null
        }
    }
}
