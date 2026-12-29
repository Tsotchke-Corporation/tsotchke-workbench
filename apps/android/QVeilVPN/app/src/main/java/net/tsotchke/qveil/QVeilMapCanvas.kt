package net.tsotchke.qveil

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * High-detail dark-obsidian 2-Hop Post-Quantum World Topology Map.
 * Renders natural multi-point continental coastlines, glowing Guard -> Exit onion arc,
 * animated quantum packet stream, and live ASN operator-isolation badge.
 */
@Composable
fun QuantumTopologyMap(
    connected: Boolean,
    connecting: Boolean,
    guardCoord: Pair<Float, Float>,
    exitCoord: Pair<Float, Float>,
    guardLabel: String,
    exitLabel: String,
    guardAsn: Long,
    exitAsn: Long,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "mapFlow")
    val phase by transition.animateFloat(
        initialValue = 0f,
        targetValue = 40f,
        animationSpec = infiniteRepeatable(tween(1400, easing = LinearEasing), RepeatMode.Restart),
        label = "dashPhase"
    )
    val pulse by transition.animateFloat(
        initialValue = 0.55f,
        targetValue = 1.0f,
        animationSpec = infiniteRepeatable(tween(1200, easing = LinearEasing), RepeatMode.Reverse),
        label = "nodePulse"
    )

    val arcColor = when {
        connected -> Color(0xFF10B981)
        connecting -> Color(0xFFF59E0B)
        else -> Color(0xFF00E5FF)
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(164.dp)
            .clip(RoundedCornerShape(18.dp))
            .background(
                Brush.verticalGradient(
                    colors = listOf(Color(0xFF0B1424), Color(0xFF060B15))
                )
            )
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height

            // Tactical lat/lon graticule
            val gridColor = Color(0xFF1E293B).copy(alpha = 0.36f)
            for (i in 1..5) {
                val y = h * (i / 6f)
                drawLine(gridColor, Offset(0f, y), Offset(w, y), strokeWidth = 1f)
            }
            for (i in 1..11) {
                val x = w * (i / 12f)
                drawLine(gridColor, Offset(x, 0f), Offset(x, h), strokeWidth = 1f)
            }

            // Detailed natural-projection continental coastline silhouettes (normalized equirectangular)
            val landFill = Color(0xFF1A2740).copy(alpha = 0.85f)
            val landStroke = Color(0xFF334155).copy(alpha = 0.55f)
            val continents = listOf(
                // North America & Central America
                listOf(
                    0.05f to 0.16f, 0.12f to 0.12f, 0.21f to 0.13f, 0.29f to 0.16f,
                    0.34f to 0.22f, 0.31f to 0.28f, 0.29f to 0.34f, 0.26f to 0.40f,
                    0.23f to 0.43f, 0.21f to 0.48f, 0.23f to 0.53f, 0.20f to 0.52f,
                    0.16f to 0.45f, 0.13f to 0.38f, 0.11f to 0.30f, 0.08f to 0.23f
                ),
                // Greenland
                listOf(
                    0.34f to 0.08f, 0.41f to 0.07f, 0.43f to 0.14f, 0.38f to 0.19f, 0.35f to 0.15f
                ),
                // South America
                listOf(
                    0.24f to 0.55f, 0.29f to 0.56f, 0.34f to 0.62f, 0.35f to 0.70f,
                    0.31f to 0.80f, 0.27f to 0.90f, 0.25f to 0.86f, 0.24f to 0.72f, 0.22f to 0.62f
                ),
                // Europe & Scandinavia
                listOf(
                    0.45f to 0.29f, 0.47f to 0.23f, 0.50f to 0.15f, 0.55f to 0.14f,
                    0.57f to 0.20f, 0.59f to 0.24f, 0.58f to 0.32f, 0.54f to 0.36f,
                    0.50f to 0.35f, 0.46f to 0.36f, 0.44f to 0.33f
                ),
                // Africa
                listOf(
                    0.44f to 0.40f, 0.51f to 0.39f, 0.56f to 0.43f, 0.59f to 0.50f,
                    0.57f to 0.60f, 0.54f to 0.75f, 0.50f to 0.78f, 0.47f to 0.66f,
                    0.45f to 0.55f, 0.42f to 0.48f
                ),
                // Asia & Middle East
                listOf(
                    0.58f to 0.17f, 0.69f to 0.14f, 0.82f to 0.16f, 0.89f to 0.22f,
                    0.85f to 0.32f, 0.82f to 0.42f, 0.77f to 0.50f, 0.72f to 0.46f,
                    0.69f to 0.52f, 0.65f to 0.45f, 0.60f to 0.44f, 0.57f to 0.37f
                ),
                // Japan
                listOf(
                    0.86f to 0.31f, 0.88f to 0.33f, 0.87f to 0.39f, 0.85f to 0.37f
                ),
                // Australia
                listOf(
                    0.78f to 0.65f, 0.85f to 0.64f, 0.90f to 0.71f, 0.88f to 0.81f,
                    0.82f to 0.82f, 0.77f to 0.75f
                )
            )
            for (poly in continents) {
                val p = Path().apply {
                    moveTo(poly[0].first * w, poly[0].second * h)
                    for (i in 1 until poly.size) {
                        lineTo(poly[i].first * w, poly[i].second * h)
                    }
                    close()
                }
                drawPath(p, color = landFill)
                drawPath(p, color = landStroke, style = Stroke(width = 1.2f))
            }

            // Guard -> Exit curved post-quantum 2-hop onion arc
            val gPos = Offset(guardCoord.first * w, guardCoord.second * h)
            val ePos = Offset(exitCoord.first * w, exitCoord.second * h)
            val ctrl = Offset(
                (gPos.x + ePos.x) * 0.5f,
                minOf(gPos.y, ePos.y) - h * 0.22f
            )
            val arcPath = Path().apply {
                moveTo(gPos.x, gPos.y)
                quadraticTo(ctrl.x, ctrl.y, ePos.x, ePos.y)
            }

            // Soft glow under the arc
            drawPath(
                path = arcPath,
                color = arcColor.copy(alpha = if (connected) 0.28f else 0.14f),
                style = Stroke(width = 9f, cap = StrokeCap.Round)
            )
            // Animated flowing dashed quantum tunnel line
            drawPath(
                path = arcPath,
                color = arcColor,
                style = Stroke(
                    width = 3f,
                    cap = StrokeCap.Round,
                    pathEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 8f), -phase)
                )
            )

            // Guard relay node (cyan)
            drawCircle(Color(0xFF00E5FF).copy(alpha = 0.28f * pulse), radius = 15f, center = gPos)
            drawCircle(Color(0xFF00E5FF), radius = 5.5f, center = gPos)

            // Exit relay node (emerald when connected, amber when connecting)
            drawCircle(arcColor.copy(alpha = 0.32f * pulse), radius = 17f, center = ePos)
            drawCircle(arcColor, radius = 6.5f, center = ePos)
        }

        Surface(
            color = Color(0xFF070B12).copy(alpha = 0.86f),
            shape = RoundedCornerShape(999.dp),
            modifier = Modifier
                .align(Alignment.TopStart)
                .padding(10.dp)
        ) {
            val routeText = when {
                guardLabel.isNotBlank() && exitLabel.isNotBlank() -> "2-HOP: $guardLabel -> $exitLabel"
                else -> "2-HOP ONION ROUTE"
            }
            Text(
                text = routeText,
                color = if (connected) Color(0xFF10B981) else Color(0xFF00E5FF),
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
            )
        }

        if (connected && guardAsn > 0L && exitAsn > 0L) {
            Surface(
                color = Color(0xFF070B12).copy(alpha = 0.86f),
                shape = RoundedCornerShape(999.dp),
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(10.dp)
            ) {
                Text(
                    text = "ASN $guardAsn != $exitAsn",
                    color = Color(0xFF94A3B8),
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp)
                )
            }
        }
    }
}

@Composable
fun ThroughputSparkline(
    samples: List<Float>,
    accent: Color,
    modifier: Modifier = Modifier
) {
    Canvas(
        modifier = modifier
            .fillMaxWidth()
            .height(44.dp)
    ) {
        if (samples.size < 2) return@Canvas
        val maxVal = (samples.maxOrNull() ?: 1f).coerceAtLeast(1f)
        val stepX = size.width / (samples.size - 1).coerceAtLeast(1)

        val linePath = Path()
        val fillPath = Path()

        samples.forEachIndexed { i, v ->
            val x = i * stepX
            val y = size.height - ((v / maxVal) * (size.height - 6f)) - 3f
            if (i == 0) {
                linePath.moveTo(x, y)
                fillPath.moveTo(x, size.height)
                fillPath.lineTo(x, y)
            } else {
                linePath.lineTo(x, y)
                fillPath.lineTo(x, y)
            }
        }
        fillPath.lineTo(size.width, size.height)
        fillPath.close()

        drawPath(
            path = fillPath,
            brush = Brush.verticalGradient(
                colors = listOf(accent.copy(alpha = 0.32f), Color.Transparent)
            )
        )
        drawPath(
            path = linePath,
            color = accent,
            style = Stroke(width = 2.5f, cap = StrokeCap.Round)
        )
    }
}
