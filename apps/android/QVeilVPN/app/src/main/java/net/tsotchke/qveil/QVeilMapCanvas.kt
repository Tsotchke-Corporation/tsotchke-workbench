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
 * Interactive dark-obsidian 2-Hop Post-Quantum Topology Map.
 * Visualizes the live Guard -> Exit onion arc with glowing animated quantum relay nodes.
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
            .height(148.dp)
            .clip(RoundedCornerShape(18.dp))
            .background(
                Brush.verticalGradient(
                    colors = listOf(Color(0xFF0C1526), Color(0xFF080E1A))
                )
            )
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val w = size.width
            val h = size.height

            // Subtle tactical latitude/longitude grid
            val gridColor = Color(0xFF1E293B).copy(alpha = 0.45f)
            for (i in 1..5) {
                val y = h * (i / 6f)
                drawLine(gridColor, Offset(0f, y), Offset(w, y), strokeWidth = 1f)
            }
            for (i in 1..9) {
                val x = w * (i / 10f)
                drawLine(gridColor, Offset(x, 0f), Offset(x, h), strokeWidth = 1f)
            }

            // Stylized world landmass silhouettes (North America, South America, Europe/Africa, Asia)
            val landColor = Color(0xFF1E293B).copy(alpha = 0.72f)
            val continents = listOf(
                listOf(0.08f to 0.22f, 0.28f to 0.18f, 0.33f to 0.34f, 0.26f to 0.50f, 0.16f to 0.48f, 0.11f to 0.35f),
                listOf(0.24f to 0.56f, 0.33f to 0.60f, 0.31f to 0.86f, 0.25f to 0.84f, 0.22f to 0.68f),
                listOf(0.45f to 0.20f, 0.58f to 0.18f, 0.59f to 0.37f, 0.47f to 0.38f, 0.44f to 0.30f),
                listOf(0.46f to 0.42f, 0.57f to 0.44f, 0.55f to 0.76f, 0.48f to 0.72f, 0.44f to 0.54f),
                listOf(0.60f to 0.20f, 0.86f to 0.24f, 0.88f to 0.50f, 0.72f to 0.54f, 0.61f to 0.42f),
                listOf(0.78f to 0.64f, 0.89f to 0.66f, 0.87f to 0.80f, 0.77f to 0.78f)
            )
            for (poly in continents) {
                val p = Path().apply {
                    moveTo(poly[0].first * w, poly[0].second * h)
                    for (i in 1 until poly.size) {
                        lineTo(poly[i].first * w, poly[i].second * h)
                    }
                    close()
                }
                drawPath(p, color = landColor)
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
                color = arcColor.copy(alpha = if (connected) 0.26f else 0.14f),
                style = Stroke(width = 8f, cap = StrokeCap.Round)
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
            drawCircle(Color(0xFF00E5FF).copy(alpha = 0.25f * pulse), radius = 15f, center = gPos)
            drawCircle(Color(0xFF00E5FF), radius = 5.5f, center = gPos)

            // Exit relay node (emerald when connected, amber when connecting)
            drawCircle(arcColor.copy(alpha = 0.30f * pulse), radius = 17f, center = ePos)
            drawCircle(arcColor, radius = 6.5f, center = ePos)
        }

        // Top-left live route badge
        Surface(
            color = Color(0xFF080C14).copy(alpha = 0.84f),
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

        // Bottom-right ASN isolation proof badge
        if (connected && guardAsn > 0L && exitAsn > 0L) {
            Surface(
                color = Color(0xFF080C14).copy(alpha = 0.84f),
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

/**
 * Live 24-sample throughput sparkline (Mbps) with smooth gradient fill.
 */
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
