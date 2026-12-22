package fr.husi.compose

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.TopAppBarScrollBehavior
import androidx.compose.material3.surfaceColorAtElevation
import androidx.compose.runtime.Composable
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.util.fastCoerceIn

val LocalInThemedHeader = compositionLocalOf { false }

/**
 * 全局 TopBar 是否启用“浮光跃彩”的注入状态（由平台主题绑定层根据用户设置提供）。
 */
val LocalThemedTopBarEnabled = compositionLocalOf { false }

/**
 * 全局 TopBar 颜色注入 Local。
 * 用于将 TopBar 的“浮光跃彩”计算色向下传递给 TabRow 等组件。
 * 使用动态 compositionLocalOf，避免滚动动画期间整棵子树无效化重组。
 */
val LocalHusiTopBarColor = compositionLocalOf<Color?> { null }

/**
 * 获取当前是否开启了“浮光跃彩”。
 */
@Composable
fun isThemedTopBarEnabled(): Boolean = LocalThemedTopBarEnabled.current

/**
 * 获取“浮光跃彩”计算色，供 TabRow 等组件同步使用。
 * 如果功能关闭或处于动态主题，返回 null，以使 TabRow 保持 100% 原生透明滚动和毛玻璃模糊效果。
 */
@Composable
fun husiThemedTopBarColor(scrollBehavior: TopAppBarScrollBehavior?): Color? {
    if (!isThemedTopBarEnabled()) return null
    return husiAppBarContainerColor(scrollBehavior)
}

/**
 * 集中处理 Husi 的顶部栏背景注入逻辑。
 */
@OptIn(ExperimentalMaterial3Api::class)
fun Modifier.husiTopBarBackground(scrollBehavior: TopAppBarScrollBehavior?): Modifier = composed {
    val isThemed = isThemedTopBarEnabled()
    val inHeader = LocalInThemedHeader.current

    // 严格遵循：如果功能关闭或处于动态主题或已在 ThemedHeader 中，不添加任何背景修饰符，保持 100% 原生透明滚动效果
    if (!isThemed || inHeader) return@composed this

    background(husiAppBarContainerColor(scrollBehavior))
}

/**
 * 复用已计算的容器颜色注入顶部栏背景，避免同一 Header 内重复运行动画。
 */
@Composable
fun Modifier.husiTopBarBackground(containerColor: Color): Modifier {
    if (!isThemedTopBarEnabled() || LocalInThemedHeader.current) return this
    return background(containerColor)
}

/**
 * 获取顶部栏插值背景色。
 * 状态来源于 [LocalThemedTopBarEnabled]；功能关闭时返回 Material 3 标准插值背景色。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun husiAppBarContainerColor(scrollBehavior: TopAppBarScrollBehavior?): Color {
    val isThemed = isThemedTopBarEnabled()
    val overlappedFraction = scrollBehavior?.state?.overlappedFraction?.fastCoerceIn(0f, 1f) ?: 0f

    val targetColor = if (isThemed) {
        lerp(
            MaterialTheme.colorScheme.primaryContainer,
            MaterialTheme.colorScheme.surfaceColorAtElevation(3.dp).copy(alpha = 0.7f),
            overlappedFraction,
        )
    } else {
        val topAppBarColors = TopAppBarDefaults.topAppBarColors()
        lerp(
            topAppBarColors.containerColor,
            topAppBarColors.scrolledContainerColor,
            overlappedFraction,
        )
    }

    return animateColorAsState(
        targetValue = targetColor,
        animationSpec = spring(stiffness = Spring.StiffnessMediumLow),
        label = "appBarContainerColor",
    ).value
}
