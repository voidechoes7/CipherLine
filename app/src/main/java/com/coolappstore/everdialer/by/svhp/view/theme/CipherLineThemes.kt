package com.coolappstore.everdialer.by.svhp.view.theme

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.ui.graphics.Color

/**
 * Built-in curated visual themes for CipherLine (CL).
 *
 * Each preset defines a complete Material 3 [ColorScheme] with high-contrast text,
 * distinct elevated container hierarchy, and signature neon / stealth accents.
 * Choosing [PRESET_SYSTEM] falls back to the classic Android Dynamic Color / custom color engine.
 */
data class CipherLineThemePreset(
    val key: String,
    val title: String,
    val subtitle: String,
    val forceDark: Boolean,
    val previewBg: Color,
    val previewSurface: Color,
    val previewPrimary: Color,
    val previewSecondary: Color
)

object CipherLineThemes {
    const val PRESET_CYBERPUNK     = "cyberpunk"
    const val PRESET_MATRIX        = "matrix"
    const val PRESET_SYNTHWAVE     = "synthwave"
    const val PRESET_OBSIDIAN_GOLD = "obsidian_gold"
    const val PRESET_CRIMSON_OPS   = "crimson_ops"
    const val PRESET_ARCTIC_FROST  = "arctic_frost"
    const val PRESET_SYSTEM        = "system"

    const val DEFAULT_PRESET = PRESET_CYBERPUNK

    val allPresets: List<CipherLineThemePreset> = listOf(
        CipherLineThemePreset(
            key = PRESET_CYBERPUNK,
            title = "Cyberpunk",
            subtitle = "Neon Cyan & Magenta",
            forceDark = true,
            previewBg = Color(0xFF070B14),
            previewSurface = Color(0xFF10192E),
            previewPrimary = Color(0xFF00F0FF),
            previewSecondary = Color(0xFFFF2A85)
        ),
        CipherLineThemePreset(
            key = PRESET_MATRIX,
            title = "Matrix",
            subtitle = "Phosphor Emerald",
            forceDark = true,
            previewBg = Color(0xFF040A06),
            previewSurface = Color(0xFF0C1D11),
            previewPrimary = Color(0xFF00FF66),
            previewSecondary = Color(0xFF2DD4BF)
        ),
        CipherLineThemePreset(
            key = PRESET_SYNTHWAVE,
            title = "Synthwave",
            subtitle = "Hot Pink & Laser Cyan",
            forceDark = true,
            previewBg = Color(0xFF120824),
            previewSurface = Color(0xFF21113F),
            previewPrimary = Color(0xFFFF2E93),
            previewSecondary = Color(0xFF3AF2FF)
        ),
        CipherLineThemePreset(
            key = PRESET_OBSIDIAN_GOLD,
            title = "Obsidian Gold",
            subtitle = "Stealth Onyx & Gold",
            forceDark = true,
            previewBg = Color(0xFF0A0A0D),
            previewSurface = Color(0xFF181820),
            previewPrimary = Color(0xFFF5B942),
            previewSecondary = Color(0xFFE08E26)
        ),
        CipherLineThemePreset(
            key = PRESET_CRIMSON_OPS,
            title = "Crimson Ops",
            subtitle = "Tactical Stealth Red",
            forceDark = true,
            previewBg = Color(0xFF0D0709),
            previewSurface = Color(0xFF1E0F14),
            previewPrimary = Color(0xFFFF2A4B),
            previewSecondary = Color(0xFFFF7A00)
        ),
        CipherLineThemePreset(
            key = PRESET_ARCTIC_FROST,
            title = "Arctic Frost",
            subtitle = "Glacial Adaptive",
            forceDark = false,
            previewBg = Color(0xFF081420),
            previewSurface = Color(0xFF11263B),
            previewPrimary = Color(0xFF38E8FF),
            previewSecondary = Color(0xFF60A5FA)
        ),
        CipherLineThemePreset(
            key = PRESET_SYSTEM,
            title = "Material You",
            subtitle = "Dynamic / Custom",
            forceDark = false,
            previewBg = Color(0xFF1C1B1F),
            previewSurface = Color(0xFF2B2930),
            previewPrimary = Color(0xFFD0BCFF),
            previewSecondary = Color(0xFFCCC2DC)
        )
    )

    fun isDarkForced(presetKey: String): Boolean {
        return allPresets.firstOrNull { it.key == presetKey }?.forceDark == true
    }

    /**
     * Returns a curated [ColorScheme] for the given [presetKey], or `null` if [PRESET_SYSTEM]
     * is selected (meaning [Rivo4Theme] should run its standard Material You / custom seed logic).
     */
    fun colorSchemeFor(presetKey: String, darkTheme: Boolean, amoledBlack: Boolean = false): ColorScheme? {
        val base = when (presetKey) {
            PRESET_CYBERPUNK -> CyberpunkDarkScheme
            PRESET_MATRIX -> MatrixDarkScheme
            PRESET_SYNTHWAVE -> SynthwaveDarkScheme
            PRESET_OBSIDIAN_GOLD -> ObsidianGoldDarkScheme
            PRESET_CRIMSON_OPS -> CrimsonOpsDarkScheme
            PRESET_ARCTIC_FROST -> if (darkTheme) ArcticFrostDarkScheme else ArcticFrostLightScheme
            else -> return null
        }
        return if (amoledBlack && (darkTheme || isDarkForced(presetKey))) {
            base.copy(
                background = Color.Black,
                surface = Color.Black,
                surfaceContainerLowest = Color.Black,
                surfaceContainerLow = Color(0xFF080A0F),
                surfaceContainer = Color(0xFF0E1118)
            )
        } else {
            base
        }
    }

    private val CyberpunkDarkScheme = darkColorScheme(
        primary = Color(0xFF00F0FF),
        onPrimary = Color(0xFF021A20),
        primaryContainer = Color(0xFF003B4A),
        onPrimaryContainer = Color(0xFFA8FAFF),
        inversePrimary = Color(0xFF006978),

        secondary = Color(0xFFFF2A85),
        onSecondary = Color(0xFF2B0014),
        secondaryContainer = Color(0xFF4D0B2B),
        onSecondaryContainer = Color(0xFFFFC2DC),

        tertiary = Color(0xFFB388FF),
        onTertiary = Color(0xFF1D0042),
        tertiaryContainer = Color(0xFF33185C),
        onTertiaryContainer = Color(0xFFE9DDFF),

        background = Color(0xFF070B14),
        onBackground = Color(0xFFE6F4FF),
        surface = Color(0xFF070B14),
        onSurface = Color(0xFFE6F4FF),
        surfaceVariant = Color(0xFF17223B),
        onSurfaceVariant = Color(0xFF9BB3D4),

        surfaceContainerLowest = Color(0xFF04070E),
        surfaceContainerLow = Color(0xFF0D1426),
        surfaceContainer = Color(0xFF111B31),
        surfaceContainerHigh = Color(0xFF172440),
        surfaceContainerHighest = Color(0xFF1E2E50),

        outline = Color(0xFF355178),
        outlineVariant = Color(0xFF1F3252),
        error = Color(0xFFFF4D6D),
        onError = Color(0xFF2B000A),
        errorContainer = Color(0xFF5C0A1E),
        onErrorContainer = Color(0xFFFFCCD5),
        inverseSurface = Color(0xFFE6F4FF),
        inverseOnSurface = Color(0xFF0B1324)
    )

    private val MatrixDarkScheme = darkColorScheme(
        primary = Color(0xFF00FF66),
        onPrimary = Color(0xFF00240D),
        primaryContainer = Color(0xFF053B19),
        onPrimaryContainer = Color(0xFFB3FFCC),
        inversePrimary = Color(0xFF007A30),

        secondary = Color(0xFF2DD4BF),
        onSecondary = Color(0xFF00241F),
        secondaryContainer = Color(0xFF083A33),
        onSecondaryContainer = Color(0xFFA7F3E8),

        tertiary = Color(0xFF84CC16),
        onTertiary = Color(0xFF162400),
        tertiaryContainer = Color(0xFF2A4205),
        onTertiaryContainer = Color(0xFFDDF8A5),

        background = Color(0xFF040A06),
        onBackground = Color(0xFFE2FCE9),
        surface = Color(0xFF040A06),
        onSurface = Color(0xFFE2FCE9),
        surfaceVariant = Color(0xFF112618),
        onSurfaceVariant = Color(0xFF8BB89A),

        surfaceContainerLowest = Color(0xFF020603),
        surfaceContainerLow = Color(0xFF09140D),
        surfaceContainer = Color(0xFF0D1C12),
        surfaceContainerHigh = Color(0xFF13271A),
        surfaceContainerHighest = Color(0xFF193322),

        outline = Color(0xFF295939),
        outlineVariant = Color(0xFF183622),
        error = Color(0xFFFF5252),
        onError = Color(0xFF2B0000),
        errorContainer = Color(0xFF5A0D0D),
        onErrorContainer = Color(0xFFFFCDD2),
        inverseSurface = Color(0xFFE2FCE9),
        inverseOnSurface = Color(0xFF08140C)
    )

    private val SynthwaveDarkScheme = darkColorScheme(
        primary = Color(0xFFFF2E93),
        onPrimary = Color(0xFF2B0017),
        primaryContainer = Color(0xFF590D39),
        onPrimaryContainer = Color(0xFFFFC7E3),
        inversePrimary = Color(0xFFB30059),

        secondary = Color(0xFF3AF2FF),
        onSecondary = Color(0xFF002329),
        secondaryContainer = Color(0xFF083D47),
        onSecondaryContainer = Color(0xFFBDFBFF),

        tertiary = Color(0xFFFFB703),
        onTertiary = Color(0xFF2B1C00),
        tertiaryContainer = Color(0xFF523800),
        onTertiaryContainer = Color(0xFFFFE5A3),

        background = Color(0xFF120824),
        onBackground = Color(0xFFF6ECFF),
        surface = Color(0xFF120824),
        onSurface = Color(0xFFF6ECFF),
        surfaceVariant = Color(0xFF29174D),
        onSurfaceVariant = Color(0xFFC2AEDF),

        surfaceContainerLowest = Color(0xFF0B0417),
        surfaceContainerLow = Color(0xFF190C31),
        surfaceContainer = Color(0xFF21113F),
        surfaceContainerHigh = Color(0xFF2A174F),
        surfaceContainerHighest = Color(0xFF351E61),

        outline = Color(0xFF5E3C8C),
        outlineVariant = Color(0xFF3A225E),
        error = Color(0xFFFF5C77),
        onError = Color(0xFF2D000B),
        errorContainer = Color(0xFF5C0D20),
        onErrorContainer = Color(0xFFFFD0D8),
        inverseSurface = Color(0xFFF6ECFF),
        inverseOnSurface = Color(0xFF1B0D33)
    )

    private val ObsidianGoldDarkScheme = darkColorScheme(
        primary = Color(0xFFF5B942),
        onPrimary = Color(0xFF261A00),
        primaryContainer = Color(0xFF473308),
        onPrimaryContainer = Color(0xFFFFE7B3),
        inversePrimary = Color(0xFF996C0B),

        secondary = Color(0xFFE08E26),
        onSecondary = Color(0xFF241300),
        secondaryContainer = Color(0xFF422706),
        onSecondaryContainer = Color(0xFFFFDDB5),

        tertiary = Color(0xFFCBD5E1),
        onTertiary = Color(0xFF14181F),
        tertiaryContainer = Color(0xFF2C3340),
        onTertiaryContainer = Color(0xFFE2E8F0),

        background = Color(0xFF0A0A0D),
        onBackground = Color(0xFFF5F3ED),
        surface = Color(0xFF0A0A0D),
        onSurface = Color(0xFFF5F3ED),
        surfaceVariant = Color(0xFF22222B),
        onSurfaceVariant = Color(0xFFB5B0A3),

        surfaceContainerLowest = Color(0xFF050507),
        surfaceContainerLow = Color(0xFF121217),
        surfaceContainer = Color(0xFF17171E),
        surfaceContainerHigh = Color(0xFF1F1F29),
        surfaceContainerHighest = Color(0xFF282834),

        outline = Color(0xFF524B3B),
        outlineVariant = Color(0xFF2E2B25),
        error = Color(0xFFFF5A5F),
        onError = Color(0xFF290003),
        errorContainer = Color(0xFF570E14),
        onErrorContainer = Color(0xFFFFD1D3),
        inverseSurface = Color(0xFFF5F3ED),
        inverseOnSurface = Color(0xFF14141A)
    )

    private val CrimsonOpsDarkScheme = darkColorScheme(
        primary = Color(0xFFFF2A4B),
        onPrimary = Color(0xFF290007),
        primaryContainer = Color(0xFF570917),
        onPrimaryContainer = Color(0xFFFFC4CE),
        inversePrimary = Color(0xFFB3001E),

        secondary = Color(0xFFFF7A00),
        onSecondary = Color(0xFF291100),
        secondaryContainer = Color(0xFF4D2200),
        onSecondaryContainer = Color(0xFFFFD8B3),

        tertiary = Color(0xFF94A3B8),
        onTertiary = Color(0xFF111824),
        tertiaryContainer = Color(0xFF242D3B),
        onTertiaryContainer = Color(0xFFE2E8F0),

        background = Color(0xFF0D0709),
        onBackground = Color(0xFFFAEBEE),
        surface = Color(0xFF0D0709),
        onSurface = Color(0xFFFAEBEE),
        surfaceVariant = Color(0xFF29151B),
        onSurfaceVariant = Color(0xFFC9A3AC),

        surfaceContainerLowest = Color(0xFF070305),
        surfaceContainerLow = Color(0xFF150B0E),
        surfaceContainer = Color(0xFF1C0F13),
        surfaceContainerHigh = Color(0xFF26141A),
        surfaceContainerHighest = Color(0xFF311A22),

        outline = Color(0xFF663542),
        outlineVariant = Color(0xFF3B1E26),
        error = Color(0xFFFF6B6B),
        onError = Color(0xFF2B0000),
        errorContainer = Color(0xFF5E1111),
        onErrorContainer = Color(0xFFFFD4D4),
        inverseSurface = Color(0xFFFAEBEE),
        inverseOnSurface = Color(0xFF1A0D11)
    )

    private val ArcticFrostDarkScheme = darkColorScheme(
        primary = Color(0xFF38E8FF),
        onPrimary = Color(0xFF00232B),
        primaryContainer = Color(0xFF083E4F),
        onPrimaryContainer = Color(0xFFC2F7FF),
        inversePrimary = Color(0xFF006B82),

        secondary = Color(0xFF60A5FA),
        onSecondary = Color(0xFF031B36),
        secondaryContainer = Color(0xFF103159),
        onSecondaryContainer = Color(0xFFD4E8FF),

        tertiary = Color(0xFFA5B4FC),
        onTertiary = Color(0xFF111740),
        tertiaryContainer = Color(0xFF232B66),
        onTertiaryContainer = Color(0xFFE3E7FF),

        background = Color(0xFF07131E),
        onBackground = Color(0xFFEAF6FF),
        surface = Color(0xFF07131E),
        onSurface = Color(0xFFEAF6FF),
        surfaceVariant = Color(0xFF162C42),
        onSurfaceVariant = Color(0xFF9DBCD6),

        surfaceContainerLowest = Color(0xFF040B12),
        surfaceContainerLow = Color(0xFF0C1D2E),
        surfaceContainer = Color(0xFF11263B),
        surfaceContainerHigh = Color(0xFF17314A),
        surfaceContainerHighest = Color(0xFF1E3C59),

        outline = Color(0xFF365E82),
        outlineVariant = Color(0xFF1E3A54),
        error = Color(0xFFFF5E73),
        onError = Color(0xFF2B0008),
        errorContainer = Color(0xFF5C0D1B),
        onErrorContainer = Color(0xFFFFD1D8),
        inverseSurface = Color(0xFFEAF6FF),
        inverseOnSurface = Color(0xFF0B1C2C)
    )

    private val ArcticFrostLightScheme = lightColorScheme(
        primary = Color(0xFF0284C7),
        onPrimary = Color.White,
        primaryContainer = Color(0xFFD6F1FF),
        onPrimaryContainer = Color(0xFF002438),
        inversePrimary = Color(0xFF38BDF8),

        secondary = Color(0xFF2563EB),
        onSecondary = Color.White,
        secondaryContainer = Color(0xFFDBEAFE),
        onSecondaryContainer = Color(0xFF0B2252),

        tertiary = Color(0xFF0891B2),
        onTertiary = Color.White,
        tertiaryContainer = Color(0xFFCFFAFE),
        onTertiaryContainer = Color(0xFF042F3B),

        background = Color(0xFFF0F7FC),
        onBackground = Color(0xFF0C1A26),
        surface = Color(0xFFF0F7FC),
        onSurface = Color(0xFF0C1A26),
        surfaceVariant = Color(0xFFDCEBF5),
        onSurfaceVariant = Color(0xFF3B556B),

        surfaceContainerLowest = Color.White,
        surfaceContainerLow = Color(0xFFE8F3FA),
        surfaceContainer = Color(0xFFE0EEF7),
        surfaceContainerHigh = Color(0xFFD5E7F3),
        surfaceContainerHighest = Color(0xFFC9DFEE),

        outline = Color(0xFF6B8BA4),
        outlineVariant = Color(0xFFBBD3E3),
        error = Color(0xFFDC2626),
        onError = Color.White,
        errorContainer = Color(0xFFFEE2E2),
        onErrorContainer = Color(0xFF450A0A),
        inverseSurface = Color(0xFF122333),
        inverseOnSurface = Color(0xFFECF6FC)
    )
}
