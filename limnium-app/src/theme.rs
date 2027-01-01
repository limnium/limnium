//! Design tokens from docs/design/app-ux.md §5 — refined dark lake
//! system plus the light parity set (#156).
//!
//! Colours are resolved dynamically from the active appearance: the
//! user's Settings → Appearance preference (`System`, `Dark`, `Light`)
//! combined with the OS window appearance reported by GPUI. Render code
//! reads tokens through the accessor functions (`bg()`, `fg()`, …) so a
//! palette switch takes effect on the next frame.

use std::sync::atomic::{AtomicBool, Ordering};

use gpui::{linear_color_stop, linear_gradient, Background, Hsla, Rgba, WindowAppearance};
use serde::{Deserialize, Serialize};

/// Const-constructible color from 0xRRGGBB (`rgb()` is not const).
const fn c(hex: u32) -> Rgba {
    Rgba {
        r: ((hex >> 16) & 0xFF) as f32 / 255.0,
        g: ((hex >> 8) & 0xFF) as f32 / 255.0,
        b: (hex & 0xFF) as f32 / 255.0,
        a: 1.0,
    }
}

/// Const-constructible color from 0xRRGGBBAA.
const fn ca(hex: u32) -> Rgba {
    Rgba {
        r: ((hex >> 24) & 0xFF) as f32 / 255.0,
        g: ((hex >> 16) & 0xFF) as f32 / 255.0,
        b: ((hex >> 8) & 0xFF) as f32 / 255.0,
        a: (hex & 0xFF) as f32 / 255.0,
    }
}

/// Same hue at reduced alpha (`Hsla::opacity` works at runtime only).
pub fn dim(color: Rgba, factor: f32) -> Rgba {
    Rgba::from(Hsla::from(color).opacity(factor))
}

/// One complete colour palette for an appearance (docs/design/app-ux.md
/// §5: dark primary plus light parity).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Palette {
    // --- surfaces ---------------------------------------------------
    pub bg: Rgba,
    pub bg_top: Rgba,
    pub bg_bottom: Rgba,
    pub sidebar: Rgba,
    pub card: Rgba,
    pub card_top: Rgba,
    pub card_bottom: Rgba,
    pub card_hi: Rgba,
    pub muted: Rgba,
    pub muted_hi: Rgba,
    /// Modal scrim behind the command palette and restore sheet.
    pub scrim: Rgba,
    // --- text -------------------------------------------------------
    pub fg: Rgba,
    pub fg_soft: Rgba,
    pub fg_muted: Rgba,
    /// Caption text — audited by `text_tokens_meet_wcag_aa_contrast`.
    pub fg_faint: Rgba,
    // --- lines & state ----------------------------------------------
    pub border: Rgba,
    pub border_hi: Rgba,
    pub accent: Rgba,
    pub accent_2: Rgba,
    pub ok: Rgba,
    pub warn: Rgba,
    pub danger: Rgba,
    pub exact: Rgba,
    pub similar: Rgba,
    // --- sunburst ---------------------------------------------------
    /// Sunburst category palette (color-blind-checked, spec §5).
    pub palette: [Rgba; 7],
    /// Files / neutral grey.
    pub file_grey: Rgba,
    // --- gradients --------------------------------------------------
    /// Hero wash gradient endpoints.
    pub hero_top: Rgba,
    pub hero_bottom: Rgba,
}

impl Palette {
    /// Refined dark lake system — the original dark set, unchanged.
    pub const DARK: Self = Self {
        bg: c(0x08_0F_1E),
        bg_top: c(0x0B_14_27),
        bg_bottom: c(0x07_0D_1A),
        sidebar: c(0x0B_13_24),
        card: c(0x11_1B_30),
        card_top: c(0x15_21_3A),
        card_bottom: c(0x0F_19_2D),
        card_hi: c(0x18_26_43),
        muted: c(0x19_25_3E),
        muted_hi: c(0x22_32_50),
        scrim: ca(0x04_08_12_E6),
        fg: c(0xF4_F7_FB),
        fg_soft: c(0xC5_D0_E1),
        fg_muted: c(0x8A_9B_B6),
        // Raised from `#5E708D` to meet WCAG AA (>= 4.5:1) on every
        // dark surface token (including `MUTED`).
        fg_faint: c(0x82_94_B0),
        border: c(0x1E_2C_47),
        border_hi: c(0x2C_3F_62),
        accent: c(0x22_D3_EE),
        accent_2: c(0x3B_82_F6),
        ok: c(0x34_D3_99),
        warn: c(0xFB_BF_24),
        danger: c(0xF8_71_71),
        exact: c(0x34_D3_99),
        similar: c(0xFB_BF_24),
        palette: [
            c(0x2D_D4_BF),
            c(0x60_A5_FA),
            c(0xA7_8B_FA),
            c(0xF4_72_B6),
            c(0xFB_BF_24),
            c(0xA3_E6_35),
            c(0xFB_92_3C),
        ],
        file_grey: c(0x8D_9C_B4),
        // Top hero-wash stop darkened from `#12334A` so `fg_faint`
        // clears WCAG AA (>= 4.5:1) on the hero background too.
        hero_top: c(0x0F_2E_42),
        hero_bottom: c(0x0D_1B32),
    };

    /// Light parity palette from docs/design/app-ux.md §5. The design
    /// doc's light column falls below WCAG AA (>= 4.5:1) on the `muted`
    /// surface (#E2E8F0) for accent/ok/warn/danger/similar/exact, so
    /// those state colours are darkened to the nearest AA-safe shade;
    /// every token is audited by `text_tokens_meet_wcag_aa_contrast`.
    pub const LIGHT: Self = Self {
        bg: c(0xF8_FA_FC),
        bg_top: c(0xFF_FF_FF),
        bg_bottom: c(0xF1_F5_F9),
        sidebar: c(0xF1_F5_F9),
        card: c(0xFF_FF_FF),
        card_top: c(0xFF_FF_FF),
        card_bottom: c(0xF8_FA_FC),
        card_hi: c(0xF1_F5_F9),
        muted: c(0xE2_E8_F0),
        muted_hi: c(0xCB_D5_E1),
        scrim: ca(0x0F_17_2A_59),
        fg: c(0x0F_17_2A),
        fg_soft: c(0x33_41_55),
        fg_muted: c(0x47_55_69),
        fg_faint: c(0x52_60_75),
        border: c(0xCB_D5_E1),
        border_hi: c(0x94_A3_B8),
        // AA-safe darkening of the design light accent #0891B2.
        accent: c(0x0C_6A_85),
        accent_2: c(0x1D_4E_D8),
        ok: c(0x16_65_34),
        warn: c(0x92_40_0E),
        danger: c(0xB9_1C_1C),
        exact: c(0x16_65_34),
        similar: c(0x92_40_0E),
        // Deeper sunburst category palette (same hue order) for light
        // surfaces.
        palette: [
            c(0x0D_94_88),
            c(0x25_63_EB),
            c(0x7C_3A_ED),
            c(0xDB_27_77),
            c(0xD9_77_06),
            c(0x65_A3_0D),
            c(0xEA_58_0C),
        ],
        file_grey: c(0x94_A3_B8),
        hero_top: c(0xE0_F2_FE),
        hero_bottom: c(0xF0_F9_FF),
    };
}

/// Minimum hit-target height/width for interactive controls (spec §6:
/// 28 pt on macOS).
pub const MIN_HIT: f32 = 28.0;

/// Type scale from docs/design/app-ux.md §5 (system UI font, tabular
/// figures on numbers). Kept as tokens so the design pass stays on one
/// rhythm instead of ad-hoc sizes per screen.
pub const TEXT_MICRO: f32 = 10.5;
pub const TEXT_CAPTION: f32 = 11.0;
pub const TEXT_BODY: f32 = 13.0;
pub const TEXT_SECTION: f32 = 15.0;
pub const TEXT_TITLE: f32 = 26.0;
pub const TEXT_HERO: f32 = 42.0;

/// Spacing scale on the 4-pt grid.
pub const SPACE_1: f32 = 4.0;
pub const SPACE_2: f32 = 8.0;
pub const SPACE_3: f32 = 12.0;
pub const SPACE_4: f32 = 16.0;
pub const SPACE_5: f32 = 24.0;

/// Corner radii (controls / cards / sheets).
pub const RADIUS_CONTROL: f32 = 6.0;
pub const RADIUS_CARD: f32 = 12.0;
pub const RADIUS_SHEET: f32 = 16.0;

/// User appearance preference (Settings → Appearance, #156).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppearancePref {
    /// Follow the OS window appearance (the default).
    #[default]
    System,
    /// Always render the dark palette.
    Dark,
    /// Always render the light palette.
    Light,
}

impl AppearancePref {
    /// Every preference in Settings selector order.
    pub const ALL: [Self; 3] = [Self::System, Self::Dark, Self::Light];

    /// Stable key for widget ids and persisted values.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    /// Label shown in Settings → Appearance.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::System => "System",
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }

    /// Resolve this preference against the OS window appearance.
    #[must_use]
    pub fn resolve(self, os: WindowAppearance) -> Appearance {
        match self {
            Self::System => Appearance::from_window(os),
            Self::Dark => Appearance::Dark,
            Self::Light => Appearance::Light,
        }
    }
}

/// Effective appearance after combining the preference and the OS window
/// appearance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Appearance {
    Dark,
    Light,
}

impl Appearance {
    /// Map GPUI's OS window appearance to a palette choice.
    #[must_use]
    pub const fn from_window(appearance: WindowAppearance) -> Self {
        match appearance {
            WindowAppearance::Dark | WindowAppearance::VibrantDark => Self::Dark,
            WindowAppearance::Light | WindowAppearance::VibrantLight => Self::Light,
        }
    }

    /// The palette for this appearance.
    #[must_use]
    pub fn palette(self) -> &'static Palette {
        match self {
            Self::Dark => &Palette::DARK,
            Self::Light => &Palette::LIGHT,
        }
    }
}

/// `true` when the light palette is active.
static LIGHT_ACTIVE: AtomicBool = AtomicBool::new(false);

/// The palette currently used for rendering.
#[must_use]
pub fn active() -> &'static Palette {
    if LIGHT_ACTIVE.load(Ordering::Relaxed) {
        &Palette::LIGHT
    } else {
        &Palette::DARK
    }
}

/// Select the palette used by subsequent renders.
pub fn set_active(appearance: Appearance) {
    LIGHT_ACTIVE.store(appearance == Appearance::Light, Ordering::Relaxed);
}

/// Resolve `pref` against the OS window appearance, activate the
/// resulting palette, and return it.
pub fn apply(pref: AppearancePref, os: WindowAppearance) -> Appearance {
    let appearance = pref.resolve(os);
    set_active(appearance);
    appearance
}

macro_rules! token_accessors {
    ($($name:ident),* $(,)?) => {
        $(
            /// Active palette token.
            #[must_use]
            pub fn $name() -> Rgba {
                active().$name
            }
        )*
    };
}

token_accessors!(
    bg,
    bg_top,
    bg_bottom,
    sidebar,
    card,
    card_top,
    card_bottom,
    card_hi,
    muted,
    muted_hi,
    scrim,
    fg,
    fg_soft,
    fg_muted,
    fg_faint,
    border,
    border_hi,
    accent,
    accent_2,
    ok,
    warn,
    danger,
    exact,
    similar,
    file_grey,
    hero_top,
    hero_bottom,
);

/// Sunburst category color for the given top-level slot.
#[must_use]
pub fn palette(i: usize) -> Rgba {
    let palette = active();
    palette.palette[i % palette.palette.len()]
}

// --- gradients ------------------------------------------------------

/// Main window backdrop: subtle top-lit gradient.
#[must_use]
pub fn backdrop() -> Background {
    let palette = active();
    linear_gradient(
        165.0,
        linear_color_stop(palette.bg_top, 0.0),
        linear_color_stop(palette.bg_bottom, 1.0),
    )
}

/// Panel surface: gentle top-down light falloff.
#[must_use]
pub fn card_bg() -> Background {
    let palette = active();
    linear_gradient(
        180.0,
        linear_color_stop(palette.card_top, 0.0),
        linear_color_stop(palette.card_bottom, 1.0),
    )
}

/// Primary action: lake-cyan → azure sweep.
#[must_use]
pub fn accent_gradient() -> Background {
    let palette = active();
    linear_gradient(
        100.0,
        linear_color_stop(palette.accent, 0.0),
        linear_color_stop(palette.accent_2, 1.0),
    )
}

/// Hero wash: lake light.
#[must_use]
pub fn hero_bg() -> Background {
    let palette = active();
    linear_gradient(
        125.0,
        linear_color_stop(palette.hero_top, 0.0),
        linear_color_stop(palette.hero_bottom, 1.0),
    )
}

/// Soft status tint background for pills and banners.
#[must_use]
pub fn tint(color: Rgba, alpha: f32) -> Rgba {
    dim(color, alpha)
}

// --- contrast audit -------------------------------------------------

/// WCAG 2.x relative luminance of an sRGB colour (0.0 black … 1.0 white).
#[must_use]
pub fn relative_luminance(color: Rgba) -> f64 {
    fn channel(v: f32) -> f64 {
        let v = f64::from(v.clamp(0.0, 1.0));
        if v <= 0.040_45 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    }
    0.2126_f64.mul_add(
        channel(color.r),
        0.7152_f64.mul_add(channel(color.g), 0.0722_f64 * channel(color.b)),
    )
}

/// WCAG 2.x contrast ratio between two opaque colours (1.0 … 21.0).
#[must_use]
pub fn contrast_ratio(a: Rgba, b: Rgba) -> f64 {
    let first = relative_luminance(a);
    let second = relative_luminance(b);
    let high = first.max(second);
    let low = first.min(second);
    (high + 0.05) / (low + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_aa(foreground: Rgba, background: Rgba, label: &str) {
        let ratio = contrast_ratio(foreground, background);
        assert!(
            ratio >= 4.5,
            "{label}: contrast {ratio:.2}:1 is below the 4.5:1 AA floor"
        );
    }

    fn assert_palette_aa(name: &str, palette: &Palette) {
        let surfaces = [
            ("bg", palette.bg),
            ("sidebar", palette.sidebar),
            ("card", palette.card),
            ("card-top", palette.card_top),
            ("card-bottom", palette.card_bottom),
            ("muted", palette.muted),
        ];
        for (surface, background) in surfaces {
            for (token, foreground) in [
                ("fg", palette.fg),
                ("fg-soft", palette.fg_soft),
                ("fg-muted", palette.fg_muted),
                ("fg-faint", palette.fg_faint),
                ("accent", palette.accent),
                ("ok", palette.ok),
                ("warn", palette.warn),
                ("danger", palette.danger),
                ("similar", palette.similar),
                ("exact", palette.exact),
            ] {
                assert_aa(
                    foreground,
                    background,
                    &format!("{name}: {token} on {surface}"),
                );
            }
        }
        // Primary button text (BG) over both gradient stops.
        assert_aa(
            palette.bg,
            palette.accent,
            &format!("{name}: primary button text on accent"),
        );
        assert_aa(
            palette.bg,
            palette.accent_2,
            &format!("{name}: primary button text on accent-2"),
        );
        // Secondary button text on MUTED_HI (hover) and MUTED.
        assert_aa(
            palette.fg,
            palette.muted_hi,
            &format!("{name}: fg on muted-hi"),
        );
        assert_aa(
            palette.fg_soft,
            palette.muted,
            &format!("{name}: fg-soft on muted"),
        );
        assert_aa(
            palette.fg_muted,
            palette.muted_hi,
            &format!("{name}: fg-muted on muted-hi"),
        );
        // The backdrop gradient endpoints and hero wash are also text
        // backgrounds; they must keep AA contrast for the primary tokens.
        for (surface, background) in [
            ("bg-top", palette.bg_top),
            ("bg-bottom", palette.bg_bottom),
            ("hero-top", palette.hero_top),
            ("hero-bottom", palette.hero_bottom),
            ("card-hi", palette.card_hi),
        ] {
            for (token, foreground) in [
                ("fg", palette.fg),
                ("fg-soft", palette.fg_soft),
                ("fg-muted", palette.fg_muted),
                ("fg-faint", palette.fg_faint),
                ("accent", palette.accent),
            ] {
                assert_aa(
                    foreground,
                    background,
                    &format!("{name}: {token} on {surface}"),
                );
            }
        }
    }

    #[test]
    fn text_tokens_meet_wcag_aa_contrast() {
        assert_palette_aa("dark", &Palette::DARK);
        assert_palette_aa("light", &Palette::LIGHT);
    }

    #[test]
    fn contrast_ratio_bounds_and_symmetry() {
        let black = c(0x00_00_00);
        let white = c(0xFF_FF_FF);
        assert!((contrast_ratio(white, black) - 21.0).abs() < 0.01);
        assert!((contrast_ratio(black, white) - 21.0).abs() < 0.01);
        assert!((contrast_ratio(Palette::DARK.fg, Palette::DARK.fg) - 1.0).abs() < 0.001);
    }

    #[test]
    fn appearance_resolution_follows_preference_and_os() {
        assert_eq!(AppearancePref::default(), AppearancePref::System);
        assert_eq!(
            AppearancePref::ALL.map(AppearancePref::key),
            ["system", "dark", "light"]
        );
        // System follows the OS window appearance, including vibrant
        // variants on macOS.
        assert_eq!(
            AppearancePref::System.resolve(WindowAppearance::Dark),
            Appearance::Dark
        );
        assert_eq!(
            AppearancePref::System.resolve(WindowAppearance::VibrantDark),
            Appearance::Dark
        );
        assert_eq!(
            AppearancePref::System.resolve(WindowAppearance::Light),
            Appearance::Light
        );
        assert_eq!(
            AppearancePref::System.resolve(WindowAppearance::VibrantLight),
            Appearance::Light
        );
        // Explicit preferences override the OS appearance.
        assert_eq!(
            AppearancePref::Dark.resolve(WindowAppearance::Light),
            Appearance::Dark
        );
        assert_eq!(
            AppearancePref::Light.resolve(WindowAppearance::VibrantDark),
            Appearance::Light
        );
    }

    #[test]
    fn appearance_pref_persists_as_lowercase_json() {
        assert_eq!(
            serde_json::to_string(&AppearancePref::System).expect("serialize"),
            "\"system\""
        );
        assert_eq!(
            serde_json::from_str::<AppearancePref>("\"dark\"").expect("deserialize"),
            AppearancePref::Dark
        );
        assert_eq!(
            serde_json::from_str::<AppearancePref>("\"light\"").expect("deserialize"),
            AppearancePref::Light
        );
    }

    #[test]
    fn apply_switches_the_active_palette() {
        let resolved = apply(AppearancePref::Light, WindowAppearance::Dark);
        assert_eq!(resolved, Appearance::Light);
        assert_eq!(active(), &Palette::LIGHT);
        assert_eq!(bg(), Palette::LIGHT.bg);
        assert_eq!(accent(), Palette::LIGHT.accent);

        let resolved = apply(AppearancePref::System, WindowAppearance::Dark);
        assert_eq!(resolved, Appearance::Dark);
        assert_eq!(active(), &Palette::DARK);
        assert_eq!(bg(), Palette::DARK.bg);
        assert_eq!(accent(), Palette::DARK.accent);
    }
}
