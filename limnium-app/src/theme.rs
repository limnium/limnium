//! Design tokens from docs/design/app-ux.md §5 — refined dark lake
//! system: layered ink surfaces, hairline borders, one lake accent.

use gpui::{linear_color_stop, linear_gradient, Background, Hsla, Rgba};

/// Const-constructible color from 0xRRGGBB (`rgb()` is not const).
const fn c(hex: u32) -> Rgba {
    Rgba {
        r: ((hex >> 16) & 0xFF) as f32 / 255.0,
        g: ((hex >> 8) & 0xFF) as f32 / 255.0,
        b: (hex & 0xFF) as f32 / 255.0,
        a: 1.0,
    }
}

/// Same hue at reduced alpha (`Hsla::opacity` works at runtime only).
pub fn dim(color: Rgba, factor: f32) -> Rgba {
    Rgba::from(Hsla::from(color).opacity(factor))
}

// --- surfaces -------------------------------------------------------
pub const BG: Rgba = c(0x08_0F_1E);
pub const BG_TOP: Rgba = c(0x0B_14_27);
pub const BG_BOTTOM: Rgba = c(0x07_0D_1A);
pub const SIDEBAR: Rgba = c(0x0B_13_24);
pub const CARD: Rgba = c(0x11_1B_30);
pub const CARD_TOP: Rgba = c(0x15_21_3A);
pub const CARD_BOTTOM: Rgba = c(0x0F_19_2D);
pub const CARD_HI: Rgba = c(0x18_26_43);
pub const MUTED: Rgba = c(0x19_25_3E);
pub const MUTED_HI: Rgba = c(0x22_32_50);

// --- text -----------------------------------------------------------
pub const FG: Rgba = c(0xF4_F7_FB);
pub const FG_SOFT: Rgba = c(0xC5_D0_E1);
pub const FG_MUTED: Rgba = c(0x8A_9B_B6);
/// Caption text — raised from `#5E708D` to meet WCAG AA (>= 4.5:1) on
/// every dark surface token (including `MUTED`); audited by the
/// `text_tokens_meet_wcag_aa_contrast` test below.
pub const FG_FAINT: Rgba = c(0x82_94_B0);

/// Minimum hit-target height/width for interactive controls (spec §6:
/// 28 pt on macOS).
pub const MIN_HIT: f32 = 28.0;

// --- lines & state --------------------------------------------------
pub const BORDER: Rgba = c(0x1E_2C_47);
pub const BORDER_HI: Rgba = c(0x2C_3F_62);
pub const ACCENT: Rgba = c(0x22_D3_EE);
pub const ACCENT_2: Rgba = c(0x3B_82_F6);
pub const OK: Rgba = c(0x34_D3_99);
pub const WARN: Rgba = c(0xFB_BF_24);
pub const DANGER: Rgba = c(0xF8_71_71);
pub const EXACT: Rgba = c(0x34_D3_99);
pub const SIMILAR: Rgba = c(0xFB_BF_24);

/// Sunburst category palette (color-blind-checked, spec §5).
pub const PALETTE: [Rgba; 7] = [
    c(0x2D_D4_BF),
    c(0x60_A5_FA),
    c(0xA7_8B_FA),
    c(0xF4_72_B6),
    c(0xFB_BF_24),
    c(0xA3_E6_35),
    c(0xFB_92_3C),
];

pub fn palette(i: usize) -> Rgba {
    PALETTE[i % PALETTE.len()]
}

/// Files / neutral grey.
pub const FILE_GREY: Rgba = c(0x8D_9C_B4);

// --- gradients ------------------------------------------------------
/// Main window backdrop: subtle top-lit ink gradient.
#[must_use]
pub fn backdrop() -> Background {
    linear_gradient(
        165.0,
        linear_color_stop(BG_TOP, 0.0),
        linear_color_stop(BG_BOTTOM, 1.0),
    )
}

/// Panel surface: gentle top-down light falloff.
#[must_use]
pub fn card_bg() -> Background {
    linear_gradient(
        180.0,
        linear_color_stop(CARD_TOP, 0.0),
        linear_color_stop(CARD_BOTTOM, 1.0),
    )
}

/// Primary action: lake-cyan → azure sweep.
#[must_use]
pub fn accent_gradient() -> Background {
    linear_gradient(
        100.0,
        linear_color_stop(ACCENT, 0.0),
        linear_color_stop(ACCENT_2, 1.0),
    )
}

/// Hero wash: deep teal-navy lake light.
#[must_use]
pub fn hero_bg() -> Background {
    linear_gradient(
        125.0,
        linear_color_stop(c(0x12_33_4A), 0.0),
        linear_color_stop(c(0x0D_1B32), 1.0),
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

    #[test]
    fn text_tokens_meet_wcag_aa_contrast() {
        let surfaces = [
            ("bg", BG),
            ("sidebar", SIDEBAR),
            ("card", CARD),
            ("card-top", CARD_TOP),
            ("card-bottom", CARD_BOTTOM),
            ("muted", MUTED),
        ];
        for (surface, background) in surfaces {
            for (token, foreground) in [
                ("fg", FG),
                ("fg-soft", FG_SOFT),
                ("fg-muted", FG_MUTED),
                ("fg-faint", FG_FAINT),
                ("accent", ACCENT),
                ("ok", OK),
                ("warn", WARN),
                ("danger", DANGER),
                ("similar", SIMILAR),
                ("exact", EXACT),
            ] {
                assert_aa(foreground, background, &format!("{token} on {surface}"));
            }
        }
        // Primary button text (BG) over both gradient stops.
        assert_aa(BG, ACCENT, "primary button text on accent");
        assert_aa(BG, ACCENT_2, "primary button text on accent-2");
        // Secondary button text on MUTED_HI (hover) and MUTED.
        assert_aa(FG, MUTED_HI, "fg on muted-hi");
        assert_aa(FG_SOFT, MUTED, "fg-soft on muted");
        assert_aa(FG_MUTED, MUTED_HI, "fg-muted on muted-hi");
    }

    #[test]
    fn contrast_ratio_bounds_and_symmetry() {
        let black = c(0x00_00_00);
        let white = c(0xFF_FF_FF);
        assert!((contrast_ratio(white, black) - 21.0).abs() < 0.01);
        assert!((contrast_ratio(black, white) - 21.0).abs() < 0.01);
        assert!((contrast_ratio(FG, FG) - 1.0).abs() < 0.001);
    }
}
