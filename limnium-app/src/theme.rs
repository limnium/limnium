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
pub const FG_FAINT: Rgba = c(0x5E_70_8D);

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
