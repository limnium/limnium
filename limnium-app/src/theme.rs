//! Design tokens from docs/design/app-ux.md §5.

use gpui::{Hsla, Rgba};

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

pub const BG: Rgba = c(0x0F_17_2A);
pub const CARD: Rgba = c(0x1B_23_36);
pub const MUTED: Rgba = c(0x27_2F_42);
pub const FG: Rgba = c(0xF8_FA_FC);
pub const FG_MUTED: Rgba = c(0x94_A3_B8);
pub const BORDER: Rgba = c(0x47_55_69);
pub const ACCENT: Rgba = c(0x22_D3_EE);
pub const OK: Rgba = c(0x22_C5_5E);
pub const WARN: Rgba = c(0xF5_9E_0B);
pub const DANGER: Rgba = c(0xEF_44_44);
pub const EXACT: Rgba = c(0x22_C5_5E);
pub const SIMILAR: Rgba = c(0xF5_9E_0B);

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
pub const FILE_GREY: Rgba = c(0x94_A3_B8);
