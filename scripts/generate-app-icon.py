#!/usr/bin/env python3
"""Generate the Limnium app icon (AppIcon.icns) from the lake mark.

Reuses the GPUI brand tile from limnium-app/src/widgets.rs (`logo`) and
limnium-app/src/theme.rs: lake-cyan -> azure accent gradient, three dark
ink ripple arcs, rounded macOS tile. No network access; requires Pillow
and (on macOS) `iconutil` with a pure-Python ICNS fallback.

Usage (from the repo root):

    python3 scripts/generate-app-icon.py
    python3 scripts/generate-app-icon.py --output path/to/AppIcon.icns
    python3 scripts/generate-app-icon.py --iconset /tmp/AppIcon.iconset

The generated `packaging/macos/AppIcon.icns` is committed so packaging
never needs Pillow at build time.
"""

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile

try:
    from PIL import Image, ImageDraw
except ImportError:  # pragma: no cover - environment guard
    sys.stderr.write(
        "error: Pillow is required to regenerate the icon "
        "(python3 -m pip install --user Pillow)\n"
    )
    sys.exit(1)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUTPUT = os.path.join(REPO_ROOT, "packaging", "macos", "AppIcon.icns")

# Brand colors from limnium-app/src/theme.rs.
ACCENT = (34, 211, 238, 255)    # #22D3EE lake cyan
ACCENT_2 = (59, 130, 246, 255)  # #3B82F6 azure
INK = (8, 15, 30, 255)          # #080F1E deepest ink (BG)

# MacOS app-icon grid: 824/1024 tile centered in a 1024 canvas.
TILE_INSET_RATIO = 100.0 / 1024.0
TILE_RADIUS_RATIO = 0.2237

# Ripple geometry in the 16-unit logo widget space (widgets.rs `logo`).
RIPPLES = [
    (5.1, 0.95),
    (3.4, 0.75),
    (1.7, 0.55),
]
RIPPLE_STROKE = 1.55
RIPPLE_CENTER_Y = 9.6

ICONSET_SLOTS = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]


def blend(a, b, t):
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(4))


def rounded_rect_mask(size, inset, radius):
    mask = Image.new("L", size, 0)
    draw = ImageDraw.Draw(mask)
    draw.rounded_rectangle(
        [inset, inset, size[0] - inset - 1, size[1] - inset - 1],
        radius=radius,
        fill=255,
    )
    return mask


def gradient_tile(width, height):
    """Lake-cyan -> azure horizontal gradient (the app accent sweep)."""
    row = Image.new("RGBA", (width, 1))
    pixels = row.load()
    last = max(1, width - 1)
    for x in range(width):
        pixels[x, 0] = blend(ACCENT, ACCENT_2, x / last)
    return row.resize((width, height), Image.BILINEAR)


def draw_ripples(size, inset, tile_size):
    """Three concentric ripple arcs from the brand tile, in ink."""
    layer = Image.new("RGBA", size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    scale = tile_size / 16.0
    cx = inset + tile_size / 2.0
    cy = inset + RIPPLE_CENTER_Y * scale
    stroke = max(2, round(RIPPLE_STROKE * scale))
    for radius_units, alpha in RIPPLES:
        radius = radius_units * scale
        fill = (INK[0], INK[1], INK[2], round(255 * alpha))
        box = [cx - radius, cy - radius, cx + radius, cy + radius]
        draw.arc(box, start=180, end=360, fill=fill, width=stroke)
        # Rounded arc caps at the waterline endpoints.
        cap = stroke / 2.0
        for end_x in (cx - radius, cx + radius):
            draw.ellipse(
                [end_x - cap, cy - cap, end_x + cap, cy + cap],
                fill=fill,
            )
    return layer


def render_icon(pixels):
    supersample = 4 if pixels <= 256 else 2
    size = (pixels * supersample, pixels * supersample)

    inset = round(size[0] * TILE_INSET_RATIO)
    tile_size = size[0] - 2 * inset
    radius = round(tile_size * TILE_RADIUS_RATIO)
    mask = rounded_rect_mask(size, inset, radius)

    layer = Image.new("RGBA", size, (0, 0, 0, 0))
    layer.paste(gradient_tile(size[0], size[1]), (0, 0))
    layer.alpha_composite(draw_ripples(size, inset, tile_size))

    canvas = Image.new("RGBA", size, (0, 0, 0, 0))
    empty = Image.new("RGBA", size, (0, 0, 0, 0))
    canvas.alpha_composite(Image.composite(layer, empty, mask))

    # Subtle inner hairline for definition against light and dark docks.
    hairline = Image.new("RGBA", size, (0, 0, 0, 0))
    ImageDraw.Draw(hairline).rounded_rectangle(
        [
            inset + supersample // 2,
            inset + supersample // 2,
            size[0] - inset - supersample // 2 - 1,
            size[1] - inset - supersample // 2 - 1,
        ],
        radius=radius,
        outline=(255, 255, 255, 48),
        width=supersample,
    )
    canvas.alpha_composite(hairline)

    return canvas.resize((pixels, pixels), Image.LANCZOS)


def write_icns_manual(icons, output):
    """Fallback ICNS writer: PNG-backed modern icon types, no iconutil."""
    entries = []
    # (type, pixels) — PNG-backed types understood by macOS 10.7+.
    types = [
        (b"icp4", 16),
        (b"icp5", 32),
        (b"icp6", 64),
        (b"ic07", 128),
        (b"ic08", 256),
        (b"ic09", 512),
        (b"ic10", 1024),
    ]
    for type_code, pixels in types:
        png_path = os.path.join(output + ".tmp", "%d.png" % pixels)
        icons[pixels].save(png_path, format="PNG")
        with open(png_path, "rb") as fh:
            data = fh.read()
        entries.append(type_code + struct.pack(">I", len(data) + 8) + data)
    total = 8 + sum(len(entry) for entry in entries)
    with open(output, "wb") as fh:
        fh.write(b"icns" + struct.pack(">I", total))
        for entry in entries:
            fh.write(entry)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="Output .icns path")
    parser.add_argument(
        "--iconset",
        default=None,
        help="Optional directory to leave a standard PNG .iconset in",
    )
    args = parser.parse_args()

    output = os.path.abspath(args.output)
    os.makedirs(os.path.dirname(output), exist_ok=True)

    # Render each distinct pixel size once.
    cache = {}
    for _, pixels in ICONSET_SLOTS:
        if pixels not in cache:
            cache[pixels] = render_icon(pixels)

    workdir = tempfile.mkdtemp(prefix="limnium-icon-")
    try:
        iconset = args.iconset or os.path.join(workdir, "AppIcon.iconset")
        os.makedirs(iconset, exist_ok=True)
        for filename, pixels in ICONSET_SLOTS:
            cache[pixels].save(os.path.join(iconset, filename), format="PNG")
        with open(os.path.join(iconset, "Contents.json"), "w") as fh:
            # iconutil ignores Contents.json; keep it for Xcode-style tools.
            fh.write(
                '{"images": [], "info": {"author": "limnium", "version": 1}}\n'
            )

        iconutil = shutil.which("iconutil")
        if iconutil:
            result = subprocess.run(
                [iconutil, "-c", "icns", iconset, "-o", output],
                check=False,
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                sys.stderr.write(result.stderr)
                raise SystemExit("iconutil failed")
            method = "iconutil"
        else:
            os.makedirs(output + ".tmp", exist_ok=True)
            write_icns_manual(cache, output)
            method = "built-in ICNS writer"
        print("wrote %s (%s)" % (output, method))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
        shutil.rmtree(output + ".tmp", ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
