#!/usr/bin/env python3
"""Regenerate every icon variant Tauri needs from a single source.

Default source is `source.svg` in this directory. If a `source.png` exists
alongside it, that raster wins — drop your own square PNG there and re-run
this script to ship pixel-exact art without touching the SVG.

When the SVG is just a wrapper around a base64-encoded PNG (which happens
all the time when an artist exports from Figma / Affinity through "save as
SVG" without expanding strokes), we extract that embedded raster and use
it as the highest-fidelity source. cairosvg can rasterise the SVG at any
target size, but for embedded-bitmap SVGs that just upscales the inner
PNG twice — once to the SVG canvas and once during cairo's render — and
small ICO sizes come out muddy / desaturated as a result. Going straight
from the embedded raster avoids the double-resize.

Outputs (all in the icons/ directory next to this script):
    icon.png           – 1024×1024 master
    32x32.png          – small variant Tauri bundle.icon[] picks up
    128x128.png        – medium variant
    128x128@2x.png     – 256×256 "retina" variant macOS expects
    icon.ico           – multi-size Windows icon (16, 32, 48, 64, 128, 256),
                         each entry rendered DIRECTLY from the source at
                         that exact size (avoids a master-resize chain that
                         was producing washed-out small icons).
    icon.icns          – macOS bundle (optional; only written if Pillow has support)

Run:
    python3 bin/desktop-app/icons/build_icons.py
"""
import base64
import re
from pathlib import Path
from io import BytesIO

from PIL import Image, ImageFilter

HERE = Path(__file__).resolve().parent
SVG_SRC = HERE / "source.svg"
PNG_SRC = HERE / "source.png"

# Tauri uses these exact filenames when the bundler is enabled and no custom
# icon[] list is set. Keeping the conventional names means adding
# `"icon": ["icons/..."...]` to tauri.conf.json is straightforward.
TARGETS = {
    "32x32.png": 32,
    "128x128.png": 128,
    "128x128@2x.png": 256,
    "icon.png": 1024,
}
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)


def _embedded_raster_from_svg(svg_path: Path) -> Image.Image | None:
    """If the SVG is just a wrapper around a single base64 PNG / JPEG,
    return that raster; otherwise None and the caller will fall back to
    cairosvg. Many "logo.svg" files exported from design tools are
    actually this — using cairosvg on them rasterises an already-raster
    image, costing one extra resample per render."""
    text = svg_path.read_text(errors="ignore")
    m = re.search(r"data:image/(?:png|jpeg|jpg);base64,([A-Za-z0-9+/=]+)", text)
    if not m:
        return None
    return Image.open(BytesIO(base64.b64decode(m.group(1)))).convert("RGBA")


def _load_source() -> Image.Image:
    """Return the highest-fidelity raster we can find for the source art."""
    if PNG_SRC.exists():
        return Image.open(PNG_SRC).convert("RGBA")
    if SVG_SRC.exists():
        embedded = _embedded_raster_from_svg(SVG_SRC)
        if embedded is not None:
            return embedded
    raise SystemExit(f"no source.svg / source.png in {HERE}")


def _rasterise_from(source: Image.Image, size: int) -> Image.Image:
    """Render a size×size RGBA frame from the source image. We use one
    LANCZOS step per target so the small ICO entries are direct
    downsamples of the source — not downsamples of an upscaled master,
    which is what was producing the desaturated low-res look on Windows.
    Small sizes get a light unsharp mask: the source art is soft, so a
    plain downsample to taskbar sizes (16-48 px) reads blurry next to a
    crisp system icon. Restoring edge contrast after the resize keeps the
    bow and arrow legible at those sizes."""
    if source.size == (size, size):
        img = source.copy()
    else:
        img = source.resize((size, size), Image.LANCZOS)
    if size <= 64:
        img = img.filter(ImageFilter.UnsharpMask(radius=1.0, percent=120, threshold=0))
    return img


def main() -> None:
    source = _load_source()
    print(f"  source: {source.size[0]}x{source.size[1]} {source.mode}")

    # PNG variants — same single-step resize from the source.
    for name, size in TARGETS.items():
        out = HERE / name
        _rasterise_from(source, size).save(out, format="PNG")
        print(f"  wrote {out.relative_to(HERE.parent.parent.parent)} ({size}x{size})")

    # Multi-size .ico for Windows. We render each size individually and
    # pass them via `append_images=`, which (in modern Pillow) embeds each
    # frame as a separate ICO entry. The previous approach — `save(...,
    # sizes=[...])` — re-resizes the master image once per size; for a
    # small embedded-PNG source that meant every entry came from a
    # blurry 1024-upscale, and the 16/32 entries especially lost colour.
    primary = _rasterise_from(source, ICO_SIZES[-1])
    extras = [_rasterise_from(source, s) for s in ICO_SIZES[:-1]]
    ico_out = HERE / "icon.ico"
    primary.save(
        ico_out,
        format="ICO",
        sizes=[(s, s) for s in ICO_SIZES],
        append_images=extras,
    )
    print(f"  wrote {ico_out.relative_to(HERE.parent.parent.parent)} (sizes: {ICO_SIZES})")

    # macOS .icns: Pillow supports writing ICNS from a Pillow image.
    try:
        icns_out = HERE / "icon.icns"
        _rasterise_from(source, 1024).save(icns_out, format="ICNS")
        print(f"  wrote {icns_out.relative_to(HERE.parent.parent.parent)}")
    except (OSError, ValueError) as e:
        print(f"  skipped icon.icns ({e})")


if __name__ == "__main__":
    main()
