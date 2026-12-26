#!/usr/bin/env python3
"""Generate Pakra launcher icons from docs/pakra-logo.png.

The picked Pakra mark (cream package cube + red zipper on deep red,
cube deliberately smaller with generous padding) is scaled into the
Android adaptive-icon safe zone so it never looks oversized on a phone
launcher. Outputs adaptive foreground/monochrome and legacy mipmaps.
Run by CI before building; generated PNGs are not committed.
"""
import os

from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "app/src/main/res")
LOGO = os.path.join(ROOT, "docs/pakra-logo.png")


def save(img, *parts):
    path = os.path.join(RES, *parts)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    img.save(path)
    print("wrote", os.path.relpath(path, ROOT), img.size)


def main():
    logo = Image.open(LOGO).convert("RGB")
    assert logo.size[0] == logo.size[1], "logo must be square"

    # Adaptive foreground: whole picked icon at 72% centered on
    # transparency, over the deep-red adaptive background. The cube
    # itself is already small inside the artwork, so the masked
    # launcher icon reads smaller than a full-bleed glyph.
    fg_size = 432
    inner = int(fg_size * 0.72)
    foreground = Image.new("RGBA", (fg_size, fg_size), (0, 0, 0, 0))
    scaled = logo.resize((inner, inner), Image.LANCZOS).convert("RGBA")
    offset = (fg_size - inner) // 2
    foreground.paste(scaled, (offset, offset))
    save(foreground, "drawable-nodpi", "ic_launcher_foreground.png")

    # Monochrome: cream cube silhouette (bright pixels) in white.
    gray = logo.convert("L")
    mono = Image.new("RGBA", logo.size, (255, 255, 255, 0))
    alpha = gray.point(lambda v: 255 if v > 140 else 0)
    mono.putalpha(alpha)
    mono_inner = mono.resize((inner, inner), Image.LANCZOS)
    mono_canvas = Image.new("RGBA", (fg_size, fg_size), (0, 0, 0, 0))
    mono_canvas.paste(mono_inner, (offset, offset), mono_inner)
    save(mono_canvas, "drawable-nodpi", "ic_launcher_monochrome.png")

    # Legacy mipmaps: full picked icon, smaller cube already in artwork.
    for folder, size in [("mipmap-mdpi", 48), ("mipmap-hdpi", 72),
                         ("mipmap-xhdpi", 96), ("mipmap-xxhdpi", 144),
                         ("mipmap-xxxhdpi", 192)]:
        icon = logo.resize((size, size), Image.LANCZOS)
        save(icon, folder, "ic_launcher.png")
        save(icon, folder, "ic_launcher_round.png")

    print("Pakra icons generated from docs/pakra-logo.png", logo.size)


if __name__ == "__main__":
    main()
