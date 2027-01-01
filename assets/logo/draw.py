#!/usr/bin/env python3
"""Draws the logo of identity-guard in all its variants, beside this file.

Left is outside and light, right is inside and dark. Three ask, and one gets through.
Each variant has one colour, and holes where the ground behind it is seen. The word
small is for 16 pixels: without the two lines that are stopped, which blur there.

It needs inkscape and Pillow, and the font Noto Sans for the social image.
"""
import pathlib
import subprocess

from PIL import Image

HERE = pathlib.Path(__file__).parent
NAME = "identity-guard"
NAVY = "#1B2B6E"
SHIELD = "M256,30 Q338,92 460,96 C464,272 404,404 256,484 C108,404 48,272 52,96 Q174,92 256,30Z"
TILE = "M256,0 C46,0 0,46 0,256 C0,466 46,512 256,512 C466,512 512,466 512,256 C512,46 466,0 256,0Z"
# the rim, the width of the lines, those on the left, and the arrow on the right
FULL = 26, 31, ("M122,160 H204", "M132,232 H256", "M160,304 H204"), ("M256,232 H400", "M350,182 L400,232 L350,282")
SMALL = 40, 60, ("M150,232 H256",), ("M256,232 H388", "M322,166 L388,232 L322,298")


def mark(color, drawing=FULL):
    rim, width, left, right = drawing

    def lines(paths, c):
        return "".join(f'<path d="{d}" fill="none" stroke="{c}" stroke-width="{width}" stroke-linecap="round" stroke-linejoin="round"/>' for d in paths)

    return ('<clipPath id="l"><rect width="256" height="512"/></clipPath><clipPath id="r"><rect x="256" width="256" height="512"/></clipPath>'
            '<mask id="m" maskUnits="userSpaceOnUse" x="0" y="0" width="512" height="512">'
            f'<g clip-path="url(#l)"><path d="{SHIELD}" fill="#000" stroke="#fff" stroke-width="{2 * rim}"/>{lines(left, "#fff")}</g>'
            f'<g clip-path="url(#r)"><rect width="512" height="512" fill="#fff"/>{lines(right, "#000")}</g></mask>'
            f'<path d="{SHIELD}" fill="{color}" mask="url(#m)"/>')


def tile(ground, color, drawing=FULL):
    scale = 0.78 if drawing is FULL else 0.86
    return f'<path d="{TILE}" fill="{ground}"/><g transform="translate(256 262) scale({scale}) translate(-256 -257)">{mark(color, drawing)}</g>'


def svg(name, body, width=512, height=512):
    path = HERE / f"{name}.svg"
    path.write_text(f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{NAME}">'
                    f"<title>{NAME}</title>{body}</svg>\n")
    return path


def png(source, target, width):
    subprocess.run(["inkscape", source, "-o", target, "-w", str(width)], check=True, stderr=subprocess.DEVNULL)


def main():
    for suffix, drawing in (("", FULL), ("-small", SMALL)):
        for name, color in (("navy", NAVY), ("black", "#000000"), ("white", "#FFFFFF")):
            svg(f"{NAME}-{name}{suffix}", mark(color, drawing))
        svg(f"{NAME}-tile-white{suffix}", tile("#FFFFFF", NAVY, drawing))
        svg(f"{NAME}-tile-navy{suffix}", tile(NAVY, "#FFFFFF", drawing))
    for size in (16, 32, 64, 128, 256, 512, 1024):
        png(HERE / f"{NAME}-tile-navy{'-small' if size == 16 else ''}.svg", HERE / f"{NAME}-{size}.png", size)
    icons = [Image.open(HERE / f"{NAME}-{size}.png") for size in (32, 16)]
    icons[0].save(HERE / "favicon.ico", sizes=[(32, 32), (16, 16)], append_images=icons[1:])
    png(HERE / f"{NAME}-navy.svg", HERE.parents[1] / "docs/images/logo.png", 900)

    social = svg(f"{NAME}-social", '<defs><linearGradient id="bg" x1="0" y1="1" x2="1" y2="0"><stop offset="0" stop-color="#080F2C"/><stop offset="1" stop-color="#141F55"/></linearGradient></defs>'
                 f'<rect width="1280" height="640" fill="url(#bg)"/><g transform="translate(80 150) scale(.664)">{mark("#FFFFFF")}</g>'
                 '<g font-family="Noto Sans"><text x="452" y="318" font-size="104" font-weight="bold" fill="#fff">identity-guard</text>'
                 '<g font-size="35" fill="#C6D0F5"><text x="456" y="388">Chosen users, running chosen programs,</text>'
                 '<text x="456" y="434">reach chosen addresses.</text></g></g>', 1280, 640)
    # as paths, so that it looks the same where the font is missing
    subprocess.run(["inkscape", social, "--export-text-to-path", "--export-plain-svg", "-o", social], check=True, stderr=subprocess.DEVNULL)
    png(social, HERE / f"{NAME}-social.png", 1280)


if __name__ == "__main__":
    main()
