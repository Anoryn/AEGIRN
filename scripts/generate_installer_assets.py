"""Generate AEGIRN-branded NSIS installer bitmaps (24-bit BMP).

Run from any directory with Python 3 + Pillow installed:
    python scripts/generate_installer_assets.py

Outputs (relative to src-tauri/windows/):
    installer-header.bmp   150x57  (MUI_HEADERIMAGE_BITMAP)
    installer-sidebar.bmp  164x314 (MUI_WELCOMEFINISHPAGE_BITMAP)
"""

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "src-tauri" / "windows"
OUT_DIR.mkdir(parents=True, exist_ok=True)

BG = (17, 20, 27)       # #11141B
ACCENT = (193, 250, 113)  # #C1FA71
FG = (241, 243, 245)    # #F1F3F5
MUTED = (150, 157, 166) # #969DA6
DOT = (28, 35, 47)
SEPARATOR = (45, 50, 58)


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    candidates = (
        ["C:/Windows/Fonts/msyhbd.ttc", "C:/Windows/Fonts/msyh.ttc"]
        if bold
        else ["C:/Windows/Fonts/msyh.ttc", "C:/Windows/Fonts/simhei.ttf"]
    )
    for path in candidates:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def brand_mark(draw: ImageDraw.ImageDraw, ox: float, oy: float, s: float) -> None:
    # Matches BrandMark() in frontend/src/lib/icons.tsx (viewBox 38x34).
    p1 = [(0, 31), (16, 3), (23, 3), (7, 31)]
    p2 = [(13, 31), (20, 19), (23, 25), (28, 25), (20, 11), (24, 4), (38, 31)]
    draw.polygon([(ox + x * s, oy + y * s) for x, y in p1], fill=ACCENT)
    draw.polygon([(ox + x * s, oy + y * s) for x, y in p2], fill=ACCENT)


def build_header() -> None:
    img = Image.new("RGB", (150, 57), BG)
    d = ImageDraw.Draw(img)
    brand_mark(d, 9, 13, 0.92)
    d.text((50, 9), "AEGIRN", font=font(18, bold=True), fill=FG)
    d.text((51, 34), "安全中枢", font=font(9), fill=MUTED)
    d.rectangle([0, 55, 149, 56], fill=ACCENT)
    img.save(OUT_DIR / "installer-header.bmp", "BMP")


def build_sidebar() -> None:
    img = Image.new("RGB", (164, 314), BG)
    d = ImageDraw.Draw(img)
    for y in range(8, 306, 14):
        for x in range(8, 160, 14):
            d.point((x, y), fill=DOT)

    brand_mark(d, 52, 34, 1.6)
    d.text((25, 103), "AEGIRN", font=font(22, bold=True), fill=FG)
    d.text((59, 138), "安全中枢", font=font(12), fill=ACCENT)
    d.rectangle([42, 170, 122, 170], fill=SEPARATOR)

    y = 192
    for label in ("ETW 行为采集", "威胁检测与关联", "本机优先、数据可控"):
        d.ellipse([30, y + 5, 35, y + 10], fill=ACCENT)
        d.text((42, y), label, font=font(11), fill=MUTED)
        y += 30

    d.rectangle([0, 308, 163, 313], fill=ACCENT)
    img.save(OUT_DIR / "installer-sidebar.bmp", "BMP")


if __name__ == "__main__":
    build_header()
    build_sidebar()
    for name in ("installer-header.bmp", "installer-sidebar.bmp"):
        p = OUT_DIR / name
        with Image.open(p) as im:
            print(f"{p.name}: {im.size[0]}x{im.size[1]} {im.mode}, {p.stat().st_size} bytes")
