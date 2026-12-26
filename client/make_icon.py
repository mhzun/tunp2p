"""生成 logo.ico：与托盘图标同一母题（两个节点 + 链路），供 PyInstaller -i 使用。

用法：python make_icon.py [输出路径]
"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw

SIZE = 256
BG_TOP = (22, 32, 47, 255)
BG_BOTTOM = (12, 18, 28, 255)
ACCENT = (59, 130, 246, 255)
ACCENT_SOFT = (125, 180, 255, 255)
LINE = (148, 197, 255, 235)


def rounded_mask(img: Image.Image, radius: int) -> Image.Image:
    mask = Image.new("L", img.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, img.width - 1, img.height - 1], radius=radius, fill=255)
    return mask


def draw(scale: int) -> Image.Image:
    size = SIZE * scale
    grad = Image.new("RGB", (size, size))
    px = grad.load()
    for y in range(size):
        t = y / (size - 1)
        row = tuple(int(BG_TOP[c] + (BG_BOTTOM[c] - BG_TOP[c]) * t) for c in range(3))
        for x in range(size):
            px[x, y] = row
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    img.paste(grad.convert("RGBA"), (0, 0), rounded_mask(grad, size // 5))

    d = ImageDraw.Draw(img)
    u = size / 100.0
    left = (int(28 * u), int(66 * u))
    right = (int(72 * u), int(34 * u))

    d.line([left, right], fill=LINE, width=max(1, int(5 * u)), joint="curve")
    for (x, y), r_outer, r_inner in ((left, 15, 8), (right, 12, 6)):
        d.ellipse([x - r_outer * u, y - r_outer * u, x + r_outer * u, y + r_outer * u],
                  fill=(30, 58, 95, 255), outline=ACCENT, width=max(1, int(3 * u)))
        d.ellipse([x - r_inner * u, y - r_inner * u, x + r_inner * u, y + r_inner * u], fill=ACCENT_SOFT)
    return img


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent / "logo.ico"
    master = draw(1)
    sizes = [(s, s) for s in (16, 24, 32, 48, 64, 128, 256)]
    master.save(out, format="ICO", sizes=sizes)
    png = out.with_suffix(".png")
    master.save(png)
    print(f"已生成 {out}（含 16-256px）与预览 {png}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
