"""生成 LogSpecter 桌面快捷方式使用的多分辨率黑底白字 ``LS`` PNG-in-ICO 图标。"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

# 5x7 像素点阵字形（L 与 S）
_GLYPH_L = (
    "10000",
    "10000",
    "10000",
    "10000",
    "10000",
    "10000",
    "11111",
)
_GLYPH_S = (
    "01111",
    "10000",
    "10000",
    "01110",
    "00001",
    "00001",
    "11110",
)


def _encode_png(width: int, height: int, rgba_rows: list[bytes]) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = b"".join(b"\x00" + row for row in rgba_rows)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def _inside_rounded_rect(x: int, y: int, size: int, radius: float) -> bool:
    cx = min(max(x + 0.5, radius), size - radius)
    cy = min(max(y + 0.5, radius), size - radius)
    dx = (x + 0.5) - cx
    dy = (y + 0.5) - cy
    return (dx * dx + dy * dy) <= (radius * radius)


def _render_icon_png(size: int) -> bytes:
    pad = max(1, round(size * 0.04))
    inner = size - pad * 2
    radius = max(2.0, inner * 0.22)
    border = max(1.0, size * 0.045)

    # 字母网格布局：共 12 格宽 x 7 格高（L:5 + 间隔:2 + S:5）
    cell = max(1.0, (inner * 0.58) / 12.0)
    glyph_w = 12.0 * cell
    glyph_h = 7.0 * cell
    ox = (size - glyph_w) / 2.0
    oy = (size - glyph_h) / 2.0

    bg = bytes((17, 17, 17, 255))
    edge = bytes((63, 63, 70, 255))
    fg = bytes((250, 250, 250, 255))
    trans = bytes((0, 0, 0, 0))

    rows: list[bytes] = []
    for y in range(size):
        buf = bytearray()
        for x in range(size):
            lx = x - pad
            ly = y - pad
            if not (0 <= lx < inner and 0 <= ly < inner) or not _inside_rounded_rect(
                lx, ly, inner, radius
            ):
                buf.extend(trans)
                continue

            is_border = not (
                border <= lx < inner - border
                and border <= ly < inner - border
                and _inside_rounded_rect(
                    int(lx - border),
                    int(ly - border),
                    max(1, int(inner - 2 * border)),
                    max(1.0, radius - border),
                )
            )

            gx = int((x + 0.5 - ox) // cell)
            gy = int((y + 0.5 - oy) // cell)
            is_fg = (
                0 <= gy < 7
                and (
                    (0 <= gx < 5 and _GLYPH_L[gy][gx] == "1")
                    or (7 <= gx < 12 and _GLYPH_S[gy][gx - 7] == "1")
                )
            )

            if is_fg:
                buf.extend(fg)
            elif is_border:
                buf.extend(edge)
            else:
                buf.extend(bg)
        rows.append(bytes(buf))
    return _encode_png(size, size, rows)


def build_ico(dest: Path) -> Path:
    sizes = (16, 32, 48, 256)
    images = [_render_icon_png(s) for s in sizes]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    offset = 6 + 16 * len(sizes)
    entries = bytearray()
    for size, data in zip(sizes, images):
        dim = 0 if size >= 256 else size
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
        offset += len(data)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(header + bytes(entries) + b"".join(images))
    return dest


if __name__ == "__main__":
    out = Path(__file__).resolve().parent / "logspecter.ico"
    build_ico(out)
    print(f"Generated {out} ({out.stat().st_size} bytes)")
