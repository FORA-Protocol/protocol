"""Generate the FORA logo set: the wax seal, lockups, favicon, icon, social card.

The mark is a wax seal pressed with the open forum.
- The seal: before signatures and cryptography, a wax seal proved who sent a
  letter and that nobody opened it on the way, and any recipient could check
  it without asking a central office. FORA's signed offers and acceptances.
- The impression: an open square with no walls (the forum, open to anyone)
  around one point, the transaction.
Below 48 px the fine impression cannot survive, so small uses get the compact
seal: a smoother puddle, heavier corners, and the point cut through so it keeps
its contrast down to 16 px.

All text is outlined, so no file depends on a font being installed.
Needs: fontTools, shapely. Fonts: the @fontsource/instrument-sans npm package,
unpacked; point FORA_FONTS at its package/files directory.

    FORA_FONTS=/path/to/package/files python3 generate.py out
"""

import math
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from fontTools.pens.boundsPen import BoundsPen
from fontTools.ttLib import TTFont
from glyphs import font_table, outline
from shapely import affinity
from shapely.geometry import MultiPolygon, Point, Polygon, box
from shapely.geometry.base import BaseGeometry

OUT = Path(sys.argv[1])
FONTS = os.environ.get("FORA_FONTS", str(Path(__file__).parent / "fonts"))
SANS600 = f"{FONTS}/instrument-sans-latin-600-normal.woff"
SANS700 = f"{FONTS}/instrument-sans-latin-700-normal.woff"
SANS400 = f"{FONTS}/instrument-sans-latin-400-normal.woff"

INK, WHITE, BLUE, GRAY, BLUE_TEXT = "#0a0a0f", "#f5f5fa", "#4f6df5", "#a5a5b8", "#9aaeff"


# ---------- geometry (64-unit grid) ----------


def _puddle(
    radius: float = 26, lobes: float = 1.0, drip: float = 2.6, width: float = 0.22, n: int = 720
) -> BaseGeometry:
    """An irregular wax puddle with one drip; low lobes so it reads as wax, not a badge."""
    pts = []
    for k in range(n):
        a = 2 * math.pi * k / n
        r = radius + lobes * (
            1.4 * math.sin(2 * a + 0.4)
            + 1.2 * math.sin(3 * a + 2.2)
            + 0.9 * math.sin(5 * a + 1.1)
            + 0.35 * math.sin(11 * a)
        )
        da = math.atan2(math.sin(a - 0.9), math.cos(a - 0.9))
        r += drip * math.exp(-((da / width) ** 2))
        pts.append((32 + r * math.cos(a), 32 + r * math.sin(a)))
    p = Polygon(pts).buffer(0.8).buffer(-0.8)
    minx, miny, maxx, maxy = p.bounds  # centre the puddle in the box
    return affinity.translate(p, 32 - (minx + maxx) / 2, 32 - (miny + maxy) / 2)


SEAL = _puddle()
C = (32, 32)


def _ring(r: float, w: float) -> BaseGeometry:
    return (
        Point(C)
        .buffer(r + w / 2, quad_segs=64)
        .difference(Point(C).buffer(r - w / 2, quad_segs=64))
    )


def _corners(
    a: float = 21.5, b: float = 42.5, arm: float = 8.5, w: float = 4.2
) -> list[BaseGeometry]:
    parts: list[BaseGeometry] = []
    for x, y, sx, sy in ((a, a, 1, 1), (b, a, -1, 1), (b, b, -1, -1), (a, b, 1, -1)):
        x2, y2 = x + sx * arm, y + sy * arm
        parts.append(box(min(x, x2), min(y, y + sy * w), max(x, x2), max(y, y + sy * w)))
        parts.append(box(min(x, x + sx * w), min(y, y2), max(x, x + sx * w), max(y, y2)))
    return parts


IMPRESSION = [_ring(19.5, 2.2), *_corners()]
POINT = Point(C).buffer(3.3, quad_segs=32)

FULL = SEAL
for part in IMPRESSION:
    FULL = FULL.difference(part)
SEAL_BOUNDS = SEAL.bounds

# Compact seal for under 48 px: on the 16-px grid the corners are 2 px thick,
# the gaps between them 1 px, and the point a 2 px hole.
COMPACT = _puddle(radius=27.5, lobes=0.5, drip=1.6, width=0.25)
for part in _corners(16, 48, 14, 8):
    COMPACT = COMPACT.difference(part)
COMPACT = COMPACT.difference(Point(C).buffer(4, quad_segs=32))
COMPACT_BOUNDS = COMPACT.bounds


def _d(geom: BaseGeometry, tol: float = 0.04) -> str:
    geom = geom.simplify(tol)
    if isinstance(geom, Polygon):
        polys = [geom]
    elif isinstance(geom, MultiPolygon):
        polys = list(geom.geoms)
    else:
        raise TypeError(f"cannot draw a {geom.geom_type}")
    out = ""
    for p in polys:
        for ring in [p.exterior, *p.interiors]:
            pts = list(ring.coords)[:-1]
            out += "M" + "L".join(f"{x:.2f} {y:.2f}" for x, y in pts) + "Z"
    return out


D_FULL, D_COMPACT, D_POINT = _d(FULL), _d(COMPACT), _d(POINT)
D_FULL_MONO = _d(FULL.difference(POINT))  # point pressed in too


def mark(
    kind: str,
    seal: str,
    point: str | None = None,
    tx: float = 0,
    ty: float = 0,
    scale: float = 1,
) -> str:
    """kind: 'full' or 'compact'. point: colour of the centre point (full colour versions only)."""
    if kind == "compact":
        body = f'<path fill="{seal}" fill-rule="evenodd" d="{D_COMPACT}"/>'
    elif point is None:
        body = f'<path fill="{seal}" fill-rule="evenodd" d="{D_FULL_MONO}"/>'
    else:
        body = (
            f'<path fill="{seal}" fill-rule="evenodd" d="{D_FULL}"/>'
            f'<path fill="{point}" d="{D_POINT}"/>'
        )
    return f'<g transform="translate({tx:g} {ty:g}) scale({scale:g})">{body}</g>'


def svg(w: float, h: float, body: str, title: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:g} {h:g}" '
        f'width="{w:g}" height="{h:g}" role="img" aria-label="{title}">'
        f"<title>{title}</title>{body}</svg>\n"
    )


def write(name: str, text: str) -> None:
    with (OUT / name).open("w") as f:
        f.write(text)


OUT.mkdir(parents=True, exist_ok=True)

# Variants: name -> (seal colour, point colour or None for mono, wordmark colour)
VARIANTS = {
    "on-dark": (BLUE, WHITE, WHITE),
    "on-light": (BLUE, INK, INK),
    "mono-white": (WHITE, None, WHITE),
    "mono-black": (INK, None, INK),
}

# 1. Marks: full (48 px and up) and compact (below 48 px).
for v, (sc, pc, _) in VARIANTS.items():
    write(f"fora-mark-{v}.svg", svg(64, 64, mark("full", sc, pc), "FORA"))
write("fora-mark-small.svg", svg(64, 64, mark("compact", BLUE), "FORA"))
write("fora-mark-small-mono-white.svg", svg(64, 64, mark("compact", WHITE), "FORA"))
write("fora-mark-small-mono-black.svg", svg(64, 64, mark("compact", INK), "FORA"))

# 2. Lockups. The seal spans the wordmark's full height: ascender top to descender bottom.
SIZE = 100
_f = TTFont(SANS600)
_gs = _f.getGlyphSet()
_cm = _f.getBestCmap() or {}
_u = font_table(_f, "head").unitsPerEm


def _ext(ch: str) -> tuple[float, float, float, float]:
    bp = BoundsPen(_gs)
    _gs[_cm[ord(ch)]].draw(bp)
    bounds = bp.bounds
    if bounds is None:
        raise ValueError(f"{ch!r} has no outline")
    x0, y0, x1, y1 = bounds
    return float(x0), float(y0), float(x1), float(y1)


ASC = max(_ext(c)[3] for c in "flt") * SIZE / _u
DESC = -_ext("p")[1] * SIZE / _u
SPAN = ASC + DESC
minx, miny, maxx, maxy = SEAL_BOUNDS
s = SPAN / (maxy - miny) * 1.12  # wax looks lighter than type; give it a little more height
seal_h = (maxy - miny) * s
pad = 0.10 * seal_h
seal_top = pad
mark_ty = seal_top - miny * s
seal_left = pad
mark_tx = seal_left - minx * s
centre_y = seal_top + seal_h / 2
base = centre_y + (ASC - DESC) / 2  # centre the type's ascender-descender span on the seal
GAP = 0.30 * seal_h
d_word, w_word = outline(SANS600, "fora protocol", SIZE, 0, base, tracking_em=-0.03)
word_x = seal_left + (maxx - minx) * s + GAP
total_w = word_x + w_word + pad
lock_h = seal_h + 2 * pad


def lockup(kind: str, sc: str, pc: str | None, wc: str | None) -> str:
    if kind == "compact":  # same box as the full seal, so both lockups line up
        cx0, cy0, cx1, cy1 = COMPACT_BOUNDS
        k = (maxy - miny) / (cy1 - cy0) * s
        tx = seal_left + ((maxx - minx) * s - (cx1 - cx0) * k) / 2 - cx0 * k
        return (
            mark(kind, sc, None, tx, seal_top - cy0 * k, k)
            + f'<g transform="translate({word_x:g} 0)"><path fill="{wc}" d="{d_word}"/></g>'
        )
    return (
        mark(kind, sc, pc, mark_tx, mark_ty, s)
        + f'<g transform="translate({word_x:g} 0)"><path fill="{wc}" d="{d_word}"/></g>'
    )


for v, (sc, pc, wc) in VARIANTS.items():
    write(
        f"fora-lockup-{v}.svg",
        svg(round(total_w, 1), round(lock_h, 1), lockup("full", sc, pc, wc), "FORA protocol"),
    )
    small_sc = BLUE if pc is not None else sc
    write(
        f"fora-lockup-small-{v}.svg",
        svg(
            round(total_w, 1),
            round(lock_h, 1),
            lockup("compact", small_sc, None, wc),
            "FORA protocol",
        ),
    )

# 3. Favicon: the compact seal; blue reads on light and dark tabs alike.
write(
    "favicon.svg",
    f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    f'<path fill="{BLUE}" fill-rule="evenodd" d="{D_COMPACT}"/></svg>\n',
)

# 4. Avatar: the compact seal on an ink tile. Platforms shrink avatars to 20 px in lists.
write(
    "fora-icon.svg",
    svg(
        512,
        512,
        f'<rect width="512" height="512" fill="{INK}"/>' + mark("compact", BLUE, None, 64, 64, 6),
        "FORA",
    ),
)

# 5. Social card 1200x630.
d_h1, w_h1 = outline(SANS700, "Every AI agent is a customer.", 72, 96, 330, tracking_em=-0.03)
d_h2, w_h2 = outline(SANS700, "FORA is your storefront.", 72, 96, 418, tracking_em=-0.03)
if 96 + max(w_h1, w_h2) > 1200 - 96:
    raise ValueError(f"headline too wide: {w_h1}, {w_h2}")
d_sub, _w_sub = outline(SANS400, "Open protocol · Apache 2.0 · fora-protocol.org", 28, 96, 520)
card = (
    f'<defs><radialGradient id="g" cx="50%" cy="0%" r="80%">'
    f'<stop offset="0" stop-color="{BLUE}" stop-opacity=".22"/>'
    f'<stop offset="1" stop-color="{BLUE}" stop-opacity="0"/></radialGradient></defs>'
    f'<rect width="1200" height="630" fill="{INK}"/>'
    f'<rect width="1200" height="630" fill="url(#g)"/>'
    f'<g transform="translate(88 84) scale(0.55)">{lockup("full", BLUE, WHITE, WHITE)}</g>'
    f'<path fill="{WHITE}" d="{d_h1}"/><path fill="{BLUE_TEXT}" d="{d_h2}"/>'
    f'<path fill="{GRAY}" d="{d_sub}"/>'
)
write(
    "fora-social-card.svg",
    svg(1200, 630, card, "FORA protocol: Every AI agent is a customer. FORA is your storefront."),
)

print("lockup", round(total_w, 1), "x", round(lock_h, 1))
