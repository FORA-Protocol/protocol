"""Outline text to SVG path data with fontTools, applying GPOS pair kerning."""

from typing import Any

from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

# The pair-kerning table: (left glyph, right glyph) -> advance adjustment, and under the
# key "__class__" the class-based subtables to search.
Kern = dict[Any, Any]

# GPOS lookup types: pair adjustment, and the extension that wraps another lookup.
_PAIR_ADJUSTMENT = 2
_EXTENSION = 9

# GPOS pair-adjustment subtable formats: by glyph pair, and by glyph class.
_PAIR_BY_GLYPH = 1
_PAIR_BY_CLASS = 2


def font_table(font: TTFont, tag: str) -> Any:
    """Return a font table. fontTools builds a table's attributes when it decompiles it."""
    return font[tag]


def _kern_lookups(gpos: Any) -> list[Any]:
    """The lookups the `kern` feature names."""
    idx = set()
    for fr in gpos.FeatureList.FeatureRecord:
        if fr.FeatureTag == "kern":
            idx.update(fr.Feature.LookupListIndex)
    return [gpos.LookupList.Lookup[i] for i in idx]


def _pair_subtables(lk: Any) -> list[Any]:
    """The pair-adjustment subtables of one lookup, unwrapping extension lookups."""
    subs = lk.SubTable
    if lk.LookupType == _EXTENSION:
        subs = [s.ExtSubTable for s in subs]
    if lk.LookupType in (_PAIR_ADJUSTMENT, _EXTENSION):
        return list(subs)
    return [st for st in subs if getattr(st, "LookupType", _PAIR_ADJUSTMENT) == _PAIR_ADJUSTMENT]


def _add_pairs(kern: Kern, st: Any) -> None:
    """Add one pair subtable to `kern`: format 1 by glyph pair, format 2 by class."""
    cov = st.Coverage.glyphs
    if st.Format == _PAIR_BY_GLYPH:
        for g, ps in zip(cov, st.PairSet, strict=True):
            for r in ps.PairValueRecord:
                v = r.Value1.XAdvance if r.Value1 and hasattr(r.Value1, "XAdvance") else 0
                if v:
                    kern.setdefault((g, r.SecondGlyph), v)
    elif st.Format == _PAIR_BY_CLASS:
        c1 = st.ClassDef1.classDefs
        c2 = st.ClassDef2.classDefs
        kern.setdefault("__class__", []).append((c1, c2, st, set(cov)))


def _pair_kern(font: TTFont) -> Kern:
    kern: Kern = {}
    if "GPOS" not in font:
        return kern
    for lk in _kern_lookups(font_table(font, "GPOS").table):
        for st in _pair_subtables(lk):
            _add_pairs(kern, st)
    return kern


def kern_value(kern: Kern, a: str, b: str) -> float:
    if (a, b) in kern:
        return float(kern[(a, b)])
    for c1, c2, st, cov in kern.get("__class__", []):
        if a not in cov:
            continue
        r = st.Class1Record[c1.get(a, 0)].Class2Record[c2.get(b, 0)]
        v = getattr(r.Value1, "XAdvance", 0) if r.Value1 else 0
        if v:
            return float(v)
    return 0


def outline(
    path: str,
    text: str,
    size: float,
    x: float = 0.0,
    y: float = 0.0,
    tracking_em: float = 0.0,
) -> tuple[str, float]:
    """Return (svg path d, width) for text at font size `size`, baseline at y."""
    f = TTFont(path)
    gs = f.getGlyphSet()
    cmap = f.getBestCmap()
    if cmap is None:
        raise ValueError(f"{path} has no character map")
    upm = font_table(f, "head").unitsPerEm
    hmtx = f["hmtx"]
    kern = _pair_kern(f)
    s = float(size / upm)
    names = [cmap[ord(ch)] for ch in text]
    pen = SVGPathPen(gs)
    cx = 0.0
    for i, n in enumerate(names):
        tp = TransformPen(pen, (s, 0, 0, -s, x + cx * s, y))
        gs[n].draw(tp)
        adv = float(hmtx[n][0])
        if i + 1 < len(names):
            adv += kern_value(kern, n, names[i + 1]) + tracking_em * upm
        cx += adv
    return str(pen.getCommands()), float(cx * s)


def metrics(path: str) -> dict[str, Any]:
    f = TTFont(path)
    os2 = font_table(f, "OS/2")
    upm = font_table(f, "head").unitsPerEm
    return {
        "upm": upm,
        "xh": os2.sxHeight,
        "cap": os2.sCapHeight,
        "asc": f["hhea"].ascent,
        "desc": f["hhea"].descent,
    }
