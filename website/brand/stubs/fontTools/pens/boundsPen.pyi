"""The part of fontTools.pens.boundsPen the brand-kit generators use."""

from typing import Any

class BoundsPen:
    bounds: tuple[float, float, float, float] | None
    def __init__(self, glyphSet: Any) -> None: ...
