"""The part of fontTools.pens.transformPen the brand-kit generators use."""

from typing import Any

class TransformPen:
    def __init__(self, outPen: Any, transformation: tuple[float, ...]) -> None: ...
