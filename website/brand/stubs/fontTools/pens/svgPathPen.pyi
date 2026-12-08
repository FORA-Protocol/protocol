"""The part of fontTools.pens.svgPathPen the brand-kit generators use."""

from typing import Any

class SVGPathPen:
    def __init__(self, glyphSet: Any) -> None: ...
    def getCommands(self) -> str: ...
