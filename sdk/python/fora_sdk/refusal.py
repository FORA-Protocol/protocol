"""The refusal that names its reason by a token from the conformance vocabulary.

Mirror of the Go oracle's ``helpers.RefusalError`` and TypeScript's ``RefusalError``:
all three carry the same token (``sdk/parity/reasons.json``), so a test or a corpus
replay compares the reason by its token in every language.
"""

from __future__ import annotations


class RefusalError(Exception):
    """A refusal whose ``reason`` is a vocabulary token, for example ``"no_offer"``.

    ``str()`` of it is the sentence that states the refusal.
    """

    def __init__(self, reason: str, message: str, cause: BaseException | None = None) -> None:
        #: The vocabulary token.
        self.reason = reason
        super().__init__(message)
        #: The error that led to the refusal, when there is one (``__cause__``).
        self.__cause__ = cause
