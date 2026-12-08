"""A mixin for the request handlers of the tests' loopback servers that logs nothing."""

from __future__ import annotations


class QuietLog:
    """Put before BaseHTTPRequestHandler to serve without the access log line on stderr."""

    def log_message(self, *_args: object, **_kwargs: object) -> None:
        return
