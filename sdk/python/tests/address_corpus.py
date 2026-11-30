"""The shared address corpus, loaded once and split by outcome for the suites that replay it.

The corpus is ``ssrf-address-vectors.json``, which the Go oracle emits. ``RESERVED_ROWS``
is every row whose outcome is not ``accepted``, replayed through the guarded clients;
``ACCEPTED_ROWS`` is every other row, a public address a guarded client would dial, so it
is replayed at the classifier. ``url_host`` writes a row's address as the host of a URL.
"""

from __future__ import annotations

from conftest import GO_RESOLVERS_TESTDATA, load_json

_ROWS = load_json(GO_RESOLVERS_TESTDATA / "ssrf-address-vectors.json")["vectors"]

#: Every refused row of the shared address corpus: ``name``, ``addr`` and ``outcome``.
RESERVED_ROWS = [v for v in _ROWS if v["outcome"] != "accepted"]

#: Every accepted row of the shared address corpus, in the same form.
ACCEPTED_ROWS = [v for v in _ROWS if v["outcome"] == "accepted"]


def url_host(addr: str) -> str:
    """``addr`` as the host of a URL: an IPv6 literal is bracketed, and a zone in it is
    written the RFC 6874 way, its "%" escaped as "%25"."""
    return f"[{addr.replace('%', '%25')}]" if ":" in addr else addr
