"""A Python-null entry of the symbol map justifies itself in a shape that can be checked.

Split from ``test_api_surface_parity.py``, which holds the presence, completeness and
shrink-only properties of the same map.
"""

from __future__ import annotations

import inspect
import re
from typing import Any

from harness.api_surface import enumerate_python, load_map, public_modules

# --------------------------------------------------------------------------- #
# (vi) RATIONALE TRUTH — a Python-null entry must justify itself in a shape this
#      gate can CHECK, and the face it names must match the signature it claims
# --------------------------------------------------------------------------- #
#
# The hole this closes. ``resolvers.NewWBADirectoryFetcher`` justified its Python null
# by naming "the Python WBAKeyResolver's injected directory-fetch seam (constructor
# default)". That sentence was wrong three times over: ``WBAKeyResolver.__init__`` takes
# no ``fetch`` argument, the seam it described belongs to ``CachedOfferKeyResolver`` on a
# different resolution path, and that one had no default at all. Every check in
# test_api_surface_parity.py reads the MAPPING, so all of them passed while the prose said
# something untrue about the code.
#
# The first version of this guard matched ``Foo(...)`` and checked the named class. It
# would NOT have caught that reason, which spells no ``Foo(...)`` anywhere — so a reason
# written as free prose was still unchecked, which is precisely the shape that shipped.
# The fix is to make the SHAPE mandatory: a Python-null reason must parse as one of the
# three forms below, and a reason this gate cannot parse fails it.

#: A Go ``NewFoo`` factory that folds into the Python class ``Foo``.
_CTOR_FOLD_RE = re.compile(
    r"folds into the Python class constructor \(([A-Z][A-Za-z0-9_]*)\(\.\.\.\)\)"
)


#: A Go config/options struct that folds into one or more Python constructors' kwargs.
_OPTIONS_FOLD_RE = re.compile(r"folds into Python constructor keyword arguments \((.+?)\);")


#: A deliberate one-sided gap with its decision recorded in the parity matrix.
_OPEN_DECISION_RE = re.compile(r"OPEN DECISION in docs/sdk-parity-matrix\.md")


#: Class names inside an options-fold's parenthesised list.
_CLASS_RE = re.compile(r"([A-Z][A-Za-z0-9_]*)\(\.\.\.\)")


def _resolve_public_class(name: str) -> Any:
    for mod in public_modules():
        if hasattr(mod, name):
            return getattr(mod, name)
    return None


def _assert_named_class_is_real(key: str, claimed: str, surface: set[str]) -> None:
    """The named face is exported, is a class, and takes keyword arguments."""
    assert claimed in surface, (
        f"{key}: its allowlist reason names {claimed}(...) as the Python face it folds "
        f"into, but {claimed} is not on the public Python surface. Either the reason "
        "describes code that does not exist, or the face is missing an export."
    )
    resolved = _resolve_public_class(claimed)
    assert resolved is not None and inspect.isclass(resolved), (
        f"{key}: its reason calls {claimed}(...) a constructor, but {claimed} is not a "
        f"class ({resolved!r})."
    )
    params = inspect.signature(resolved.__init__).parameters
    kwargs = [
        p
        for p in params.values()
        if p.kind in (p.KEYWORD_ONLY, p.POSITIONAL_OR_KEYWORD) and p.name != "self"
    ]
    assert kwargs, (
        f"{key}: its reason says the Go face folds into {claimed}'s constructor, but "
        f"{claimed}.__init__ takes no arguments to fold into."
    )


def test_every_python_null_rationale_parses_and_names_a_real_face() -> None:
    """A Python-null entry must justify itself in one of three checkable shapes.

    A reason that parses as none of them fails, which is what stops the next free-prose
    justification from sitting unread. For the two fold shapes the named class must be
    exported, be a class, and have constructor arguments for the Go face to fold into —
    so a reason naming a face that cannot carry the seam it claims is caught.
    """
    parity_map = load_map()
    surface = enumerate_python()

    unparsed: list[str] = []
    checked = 0
    for key, entry in parity_map["symbols"].items():
        if entry.get("python") is not None:
            continue
        reason = entry.get("allowlist_reason")
        if not reason:
            continue

        ctor = _CTOR_FOLD_RE.search(reason)
        options = _OPTIONS_FOLD_RE.search(reason)
        if ctor:
            _assert_named_class_is_real(key, ctor.group(1), surface)
            checked += 1
        elif options:
            classes = _CLASS_RE.findall(options.group(1))
            assert classes, f"{key}: its options-fold reason names no Python constructor."
            for claimed in classes:
                _assert_named_class_is_real(key, claimed, surface)
            checked += 1
        elif _OPEN_DECISION_RE.search(reason):
            checked += 1
        else:
            unparsed.append(key)

    assert not unparsed, (
        "these Python-null entries justify themselves in prose this gate cannot check: "
        f"{unparsed}. A reason must either name the Python constructor the Go face folds "
        "into — 'folds into the Python class constructor (Foo(...))' or 'folds into "
        "Python constructor keyword arguments (Foo(...))' — or record the gap as an "
        "'OPEN DECISION in docs/sdk-parity-matrix.md'. Free prose is how a false "
        "rationale shipped and sat unread."
    )
    assert checked, (
        "no Python-null entry carried a reason — this check has gone vacuous, which "
        "means either the reasons changed shape or the map stopped using nulls."
    )


def test_the_go_factory_and_the_python_class_it_folds_into_share_a_name() -> None:
    """``pkg.NewFoo`` must fold into ``Foo``, not into some other class.

    The second way the false rationale was wrong: it named ``WBAKeyResolver`` while
    describing a seam that belongs to ``CachedOfferKeyResolver``. Checking that the class
    exists does not catch that. Checking that a ``NewFoo`` entry names ``Foo`` does.
    """
    parity_map = load_map()

    mismatched: list[str] = []
    for key, entry in parity_map["symbols"].items():
        if entry.get("python") is not None:
            continue
        reason = entry.get("allowlist_reason") or ""
        ctor = _CTOR_FOLD_RE.search(reason)
        if not ctor:
            continue
        go_name = key.split(".", 1)[-1]
        if not go_name.startswith("New"):
            continue
        if go_name.removeprefix("New") != ctor.group(1):
            mismatched.append(f"{key} -> {ctor.group(1)}(...)")

    assert not mismatched, (
        "these entries fold a Go NewX factory into a Python class with a different name: "
        f"{mismatched}. Either the reason names the wrong class, or the pair genuinely "
        "differs and the reason must say why instead of using the NewX-fold wording."
    )
