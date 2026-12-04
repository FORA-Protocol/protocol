"""The portable pattern alphabet of a registration schema and the corrections that make
one pattern mean the same in all three SDK languages.

Split from :mod:`fora_sdk.regschema`; see is_safe_schema_pattern there for the argument.
"""

from __future__ import annotations

# Escape letters every engine spells the same way AND reads the same way. This is an
# ALLOWLIST, and that is the point: the set of escapes the three engines disagree
# about is open-ended, so enumerating it means adding an entry every time somebody
# finds another one. See is_safe_schema_pattern for the full argument.
_PORTABLE_ESCAPES = frozenset("dDwWnrtfv")


# The regex metacharacters an author escapes to mean the character itself. Every
# engine accepts these — they are the characters that NEED escaping, so no dialect can
# refuse them. Escaping anything else is an "identity escape", which ECMA-262 refuses
# under the ``u`` flag that the TypeScript port's validator compiles with.
_PORTABLE_SYNTAX_ESCAPES = frozenset("$()*+./?[\\]^{|}")


# The escapes standing for a SET of characters rather than one. A set cannot be the
# endpoint of a range, and the engines disagree about whether saying so ("[\\w-x]") is
# an error or a reinterpretation.
_SHORTHAND_CLASS_ESCAPES = frozenset("dDwW")


# The largest {n,m} bound admitted. RE2 refuses a repeat count over 1000 outright
# while the other two engines expand it, so a larger bound is a pattern one SDK
# compiles and another does not.
MAX_PORTABLE_REPEAT = 1000


def _quantifier_len(s: str) -> int:
    """The length of the counted repeat starting at ``s``, including its closing brace,
    or 0 if ``s`` opens none that every engine reads the same way. A ``{`` that opens no
    valid quantifier is refused rather than treated as a literal, because whether it IS
    a literal is precisely what the engines disagree about.

    It returns a LENGTH rather than a bool so the caller can consume the whole
    ``{n,m}``. That is what lets an unmatched ``}`` be refused: once every well-formed
    quantifier is stepped over, a ``}`` the scan still reaches closes nothing.

    The first bound must be present. ``a{,5}`` is the shape that forced this: RE2 reads
    it as the five literal characters and this engine reads it as a repeat of zero to
    five, so both compile the pattern and then disagree about which payloads match it,
    with nothing logged. The empty part is still allowed AFTER the comma, because
    ``{n,}`` is the ordinary open-ended repeat and every engine agrees on it.
    """
    end = s.find("}")
    if end < 0:
        return 0
    body = s[1:end]
    if not body:
        return 0
    for i, part in enumerate(body.split(",", 1)):
        if not part:
            if i == 0:
                return 0  # "{,5}" — two engines, two readings
            continue  # "{n,}" is well formed
        if not part.isdigit():
            return 0
        if int(part) > MAX_PORTABLE_REPEAT:
            return 0
    return end + 1


def _group_body(p: str, open_at: int) -> tuple[str, int] | None:
    """The text between the parenthesis at ``open_at`` and its match, plus the index
    just past the closing parenthesis."""
    depth = 0
    in_class = False
    i = open_at
    n = len(p)
    while i < n:
        ch = p[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "(" and not in_class:
            depth += 1
        elif ch == ")" and not in_class:
            depth -= 1
            if depth == 0:
                return p[open_at + 1 : i], i + 1
        i += 1
    return None


def _strip_escapes(s: str) -> str:
    """Remove escaped characters so an escaped metacharacter (``\\+``) is not read as
    a quantifier."""
    out = []
    i = 0
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        out.append(s[i])
        i += 1
    return "".join(out)


def _has_nested_quantifier(p: str) -> bool:
    """Whether the pattern quantifies a group whose body can itself repeat or branch —
    the shape that makes a backtracking engine explore exponentially many ways to
    match one input.

    This is the half of the catastrophic-backtracking answer that excluding lookaround
    and backreferences does not cover: nested quantifiers need neither, and every
    classic form — ``(a+)+``, ``(a|a)*``, ``([a-z]+)*``, ``(?:a*)*`` — sits comfortably
    inside the rest of the alphabet. It has to be STATIC: a regex spin holds CPython's
    interpreter, so no timer in this port could stop one.

    Deliberately coarse — a quantified group whose body contains any of ``* + ? { |``.
    Deciding whether a particular body is genuinely ambiguous is not decidable in
    general, and the conservative answer costs an author a rewrite while the permissive
    one costs a service its availability.
    """
    in_class = False
    i = 0
    n = len(p)
    while i < n:
        ch = p[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "(" and not in_class:
            found = _group_body(p, i)
            if found is not None:
                body, after = found
                # A non-capturing group's "?:" is syntax, not content.
                body = body.removeprefix("?:")
                if (
                    after < n
                    and p[after] in "*+?{"
                    and any(c in _strip_escapes(body) for c in "*+?{|")
                ):
                    return True
        i += 1
    return False


def _hex_escape_len(pattern: str, i: int) -> int:
    """The length of a ``\\xHH`` escape at ``i``, or 0 if there is not one there.

    Exactly two hex digits: ``\\x41`` is read the same by all three engines, while the
    brace form ``\\x{41}`` is an RE2 spelling the other two refuse and a short
    ``\\x4`` is refused by all three.
    """
    if pattern[i : i + 2] != "\\x" or len(pattern) < i + 4:
        return 0
    if not all(c in "0123456789abcdefABCDEF" for c in pattern[i + 2 : i + 4]):
        return 0
    return 4


def _is_range_hyphen(pattern: str, i: int) -> bool:
    """Whether the character at ``i`` is a "-" acting as a range operator inside a
    bracket expression, rather than the literal hyphen a class may end with."""
    return i < len(pattern) and pattern[i] == "-" and i + 1 < len(pattern) and pattern[i + 1] != "]"


def is_safe_schema_pattern(pattern: str) -> bool:
    """Whether a ``pattern`` uses only constructs all three SDK languages express
    identically, and none that make a backtracking engine explode.

    Draft 2020-12 patterns are ECMA-262, and the three SDKs run three different
    engines over them: Go's RE2, JavaScript's RegExp and Python's ``re``. Two distinct
    failures follow, and this function answers only the first.

    Some constructs one engine cannot express at all — RE2 has no lookaround,
    JavaScript has no inline flags — so no care at the call site reconciles them and
    they are refused here. Others every engine compiles and then reads DIFFERENTLY:
    ``\\d`` is Unicode-aware in this port and ASCII in the other two, and ``$`` also
    matches before a trailing newline here. Those are NOT refused — they appear in
    almost every real pattern — they are corrected, by compiling with the ASCII flag
    and rewriting ``$``. See ``_corrected_pattern_source`` below.

    The escape rule is an ALLOWLIST rather than a list of the divergent escapes,
    because the divergent set is open-ended: two successive reviews found new
    counterexamples by trying, which is the signature of a rule stated from the wrong
    side. The portable set is small, closed and checkable, and the corpus carries it
    as data so the contract and all three SDKs are compared against one another.

    The last rule is about availability rather than agreement: a quantified group whose
    body can repeat or branch is refused, because that is what makes backtracking
    catastrophic and no timer in this port could stop one.
    """
    in_class = False
    i = 0
    while i < len(pattern):
        step = _scan_one(pattern, i, in_class)
        if step is None:
            return False
        i, in_class = step
    # An unclosed class is a literal "[" to RE2 and a syntax error to ajv.
    return not in_class and not _has_nested_quantifier(pattern)


#: Where the scan of a pattern goes next: the index and whether it is inside a class; or
#: ``None`` for a construct that refuses the pattern.
_Step = tuple[int, bool] | None


def _scan_one(pattern: str, i: int, in_class: bool) -> _Step:
    """Read the construct at ``i`` and say where the scan goes on, or refuse the pattern."""
    ch = pattern[i]
    if ch == "\\":
        return _escape_step(pattern, i, in_class)
    if ch == "[":
        return _open_bracket_step(pattern, i, in_class)
    if ch == "]":
        # An unmatched "]" is a literal to RE2 and a syntax error to ajv.
        return (i + 1, False) if in_class else None
    if ch == "-" and in_class and _range_ends_in_shorthand(pattern, i):
        return None
    outside_class = None if in_class else _OUTSIDE_CLASS.get(ch)
    return (i + 1, in_class) if outside_class is None else outside_class(pattern, i, in_class)


def _escape_step(pattern: str, i: int, in_class: bool) -> _Step:
    if i + 1 >= len(pattern):
        # A trailing backslash is not a pattern any engine compiles.
        return None
    if _hex_escape_len(pattern, i):
        return i + 4, in_class  # the whole \xHH is consumed, never re-read as syntax
    nxt = pattern[i + 1]
    if nxt not in _PORTABLE_ESCAPES and nxt not in _PORTABLE_SYNTAX_ESCAPES:
        return None
    # A range whose endpoint is a shorthand CLASS rather than a character —
    # "[\w-x]". RE2 reads it as a range and compiles; this port and ECMA-262
    # under the ``u`` flag both refuse it. Only the adjacency is refused.
    if in_class and nxt in _SHORTHAND_CLASS_ESCAPES and _is_range_hyphen(pattern, i + 2):
        return None
    return i + 2, in_class  # the escaped character is consumed, never re-read as syntax


def _range_ends_in_shorthand(pattern: str, i: int) -> bool:
    """The mirror of the escape case: the "-" at ``i`` ends a range at a shorthand class,
    as in "[a-\\w]"."""
    return (
        _is_range_hyphen(pattern, i)
        and pattern[i + 1] == "\\"
        and i + 2 < len(pattern)
        and pattern[i + 2] in _SHORTHAND_CLASS_ESCAPES
    )


def _open_bracket_step(pattern: str, i: int, in_class: bool) -> _Step:
    if in_class:
        # A literal "[" inside a class — EXCEPT when it opens a POSIX name.
        # "[:alpha:]" is a character class to RE2 and the literal characters
        # ":alph" to JavaScript: both compile, then match different strings.
        return None if pattern.startswith("[:", i) else (i + 1, True)
    rest = pattern[i + 1 :].removeprefix("^")
    # "]" straight after the opening bracket is a literal in POSIX and an
    # empty class in ECMA; the engines disagree about whether it compiles.
    if rest.startswith("]") or not rest or pattern.startswith("[[:", i):
        return None
    return i + 1, True


def _group_step(pattern: str, i: int, in_class: bool) -> _Step:
    if i + 1 < len(pattern) and pattern[i + 1] == "?":
        # Everything spelled "(?..." is refused except the non-capturing
        # group, the only one all three engines write the same way. That
        # covers lookaround, the atomic group "(?>", inline flags "(?i)", and
        # the named group whose spelling differs by engine.
        if i + 2 >= len(pattern) or pattern[i + 2] != ":":
            return None
        return i + 3, in_class
    return i + 1, in_class


def _brace_step(pattern: str, i: int, in_class: bool) -> _Step:
    """A "{" opens a counted repeat, which is stepped over whole. A "}" reached here
    closes nothing, because every well-formed quantifier was stepped over with its
    brace. RE2 and this engine read it as a literal and ECMA-262 under the `u` flag
    refuses it outright — the same split the unmatched "]" rule exists for, so it gets
    the same answer. A literal brace is written "\\}", which the alphabet admits."""
    if pattern[i] == "}":
        return None
    consumed = _quantifier_len(pattern[i:])
    return None if consumed == 0 else (i + consumed, in_class)


#: What a character outside a class does to the scan, for the characters that do anything.
_OUTSIDE_CLASS = {"(": _group_step, "{": _brace_step, "}": _brace_step}


def _rewrite_dollar(pattern: str) -> str:
    """Rewrite every ``$`` that acts as an anchor into ``\\Z``.

    Python's ``$`` also matches just BEFORE a trailing newline, where RE2 and ECMA-262
    match only at the very end, so without this ``^[A-Z]{2}[0-9]+$`` accepted
    ``"DE12345\\n"`` in this port alone — silently, because every engine compiled the
    pattern and only the verdicts differed. The scan is bracket- and escape-aware, so
    a literal dollar sign in ``[$]`` or ``\\$`` is left alone.
    """
    out: list[str] = []
    in_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            out.append(pattern[i : i + 2])
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "$" and not in_class:
            out.append("\\Z")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_ASCII_SCOPE_OPEN = "(?a:"


def _corrected_pattern_source(pattern: str) -> str:
    """Rewrite one author-written regex into a source that means the SAME thing here
    as it does in RE2 and in ECMA-262.

    Two corrections, both expressed in the SOURCE rather than in compile flags, and
    that is the whole point. This library compiles regexes in four places — the
    ``pattern`` keyword, the ``patternProperties`` keys, the matched-key scan behind
    ``additionalProperties``, and the evaluated-key scan behind
    ``unevaluatedProperties`` — and overriding keywords reached only the first two.
    A registration whose property name was a non-ASCII digit was refused by
    ``additionalProperties`` in the other two SDKs and accepted here, which is exactly
    the split this face exists to prevent. Correcting the source fixes every call site
    at once, including ones a future release of the library might add.

    ``(?a:...)`` is a SCOPED flag rather than the global ``(?a)``. It has to be:
    ``find_additional_properties`` joins every patternProperties key with "|", and a
    global flag anywhere but position 0 is a compile error.

    ``$`` becomes ``\\Z`` because Python's ``$`` also matches just before a final
    newline, so "DE12345\\n" satisfied a "^[A-Z]{2}[0-9]+$" that the other two
    refused. The rewrite is bracket-aware: a ``$`` inside a character class is a
    literal dollar sign.
    """
    return _ASCII_SCOPE_OPEN + _rewrite_dollar(pattern) + ")"


def _authored_pattern_source(pattern: str) -> str:
    """Recover the author's own text from a corrected source, for a refusal an
    operator reads.

    Both rewrites are exactly reversible, and the alphabet is what guarantees it:
    ``\\Z`` is not an admitted escape, so every ``\\Z`` present was inserted here.
    """
    if not pattern.startswith(_ASCII_SCOPE_OPEN) or not pattern.endswith(")"):
        return pattern
    inner = pattern[len(_ASCII_SCOPE_OPEN) : -1]
    out: list[str] = []
    i = 0
    while i < len(inner):
        if inner[i] == "\\" and i + 1 < len(inner):
            out.append("$" if inner[i + 1] == "Z" else inner[i : i + 2])
            i += 2
            continue
        out.append(inner[i])
        i += 1
    return "".join(out)
