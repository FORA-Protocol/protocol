# ADR-005: The test vocabulary and the harness layout

Status: Accepted and in place in all three languages. Each language's lint rules
enforce that a test takes these concepts from the harness:

- Python: ruff's `banned-api` in `sdk/python/tests/ruff.toml`.
- TypeScript: biome's `noRestrictedImports` and `noRestrictedGlobals` in `biome.jsonc`.
- Go: `forbidigo` and `depguard` in `.golangci.yml`.

A test that sends nothing may still build what it sends from the types of the software
development kit (SDK). Reviewers enforce the rest.

## Context

Review of the SDK suites kept finding hand-written peers, keys, clients, clocks, and
answers in test files, and each review round found them further out. The harness was a
set of helpers that a test could call. It was not the one way for a test to get these
things, and each SDK named the same concept differently. This decision fixes the
concepts, their names (the same in all three languages), and where the harness lives. It
extends [ADR-003: SDK test suites](adr-003-sdk-test-suites.md), which says where shared
test code lives.

## Decision

### 1. Rules

1. A test reaches a peer over the peer network, through a client that the SDK builds,
   with the SDK's trust parameter set to the run's test certificate authority (CA). No
   test injects a client or a transport to reach a peer. Every test that sends a request
   therefore runs inside `scripts/peer-suites.sh`. A fixture that needs a peer fails
   outside it with "run scripts/peer-suites.sh <language>", the same sentence
   in all three harnesses. The container runs the
   whole suite of the language: no marker, mode, or build tag separates peer tests from
   the others, so a peer fixture needs no registration. A test that sends nothing
   (codecs, signing, verification, corpus rows of L1 functions) runs anywhere and still
   takes keys, clocks, and rows from the harness. L1 is the trust core, which never
   dials (see [AGENTS.md](../../AGENTS.md)).
2. The SDK keeps its public option to supply your own client. The `own_client` concept
   builds such a client, as a user would, pointed at the peer network. Only the tests
   of that option use it.
3. A test takes a concept from the harness by the name in the vocabulary table. It
   does not declare a fixture, define its own copy, or build one from the primitives.
   The harness holds no switch (ADR-003 rule 2) and does not wrap the SDK's own API,
   codecs, or types.
4. The concept names are the same in the three languages: `snake_case` in Python,
   `camelCase` in TypeScript, and an exported `CamelCase` constructor of package
   `harness` in Go (or of `harness/stack`, which holds what builds on the SDK). The
   name column of the vocabulary table is the contract. A port that needs a different
   name for a concept changes that table first.
5. Delivery uses the language's own mechanism: pytest fixtures from a plugin, vitest
   `test.extend` fixtures, and Go constructors that take `testing.TB`, call
   `tb.Helper()`, and register their teardown with `tb.Cleanup`. Every fixture is per
   test, except Python's `agent` and `keys`, which are immutable and live for the
   session. TypeScript caches a key by its name for the run, and Go derives the key
   again each time.

### 2. Layout

One harness per language, named `harness`:

| Language | Location | Entry points |
|---|---|---|
| Python | `sdk/python/tests/harness/` (a package) | `harness/plugin.py` declares every fixture. `conftest.py` holds `pytest_plugins = ["harness.plugin"]`. A test imports types and builders from `harness` (re-exported by `harness/__init__.py`) and takes fixtures as arguments. |
| TypeScript | `sdk/ts/tests/harness/` | `harness/test.ts` exports `test` (a `test.extend`) and `expect` (with `toBeRefused`). Types and builders come from the module that holds them, such as `./harness/answers.ts` and `./harness/keys.ts`. A test imports `test` from `./harness/test.ts`, never from `vitest`. |
| Go | `sdk/go/internal/harness`, and `sdk/go/internal/harness/stack` for what builds on the SDK | Exported constructors. The package `harness` imports no SDK package, so the SDK's clients, the Exchange and origin peers, the signers, and `Refused` are in `stack`. `vectorio` keeps corpus I/O and corpus rows only. |

Module files inside `harness/` are one per concept, with the same stem in Python and
TypeScript: `peers`, `answers`, `keys`, `agent`, `exchange`, `origin`, `clients`,
`clocks`, `refusals`, `corpus`, `dns`, and `faces` (Python only). A Go file holds one concept
too. Fixture declarations live only in `plugin.py` and `test.ts`.

The following files are not in `harness/`: test modules, `conftest.py`, and data
(`fixtures/` and `expected-failures.json`).

This decision folded the modules that predate it into the concepts:

- The peer modules (`peernet`, `peer-material`, and the listeners) became `peers`.
- The responders and signed peers became `peers` and `answers`.
- The exchange, account, and client harnesses became `exchange`, `clients`, `keys`,
  and `agent`.
- The resolver harness became `origin`, `keys`, and `clocks`.
- In Go, `loopback`, `peernet`, and `trustlegs` became `sdk/go/internal/harness`, and
  the key functions of `vectorio` moved there. `sdk/go/internal/harnessboundary`
  stays.

Some modules hold case data and probes that are not a concept of the vocabulary. They
stay under `harness/`:

- Python: `acceptance`, `replay`, `trust_legs`, `verbs`, `wba01_pending`, `bursts`,
  `quiet_log`, `loopback`, and `proxy`.
- TypeScript: `acceptance`, `client`, `requests`, `trust-legs`, `peernet`,
  `peernet-proxy`, `peer-material`, `loopback`, `doubles`, `edge-sandbox`, `paths`,
  `signed-peer`, `crossfield-instances`, and `wba01-pending`.
- Go: `trustlegs.go`, `basetransport.go`, `globaltransport.go`, `roots.go`,
  `network.go`, `serverlog.go`, `ownoptions.go`, and under `stack/`, `keepguard.go`
  and `guardrefusal.go`.

The modules `trust_legs` (Python), `trust-legs` (TypeScript), and `trustlegs.go` (Go)
hold the cases that run once for each request path that carries the trust parameter.
TypeScript's `peernet` holds the private-CA cases that every one of those cases runs.

The SDKs read no `SKIP_SSRF` or `ALLOW_INSECURE` switch, so no harness holds a helper
that sets one. SSRF stands for server-side request forgery.

### 3. The vocabulary

Section 4 defines `Peer` and the other types. "SDK client" means the SDK's own client
type for the language. The following table lists one row per concept.

| Concept | Python | TypeScript | Go | Gives |
|---|---|---|---|---|
| Peer | fixture `peer` | fixture `peer` | `harness.NewPeer(tb, opts...)` | a `Peer` at `peer.fora.test` |
| Peer of the cast | fixture `peers`, `peers("exchange-a")` | fixture `peers`, `peers("exchange-a")` | `harness.NewPeer(tb, harness.Named("exchange-a"))` | a `Peer` at `exchange-a.fora.test` |
| Answer | `Answer` | `Answer` | `harness.Answer` | what a peer sends back |
| Request (the recorder's record) | `Request` | `Request` | `harness.Request` | one request a peer received |
| Agent | fixture `agent` | fixture `agent` | `harness.TheAgent(tb)` | the fixture agent |
| Keys | fixture `keys`, `keys("exchange-a")`, `keys.from_seed(hex)` | fixture `keys`, `keys("exchange-a")`, `keys.fromSeed(hex)` | `harness.Key(tb, "exchange-a")`, `harness.KeyFromSeed(tb, hex)` | a `KeyPair` |
| Exchange | fixture `exchange` | fixture `exchange` | `stack.NewExchange(tb, opts...)` | an `Exchange` (a `Peer`) |
| Origin | fixture `origin`, `origins` for more than one | fixture `origin`, `origins` for more than one | `stack.NewOrigin(tb, opts...)` | an `Origin` (a `Peer`) |
| Client | fixture `client`, `client(peer, **config)` | fixture `client`, `client(peer, config)` | `stack.NewClient(tb, peer, opts...)`, and `NewBrokerClient`, `NewCatalogClient`, `NewAdminClient` | the SDK client for a peer |
| Own client | fixture `own_client` | fixture `ownClient` | `harness.OwnClient(tb, target, opts...)` | the client a user supplies: an `httpx` client, an undici `Dispatcher`, an `*http.Client` |
| Face | fixtures `face` (runs each test once per face: `async`, `sync`) and `async_face` | none | none | `Face` |
| Clock | fixture `clock` | fixture `clock` | `harness.NewClock(tb, at...)` | a `Clock` |
| DNS name | `dns_name(*answers)`, `times_asked(name)` | `dnsName(...answers)`, `timesAsked(name)` | none | a name of its own that the run's DNS server answers as it spells |
| Blocked target | fixture `blocked` | fixture `blocked` | `harness.NewBlocked(tb, opts...)` | a `Blocked` |
| Refusal | fixture `refused`, `refused("reason")` | `expect(p).rejects.toBeRefused("reason")` | `stack.Refused(tb, err, "reason")` | the refusal error |
| Corpus rows | `@pytest.mark.corpus("id")` and a `row` argument | `test.for(cases("id", rows))`, which names each case by its pointer | `vectorio.Load(path, &rows)`, then `t.Run(vectorio.Pointer(corpus, row), ...)` | rows, each with its pointer as the test id; a row in the expected-failure file is a strict expected failure (Python and TypeScript) |

Some additions exist in one language only:

- Python's `guard_client` is a client over the SDK's SSRF-guarded transport alone, for
  the suites of the guard itself.
- Python's `reserved_name` runs a test once for each name in the hosts file that maps
  to a reserved address, after the test shows that the name resolves there. TypeScript
  reads the same names as `RESERVED_NAMES`.
- Python's `host_timezone` sets the process's time zone for the rest of the test.
- Python's `wba01` observes the Web Bot Auth -01 rows that the port does not meet.
- TypeScript's `peers` returns an `Exchange` for `exchange`, `exchange-a`, and
  `exchange-b`.
- Go's `harness.OnPort443` serves a peer on port 443 of its name, for the profile 1.1
  rule that keeps a key directory's revocation list on the directory's origin. The peers
  on port 443 share one listener that routes by name, so a test that takes one does not
  call `t.Parallel`.

"Recorder" is not a separate concept: a peer records, and its record is
`peer.requests`.

### 4. The types

This section gives method names in Python. TypeScript uses `camelCase`, and Go uses
exported methods of the same words (`peer.Route`, `peer.Only`). A TypeScript call that
waits returns a promise.

**`Answer`** is a status, header fields, and a body that is always bytes. A header name
may repeat, and names compare without regard to case. Named constructors decide the
encoding, so no code infers it:

- `Answer.json(value, status=200, headers=())`
- `Answer.bytes(body=b"", status=200, headers=())`
- `Answer.redirect(location, status=302)`
- `Answer.stall(after=b"")` (sends `after`, then holds the connection open)
- `Answer.reset()` (closes the connection with no response)

In TypeScript, `answer.response()` renders a `Response` for the L1 parsers that take
one, so a test never builds a `Response`. Each language adds what its tests need to
the named constructors: Python's `with_headers`, TypeScript's
`Answer.unauthenticated(reason, members)`, and Go's `WithStatus`, `WithHeader`,
`WithDeclaredLength`, `WithoutContentType`, and `After`.

**`Request`** is a record with the following members:

- `method`, `path`, `query`, and `url` (the full URL as sent)
- `headers` (a list of name and value pairs, with lowercase names) and `body` (bytes)
- `header(name)`: the first value of a field. Python's `header_all(name)` and
  TypeScript's `headerAll(name)` give every value.
- `json()`: the decoded body
- `verdict`: the server-side verifier's result, set only after `peer.verify_with`

**`Peer`** serves Transport Layer Security (TLS) on the peer network at
`<name>.fora.test`. It has the following members:

- `url`, `url_for(path)`, `host` (the name and the port)
- `trust`: the value that the SDK's trust parameter takes (Python `verify=`,
  TypeScript `ca`, Go `RootCAs`). Python's `capath_trust` is the same CA as the roots
  of a `capath` directory.
- `answer(Answer)`: the answer to every path
- `route(path, Answer | fn(Request) -> Answer)`: the answer to one path, over `answer`
- `requests`: every `Request`, in order
- `only()`: the single request, failing on any other count
- `hits(path)`: how many requests the peer received for `path`
- `hold(path)` (Python): a gate that holds each request for `path` until the test
  opens it, so a test sees a request in flight
- `connections`, `handshakes`: counts, for the tests that assert that nothing dialed
  or that check what the peer and client negotiated
- `verify_with(resolver)`: verify each request with the SDK's server-side verifier and
  keep the result on the `Request`

A peer with no `answer` or `route` answers 404 with an empty body. A path without a
route falls back to `answer`.

**`KeyPair`** has `private`, `public`, `thumbprint`, `jwk` (a JSON Web Key), `signer`,
and `sign`. Python adds `seed` and `x`. `keys(name)` seeds from the SHA-256 hash of
`name`, so two names never share a key. `keys.from_seed(hex)` is the only place where
a seed becomes a key, and a corpus row that pins a key uses it. Python's
`keys.unsigned(name)` is a key that no served directory is signed by, though the
directory lists it.

**`Agent`** has `keys` (a `KeyPair`), `key_id`, `directory_url`, `requester` (the
requester record that the SDK sends), and `signer`. `agent.directory_on(peer)` makes
`peer` serve the agent's signed Web Bot Auth (WBA) directory (TypeScript
`directoryOn`). The agent's key is `keys("agent")`, and no corpus row may depend on
its seed. The `agent` entry of `sdk/parity/peer-network.json` holds the agent's host
(which no peer serves), its keyid (`agent.v1`, which TypeScript uses where a test does
not sign under the key's thumbprint), and its requester id. Each harness reads them
from there.

**`Exchange`** is a `Peer` with the discover, execute, report, and content routes of
the SDK's exchange service. It signs under `keys(<its name>)`. `exchange.offer(id)`
returns an `IssuedOffer(offer, verified, public_key)`, so a test compares the key that
signed the offer and never derives the key again.

**`Origin`** is a `Peer` that serves the well-known documents. `origin.directory(doc)`,
`origin.manifest(doc)`, `origin.revocations(doc)`, and `origin.jwks(doc)` each take a
document value or an `Answer` (to serve a malformed document). Python's
`origin.license(doc)` serves the license document. The document builders are
`wba_directory(keys, revocation_url=None)`, `jwks(entries)`,
`revocations(as_of, revoked)`, and `manifest(endpoint=None, ver=...)`. Each returns the
parsed value, never text, and `Answer.json` serves it.

**`client(peer, **config)`** builds the SDK client with the peer's trust and the
agent's identity. `config` is `role` and any SDK config field under its SDK name. The
roles are `"agent"` (the default), `"broker"`, `"admin"`, and `"catalog"` in Python and
TypeScript. Python also has `"account"`, a client whose verbs route by their request's
`exchange`; TypeScript has no `account` role. In Go, the role is the constructor
(`stack.NewClient`, `NewBrokerClient`, `NewCatalogClient`, and `NewAdminClient`), and
the test passes an SDK option as `foraconnect.ClientOption`. In Python, the client is
the face's class, so a test that takes `face` runs once for each face and calls
through `face.run(call)`, the only place that runs a coroutine. A face is one of the
two call styles of the Python SDK, `async` and `sync`.

**`Clock`** starts at 2026-05-01T12:00:00Z unless `at` is given. It has `now()`,
`unix()`, `advance(duration)`, and `wall()`. Python and TypeScript add `set(at)`, which
moves the clock to an instant, and a timer on the clock (`after(delay)`). In
TypeScript, `now` and `unix` are fields, and a duration is in milliseconds. A test
passes the method whose type an SDK clock parameter takes. `wall()` returns the real
clock, for the test of a nil clock's default. It is the only read of the wall clock in
a test run. A Go test of that default that sends nothing runs inside `synctest.Test`
instead.

**`Blocked`** is a loopback address that the guard refuses. It has `url` and `host`.
Python also has `https_url` and `refusal`, the message that the guard gives for this
address. `Blocked` fails its test at teardown if it saw a connection. A Go test of a
client that is built without the guard by design says so with `Dialled`. Tests cover
the guard's refusals of a reserved address that a host name resolves to through the
reserved names of section 5, and through the names of the run's DNS server. A check that
asserts an absence carries a positive control (ADR-003).

**DNS name** is a name of the zone `dns_zone` of `sdk/parity/peer-network.json`, which
the DNS server of the run answers (`scripts/peer-dns.py`). The name spells its answer:
addresses, `NO_ADDRESS`, or `NO_ANSWER`. The suite's container takes that server as its
nameserver, so the SDK resolves the name through the platform's resolver and no test
patches one. `times_asked` gives how many times the server was asked for the name. A DNS
record holds no IPv6 zone, and the platform resolver of the suite images reads no zoned
address from a hosts file, so no name is answered with one. Go has no such concept.

**Refusal**: `refused(reason)` matches the typed refusal error of the SDK and its
reason token (`sdk/parity/reasons.json`). A different reason fails the test. Python
builds it on `pytest.raises(..., check=...)`, TypeScript on `expect.extend`, and Go on
`errors.As`. Python's matcher takes `refused(reason, error=...)` for an error type
other than a client call's `CallError`.

### 5. The cast

The cast is the set of named hosts of the peer network. `sdk/parity/peer-network.json`
lists them once, and `scripts/peer-suites.sh` reads the file. The run's leaf
certificate names every host of the cast as a Domain Name System (DNS) name, with no IP
address: `peer`, `lists.peer`, `exchange`, `exchange-a`, `exchange-b`, `broker`,
`agent`, `publisher`, and `publisher-b`, each under `fora.test`. `lists.peer` is a
subdomain of `peer`, for the tests that a rule comparing hosts exactly refuses a
subdomain. `publisher-b` is a second publisher's site, for the tests in which two sites
share one issuer. The container's
hosts file maps each of them to the container's own address. `peers(name)` takes one of these names and nothing else.
A harness fails when the leaf does not name the host that the test asks for.

The same file lists the reserved names, each under `fora.test` too: `private-10`,
`private-192`, `metadata`, `unique-local`, and `link-local6`. The hosts file maps them
to `10.0.0.5`, `192.168.1.10`, `169.254.169.254`, `fd00::1`, and `fe80::1`, and no peer
listens there. So the guard's name-based refusals have a name that resolves to a
refused address. The TypeScript harness reads them as `RESERVED_NAMES`, and the Go harness
as `harness.ReservedHost`. The leaf does
not name them, because nothing connects.

## Consequences

- A test file shrinks to its subject: it names a fixture and asserts.
- The SDK's guard stays on in every test that sends a request.
- Adding a concept means changing the vocabulary table in the same change, in all three
  languages, or recording in the table why a language has none (as for `face`).
- Each linter refuses the primitives in test files outside `harness/`, and each message
  names the concept to take.
