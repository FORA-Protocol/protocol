# Architecture decisions

Each file records one decision about how this repository is built and checked:
the context, the decision, and what enforces it. Decisions about the wire format
itself are in [`../design-history.md`](../design-history.md).

| Decision | Subject |
|---|---|
| [ADR-001](adr-001-agent-instructions-and-quality-gates.md) | Written instructions for contributors and agents, and shrink-only quality gates |
| [ADR-002](adr-002-conformance-corpora.md) | The conformance-corpus contract |
| [ADR-003](adr-003-sdk-test-suites.md) | How the SDK test suites are written |
| [ADR-004](adr-004-sdk-api-gates.md) | The SDKs' public API is gated against breaking changes |

## Decisions of the reference implementation

The SDKs and the documentation cite some decisions of the reference implementation,
[FORA-Protocol/reference-implementation](https://github.com/FORA-Protocol/reference-implementation/tree/v1.1.0),
as "reference-implementation ADR-NNN". Each links that repository's file, and all of
them name one release: the release this repository cites, which the private-reference
gate reads from these links.
Its numbering is its own: its ADR-001 to ADR-004 are not the files above.

| Decision | Subject |
|---|---|
| [ADR-009](https://github.com/FORA-Protocol/reference-implementation/blob/v1.1.0/docs/architecture/adr-009-identity-boundary.md) | Identity boundary: Exchange vs billing |
| [ADR-013](https://github.com/FORA-Protocol/reference-implementation/blob/v1.1.0/docs/architecture/adr-013-agent-key-presentation-offline-binding.md) | Agent-key presentation for offline delivery-URL binding |
| [ADR-014](https://github.com/FORA-Protocol/reference-implementation/blob/v1.1.0/docs/architecture/adr-014-universal-licensing-core.md) | Universal licensing core |
| [ADR-019](https://github.com/FORA-Protocol/reference-implementation/blob/v1.1.0/docs/architecture/adr-019-error-response-contract.md) | Proto-defined error and response contract |
| [ADR-020](https://github.com/FORA-Protocol/reference-implementation/blob/v1.1.0/docs/architecture/adr-020-fora-sdk-layered-libraries.md) | FORA SDK: layered protocol libraries, co-located with the contract |
