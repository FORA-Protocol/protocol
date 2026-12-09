# SDK API-Surface Parity Matrix (go · python · ts)

<!-- GENERATED FILE — DO NOT EDIT BY HAND.
     Source of truth:
       • API surface   — sdk/parity/symbol-map.json
                          (enforced against live exports by
                           sdk/python/tests/test_api_surface_parity.py)
       • Vector replay  — the corpora sdk/parity/corpora.json lists (enforced by
                          gate-corpus-contract.sh)
     Regenerate:  python3 scripts/gen-parity-matrix.py
     Drift-gated by make proto. Narrative/rationale: docs/design-history.md. -->

Go is the oracle (`sdk/go/{helpers,resolvers,core,connect,connectserver,profiles/music}`); Python and TS mirror it. This document is **generated** from the same two artifacts CI already enforces against the code, so it cannot drift from the real surface — a mismatch fails the API-surface gate or the corpus-contract gate before it can reach this file.

**At a glance:** 197 symbols at cross-language parity · 87 documented divergences · 281 Go-idiomatic exclusions · 56 conformance corpora, each tri-replayed.

Layering (L1 pure trust core vs L2 I/O resolvers), the SSRF transport-wiring invariant, and naming conventions are recorded in [`design-history.md`](./design-history.md).

## API surface — parity per Go public symbol

Legend: a name = the public face in that language · `—` = intentionally none (see Documented divergences). Every row here is at parity by construction: the gate rejects a mapped name that is absent from the live surface.

### helpers — L1 pure primitives (crypto, canonicalization, money, scopes, license terms)

| Go | python | ts |
|---|---|---|
| `AcceptSignature` | `accept_signature` | `acceptSignature` |
| `AcceptSignatureHeader` | `AcceptSignatureHeader` | `AcceptSignatureHeader` |
| `AcceptanceSignatureAlgorithm` | `ACCEPTANCE_SIGNATURE_ALGORITHM` | `ACCEPTANCE_SIGNATURE_ALGORITHM` |
| `AgentKeyHeader` | `AGENT_KEY_HEADER` | `AGENT_KEY_HEADER` |
| `AppendSignature` | `append_signature` | `appendSignature` |
| `ApplyScopes` | `apply_scopes` | `applyScopes` |
| `AudienceVerdict` | `AudienceVerdict` | `AudienceVerdict` |
| `BareDomainPattern` | `BARE_DOMAIN_PATTERN` | `bareDomainPattern` |
| `CanonicalAcceptanceBytes` | `jcs_acceptance_payload` | `acceptancePayload` |
| `CanonicalOfferBytes` | `canonical_offer_payload` | `canonicalOfferPayload` |
| `CanonicalRequestAcceptanceBytes` | `jcs_request_acceptance_payload` | `requestAcceptancePayload` |
| `CanonicalRestrictionToken` | `canonical_restriction_token` | `canonicalRestrictionToken` |
| `CanonicalizeMoney` | `canonicalize_money` | `canonicalizeMoney` |
| `CatalogRejectionDetail` | `catalog_rejection_detail` | `catalogRejectionDetail` |
| `CheckAudience` | `check_audience` | `checkAudience` |
| `CheckHTTPSOrigin` | `check_https_origin` | `checkHttpsOrigin` |
| `CheckMeteredEstimate` | `check_metered_estimate` | `checkMeteredEstimate` |
| `CheckOfferTermsUnpriced` | `check_offer_terms_unpriced` | `checkOfferTermsUnpriced` |
| `CheckRegistrationData` | `check_registration_data` | `checkRegistrationData` |
| `CheckStrict` | `check_strict` | `checkStrict` |
| `CheckWellKnownManifestVersion` | `manifest_version_refusal` | `manifestVersionRefusal` |
| `CompileRegistrationSchema` | `compile_registration_schema` | `compileRegistrationSchema` |
| `ConnectProtocolVersion` | `ConnectProtocolVersion` | `ConnectProtocolVersion` |
| `ConnectProtocolVersionHeader` | `ConnectProtocolVersionHeader` | `ConnectProtocolVersionHeader` |
| `ContentDigest` | `content_digest` | `contentDigest` |
| `ContentRulesHeader` | `ContentRulesHeader` | `ContentRulesHeader` |
| `ContentTypeJSON` | `ContentTypeJSON` | `ContentTypeJSON` |
| `ContentTypeProto` | `ContentTypeProto` | `ContentTypeProto` |
| `DefaultKeyValidity` | `DEFAULT_KEY_VALIDITY` | `DEFAULT_KEY_VALIDITY_MS` |
| `DirectoryDocument` | `directory_document` | `directoryDocument` |
| `DirectoryResponseSignature` | `DirectoryResponseSignature` | `DirectoryResponseSignature` |
| `DirectoryResponseTag` | `DirectoryResponseTag` | `DirectoryResponseTag` |
| `DirectoryResponseWindow` | `DirectoryResponseWindow` | `DirectoryResponseWindow` |
| `DiscoveryHint` | `DiscoveryHint` | `DiscoveryHint` |
| `DisputeFailureDetail` | `dispute_failure_detail` | `disputeFailureDetail` |
| `DomainVerificationFailureDetail` | `domain_verification_failure_detail` | `domainVerificationFailureDetail` |
| `EntryVerdict` | `EntryVerdict` | `EntryVerdict` |
| `ErrManifestVersionRefused` | `ManifestVersionRefusedError` | `ManifestVersionRefused` |
| `ErrStrictViolation` | `StrictViolationError` | `StrictViolation` |
| `ErrUnknownKey` | `UnknownKeyError` | `UnknownKey` |
| `ExchangeHeader` | `ExchangeHeader` | `ExchangeHeader` |
| `FormatMoney` | `format_money` | `formatMoney` |
| `GenerateKey` | `generate_key` | `generateKey` |
| `HashURL` | `hash_url` | `hashUrl` |
| `HintAgreement` | `HintAgreement` | `HintAgreement` |
| `HintState` | `HintState` | `HintState` |
| `HostAnchored` | `host_anchored` | `hostAnchored` |
| `HostOf` | `host_of` | `hostOf` |
| `IsBareDomain` | `is_bare_domain` | `isBareDomain` |
| `IsBareHost` | `is_bare_host` | `isBareHost` |
| `IsMeteredOffer` | `is_metered_offer` | `isMeteredOffer` |
| `IsSafeSchemaPattern` | `is_safe_schema_pattern` | `isSafeSchemaPattern` |
| `KeyResolver` | `KeyResolver` | `RequestKeyResolver` |
| `KnownRestrictionToken` | `known_restriction_token` | `knownRestrictionToken` |
| `MaxBareDomainLen` | `MAX_BARE_DOMAIN_LEN` | `maxBareDomainLen` |
| `MaxRegistrationDataBytes` | `MAX_REGISTRATION_DATA_BYTES` | `maxRegistrationDataBytes` |
| `MaxRegistrationDataDepth` | `MAX_REGISTRATION_DATA_DEPTH` | `maxRegistrationDataDepth` |
| `MaxRegistrationDataMembers` | `MAX_REGISTRATION_DATA_MEMBERS` | `maxRegistrationDataMembers` |
| `MaxRegistrationFieldErrorPathLen` | `MAX_REGISTRATION_FIELD_ERROR_PATH_LEN` | `maxRegistrationFieldErrorPathLen` |
| `MaxRegistrationFieldErrorTextLen` | `MAX_REGISTRATION_FIELD_ERROR_TEXT_LEN` | `maxRegistrationFieldErrorTextLen` |
| `MaxRegistrationFieldErrors` | `MAX_REGISTRATION_FIELD_ERRORS` | `maxRegistrationFieldErrors` |
| `MaxRegistrationSchemaBytes` | `MAX_REGISTRATION_SCHEMA_BYTES` | `maxRegistrationSchemaBytes` |
| `MaxRegistrationSchemaDepth` | `MAX_REGISTRATION_SCHEMA_DEPTH` | `maxRegistrationSchemaDepth` |
| `MaxRegistrationSchemaEvaluations` | `MAX_REGISTRATION_SCHEMA_EVALUATIONS` | `maxRegistrationSchemaEvaluations` |
| `MaxRegistrationSchemaRefHops` | `MAX_REGISTRATION_SCHEMA_REF_HOPS` | `maxRegistrationSchemaRefHops` |
| `MaxSignatureLifetime` | `MAX_SIGNATURE_LIFETIME` | `MAX_SIGNATURE_LIFETIME` |
| `NewIdempotencyKey` | `generate_idempotency_key` | `generateIdempotencyKey` |
| `NormalizeLicenseTerm` | `normalize_license_term` | `normalizeLicenseTerm` |
| `NormalizeResourceEntry` | `normalize_resource_entry` | `normalizeResourceEntry` |
| `NormalizeScopes` | `normalize_scopes` | `normalizeScopes` |
| `OfferSignatureAlgorithm` | `OFFER_SIGNATURE_ALGORITHM` | `OFFER_SIGNATURE_ALGORITHM` |
| `ParseDiscoveryHint` | `parse_discovery_hint` | `parseDiscoveryHint` |
| `ParseMoney` | `parse_money` | `parseMoney` |
| `PoPAcceptSignature` | `POP_ACCEPT_SIGNATURE` | `POP_ACCEPT_SIGNATURE` |
| `PoPOptions` | `PoPOptions` | `SignInboundOptions` |
| `ProtocolVersion` | `ProtocolVersion` | `ProtocolVersion` |
| `Reason` | `reason` | `reason` |
| `ReconcileDiscoveryHint` | `reconcile_discovery_hint` | `reconcileDiscoveryHint` |
| `RefusalError` | `RefusalError` | `RefusalError` |
| `RefusalReason` | `refusal_reason` | `refusalReason` |
| `RegistrationDataVerdict` | `RegistrationDataVerdict` | `RegistrationDataVerdict` |
| `RegistrationFailureDetail` | `registration_failure_detail` | `registrationFailureDetail` |
| `RegistrationSchema` | `RegistrationSchema` | `RegistrationSchema` |
| `RegistrationSchemaDialect` | `REGISTRATION_SCHEMA_DIALECT` | `registrationSchemaDialect` |
| `RequestAuthFailureDetail` | `request_auth_failure_detail` | `requestAuthFailureDetail` |
| `RequestIDHeader` | `RequestIDHeader` | `RequestIDHeader` |
| `RetrievalAuthFailureDetail` | `retrieval_auth_failure_detail` | `retrievalAuthFailureDetail` |
| `RuleObligationOtherRequiresDetail` | `RULE_OBLIGATION_OTHER_REQUIRES_DETAIL` | `RULE_OBLIGATION_OTHER_REQUIRES_DETAIL` |
| `RulePricingUnitRegistered` | `RULE_PRICING_UNIT_REGISTERED` | `RULE_PRICING_UNIT_REGISTERED` |
| `RuleQuotaMetricRegistered` | `RULE_QUOTA_METRIC_REGISTERED` | `RULE_QUOTA_METRIC_REGISTERED` |
| `RuleRestrictionCanonicalDisjoint` | `RULE_RESTRICTION_CANONICAL_DISJOINT` | `RULE_RESTRICTION_CANONICAL_DISJOINT` |
| `RuleRestrictionTokenRegistered` | `RULE_RESTRICTION_TOKENS_REGISTERED` | `RULE_RESTRICTION_TOKEN_REGISTERED` |
| `RuleViolation` | `RuleViolation` | `RuleViolation` |
| `RuleWarning` | `RuleWarning` | `RuleWarning` |
| `SchemaVerdict` | `SchemaVerdict` | `SchemaVerdict` |
| `ScopeCovers` | `scope_covers` | `scopeCovers` |
| `ScopesCover` | `scopes_cover` | `scopesCover` |
| `ScopesSubset` | `scopes_subset` | `scopesSubset` |
| `SignAgentBinding` | `sign_agent_binding` | `signInbound` |
| `SignDirectoryResponse` | `sign_directory_response` | `signDirectoryResponse` |
| `SignOffer` | `sign_offer_jcs` | `signOffer` |
| `SignOfferAcceptance` | `sign_offer_acceptance_jcs` | `signOfferAcceptance` |
| `SignOptions` | `SignOptions` | `SignRequestOptions` |
| `SignRequest` | `sign_request` | `signRequest` |
| `SignRequestAcceptance` | `sign_request_acceptance_jcs` | `signRequestAcceptance` |
| `SignURLEd25519` | `sign_ed25519_signed_url` | `signEd25519SignedUrl` |
| `SignatureAgentHeader` | `SignatureAgentHeader` | `SignatureAgentHeader` |
| `StaticKeyResolver` | `StaticKeyResolver` | `StaticKeyResolver` |
| `Thumbprint` | `thumbprint` | `thumbprint` |
| `TransactionDenialDetail` | `transaction_denial_detail` | `transactionDenialDetail` |
| `UsageReportRejectionDetail` | `usage_report_rejection_detail` | `usageReportRejectionDetail` |
| `ValidateIdempotencyKey` | `validate_idempotency_key` | `validateIdempotencyKey` |
| `ValidateLicenseTerm` | `validate_license_term` | `validateLicenseTerm` |
| `ValidateResourceEntry` | `validate_resource_entry` | `validateResourceEntry` |
| `ValidationRuleIDs` | `cross_field_rule_ids` | `crossFieldRuleIds` |
| `VerifyAgentBinding` | `verify_agent_binding` | `verifyAgentBinding` |
| `VerifyDirectoryResponse` | `verify_directory_response` | `verifyDirectoryResponse` |
| `VerifyMultisigRequest` | `verify_multisig_request_server` | `verifyMultisigRequestServer` |
| `VerifyOfferAcceptance` | `verify_offer_acceptance_jcs` | `verifyOfferAcceptance` |
| `VerifyRequest` | `verify_request` | `verifyRequestServer` |
| `VerifyRequestAcceptance` | `verify_request_acceptance_jcs` | `verifyRequestAcceptance` |
| `VerifyURLEd25519` | `verify_ed25519_signed_url` | `verifyEd25519SignedUrl` |
| `WBATag` | `WBATag` | `WBATag` |
| `WellKnownManifestVersion` | `WellKnownManifestVersion` | `WellKnownManifestVersion` |
| `WellKnownPath` | `WellKnownPath` | `WellKnownPath` |

### resolvers — L2 I/O (key/endpoint resolution, active-key, SSRF-guarded fetch)

| Go | python | ts |
|---|---|---|
| `ActiveEd25519Key` | `active_ed25519_key` | `activeEd25519Key` |
| `ActiveEd25519KeyScreened` | `active_ed25519_key_screened` | `activeEd25519KeyScreened` |
| `ActiveEd25519KeyWithExpiry` | `active_ed25519_key_with_expiry` | `activeEd25519KeyWithExpiry` |
| `ActiveEd25519KeyWithExpiryScreened` | `active_ed25519_key_with_expiry_screened` | `activeEd25519KeyWithExpiryScreened` |
| `CachedOfferKeyResolver` | `CachedOfferKeyResolver` | `CachedOfferKeyResolver` |
| `Content` | `Content` | `Content` |
| `DefaultContentTimeout` | `DEFAULT_CONTENT_TIMEOUT_SEC` | `DEFAULT_CONTENT_TIMEOUT_MS` |
| `DefaultMaxContentBytes` | `DEFAULT_MAX_CONTENT_BYTES` | `DEFAULT_MAX_CONTENT_BYTES` |
| `Document` | `Document` | `Document` |
| `ErrDigestMismatch` | `DigestMismatchError` | `DigestMismatch` |
| `ErrDirectoryUnavailable` | `DirectoryUnavailableError` | `DirectoryUnavailable` |
| `ErrDocumentNotFound` | `DocumentNotFoundError` | `DocumentNotFound` |
| `ErrEndpointRefused` | `EndpointRefusedError` | `EndpointRefused` |
| `ErrExchangeNotPermitted` | `ExchangeNotPermittedError` | `ExchangeNotPermitted` |
| `ErrKeyExpired` | `KeyExpiredError` | `KeyExpired` |
| `ErrKeyRevoked` | `KeyRevokedError` | `KeyRevoked` |
| `ErrManifestNotExchange` | `ManifestNotExchangeError` | `ManifestNotExchange` |
| `ErrManifestUnusable` | `ManifestUnusableError` | `ManifestUnusable` |
| `ErrManifestVersionRefused` | `ManifestVersionRefusedError` | `ManifestVersionRefused` |
| `ErrMediaTypeRefused` | `MediaTypeRefusedError` | `MediaTypeRefused` |
| `ErrNoEndpoint` | `NoEndpointError` | `NoEndpoint` |
| `ErrRedirectRefused` | `RedirectRefusedError` | `RedirectRefused` |
| `ErrRevocationUnevaluated` | `RevocationUnevaluatedError` | `RevocationUnevaluated` |
| `ErrUnknownKey` | `UnknownKeyError` | `UnknownKey` |
| `LicenseDocument` | `LicenseDocument` | `LicenseDocument` |
| `ManifestMediaType` | `MANIFEST_MEDIA_TYPE` | `MANIFEST_MEDIA_TYPE` |
| `NewGuardedClient` | `guarded_client` | `createGuardedFetch` |
| `NewGuardedClientWithRootCAs` | `guarded_client` | `createGuardedFetch` |
| `ReadLicenseDocument` | `read_license_document` | `readLicenseDocument` |
| `ReadManifest` | `read_manifest` | `readManifest` |
| `ReadRevocationList` | `read_revocation_list` | `readRevocationList` |
| `ReadWBADirectory` | `read_wba_directory` | `readWBADirectory` |
| `RegistrationRequirements` | `RegistrationRequirements` | `RegistrationRequirements` |
| `SSRFGuard` | `ssrf_guard` | `ssrfGuard` |
| `WBADirectoryMediaType` | `WBA_DIRECTORY_MEDIA_TYPE` | `WBA_DIRECTORY_MEDIA_TYPE` |
| `WBADirectoryPath` | `WBA_DIRECTORY_PATH` | `WBA_DIRECTORY_PATH` |
| `WBADirectoryURL` | `wba_directory_url` | `wbaDirectoryURL` |
| `WBAKeyResolver` | `WBAKeyResolver` | `WBAKeyResolver` |
| `WBAKeyResolverOptions` | `WBAKeyResolverOptions` | `WBAKeyResolverOptions` |
| `WellKnownEndpointResolver` | `WellKnownEndpointResolver` | `WellKnownEndpointResolver` |
| `WellKnownKeyResolver` | `WellKnownKeyResolver` | `WellKnownKeyResolver` |
| `WellKnownRequirementsReader` | `WellKnownRequirementsReader` | `WellKnownRequirementsReader` |

### core — L2 composition (verifier, signing transport, windows, replay)

| Go | python | ts |
|---|---|---|
| `ClockWindow` | `clock_window` | `clockWindow` |
| `DiscoveryResult` | `DiscoveryResult` | `DiscoveryResult` |
| `MonotonicWindow` | `monotonic_window` | `monotonicWindow` |
| `NewSigningTransport` | `SigningTransport` | `createSigningTransport` |
| `OfferGroupResult` | `OfferGroupResult` | `OfferGroupResult` |
| `RejectedOffer` | `RejectedOffer` | `RejectedOffer` |
| `ReplayStore` | `ReplayStore` | `ReplayStore` |
| `RequestIDHeader` | `RequestIDHeader` | `RequestIDHeader` |
| `Result` | `Result` | `Result` |
| `SignerSource` | `SignerSource` | `SignerSource` |
| `SigningTransportFor` | `signing_transport_for` | `signingTransportFor` |
| `VerifiedOffer` | `VerifiedOffer` | `VerifiedOffer` |
| `Verifier` | `Verifier` | `Verifier` |
| `Window` | `Window` | `Window` |

### connect — Connect client + interceptors

| Go | python | ts |
|---|---|---|
| `AdminClient` | `AdminClient` | `AdminClient` |
| `BrokerClient` | `BrokerClient` | `BrokerClient` |
| `CallError` | `CallError` | `ForaCallError` |
| `CallErrorKind` | `CallErrorKind` | `CallErrorKind` |
| `CatalogClient` | `CatalogClient` | `CatalogClient` |
| `Client` | `Client` | `Client` |
| `DefaultCallTimeout` | `DEFAULT_CALL_TIMEOUT_SEC` | `DEFAULT_CALL_TIMEOUT_MS` |
| `DefaultMaxRPCReadBytes` | `DEFAULT_MAX_RPC_READ_BYTES` | `DEFAULT_MAX_RPC_READ_BYTES` |
| `EndpointResolver` | `EndpointResolver` | `EndpointResolver` |
| `ErrorDetailFrom` | `error_detail_from` | `errorDetailFrom` |
| `RegistrationRequirementsReader` | `RegistrationRequirementsReader` | `RegistrationRequirementsReader` |

### connectserver — server-verify handler binding

| Go | python | ts |
|---|---|---|
| `RejectReason` | `RejectReason` | `RejectReason` |

### profiles/music — the fora-music-v1 extension profile type

| Go | python | ts |
|---|---|---|
| `Contributor` | `Contributor` | `Contributor` |
| `Music` | `Music` | `Music` |
| `ProfileID` | `PROFILE_ID` | `ProfileID` |
| `Publisher` | `Publisher` | `Publisher` |

## Documented divergences & DECISIONs

Deliberate, reason-backed asymmetries. The allowlist is **shrink-only** — a new undocumented gap cannot ship green. Each entry's rationale is the `allowlist_reason` from the symbol map; DECISION anchors are cross-checked by `test_api_surface_parity.py`.

### Architectural DECISIONs

- **DECISION — delegation verifier.** Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them _(symbols: `helpers.DelegationClockLeeway`, `helpers.DelegationError`, `helpers.DelegationFailure`, `helpers.DelegationInput`, `helpers.DelegationTokenType`, `helpers.ErrDelegationInvalid`, `helpers.MaxDelegationChainDepth`, `helpers.MaxDelegationNumericDate`, `helpers.MaxDelegationTokenBytes`, `helpers.TrustedIssuer`, `helpers.VerifiedDelegation`, `helpers.VerifyDelegation`)_
- **DECISION — entitlement helpers.** Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. _(symbols: `connect.EntitlementClient`, `connect.EntitlementStore`, `connect.IssuerRecord`, `connect.NewEntitlementClient`, `connect.NewIdentifiedBrokerClient`, `connect.NewMemoryEntitlementStore`, `connect.NewRenewer`, `connect.RenewResult`, `connect.Renewer`, `connect.RenewerConfig`, `connect.WithCallRequester`, `connectserver.EntitlementIssuer`, `connectserver.NewEntitlementServiceHandler`, `helpers.BrokerCheck`, `helpers.CheckExecutionHolder`, `helpers.CheckPresentationAtBroker`, `helpers.CheckReason`, `helpers.CheckReceivedEntitlement`, `helpers.DelegationCheck`, `helpers.DelegationResult`, `helpers.Entitlement`, `helpers.EntitlementEndpoint`, `helpers.EntitlementOutcome`, `helpers.EntitlementSigningKey`, `helpers.EntitlementTokenType`, `helpers.ErrKeyOutsideWindow`, `helpers.ErrKeyRevoked`, `helpers.ErrNoEntitlementEndpoint`, `helpers.ExecutionCheck`, `helpers.Host`, `helpers.HostFromOrigin`, `helpers.IssuerEndpoint`, `helpers.IssuerVerdict`, `helpers.KeySource`, `helpers.LicenseEndsAt`, `helpers.MaxPackedEntitlements`, `helpers.MayIssueFor`, `helpers.MintEntitlement`, `helpers.OnOrigin`, `helpers.OutermostSigner`, `helpers.PackPresentation`, `helpers.ParseEntitlementEndpoint`, `helpers.ParseHTTPSURL`, `helpers.ParseHost`, `helpers.Presentation`, `helpers.PresentationTokenType`, `helpers.ReceiptCheck`, `helpers.Term`, `helpers.TermCovered`, `helpers.VerificationKey`, `helpers.VerifiedEntitlement`, `helpers.VerifyPresentation`, `resolvers.DiscoverIssuer`, `resolvers.EntitlementKeyDirectoryMediaType`, `resolvers.EntitlementKeyDirectoryPath`, `resolvers.EntitlementKeyResolver`, `resolvers.EntitlementKeyResolverOptions`, `resolvers.IssuerDiscovery`, `resolvers.NewEntitlementKeyResolver`)_
- **DECISION — full Connect handler binding.** Go-only full Connect Broker handler binding — OPEN DECISION in docs/sdk-parity-matrix.md _(symbols: `connectserver.NewBrokerServiceHandler`, `connectserver.NewCatalogServiceHandler`, `connectserver.NewExchangeServiceHandler`)_

### Mapped symbols with an intentional per-language gap

| Go symbol | python | ts | rationale |
|---|---|---|---|
| `connect.EntitlementClient` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connect.EntitlementStore` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connect.IssuerRecord` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connect.NewAdminClient` | — | `createAdminClient` | Go NewX factory folds into the Python class constructor (AdminClient(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the create* object-factory prefix. |
| `connect.NewBrokerClient` | — | `createBrokerClient` | Go NewX factory folds into the Python class constructor (BrokerClient(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the create* object-factory prefix. |
| `connect.NewCatalogClient` | — | `createCatalogClient` | Go NewX factory folds into the Python class constructor (CatalogClient(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the create* object-factory prefix. |
| `connect.NewClient` | — | `createClient` | Go NewX factory folds into the Python class constructor (Client(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the create* object-factory prefix. |
| `connect.NewEntitlementClient` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connect.NewIdentifiedBrokerClient` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connect.NewMemoryEntitlementStore` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connect.NewRenewer` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connect.RenewResult` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connect.Renewer` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connect.RenewerConfig` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connect.WithCallRequester` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connectserver.EntitlementIssuer` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connectserver.NewBrokerServiceHandler` | — | — | Go-only full Connect Broker handler binding — OPEN DECISION in docs/sdk-parity-matrix.md |
| `connectserver.NewCatalogServiceHandler` | — | — | Go-only full Connect Catalog handler binding — OPEN DECISION in docs/sdk-parity-matrix.md |
| `connectserver.NewEntitlementServiceHandler` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `connectserver.NewExchangeServiceHandler` | — | — | Go-only full Connect Exchange handler binding — OPEN DECISION in docs/sdk-parity-matrix.md |
| `core.NewVerifier` | — | `createVerifier` | Go NewVerifier factory folds into the Python class constructor (Verifier(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the createVerifier factory. |
| `helpers.BrokerCheck` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.CheckExecutionHolder` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.CheckPresentationAtBroker` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.CheckReason` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.CheckReceivedEntitlement` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.DelegationCheck` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.DelegationClockLeeway` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.DelegationError` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.DelegationFailure` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.DelegationInput` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.DelegationResult` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.DelegationTokenType` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.Entitlement` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.EntitlementEndpoint` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.EntitlementOutcome` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.EntitlementSigningKey` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.EntitlementTokenType` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.ErrDelegationInvalid` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.ErrKeyOutsideWindow` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.ErrKeyRevoked` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.ErrNoEntitlementEndpoint` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.ExecutionCheck` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.Host` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.HostFromOrigin` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.IssuerEndpoint` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.IssuerVerdict` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.KeySource` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.LicenseEndsAt` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.MaxDelegationChainDepth` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.MaxDelegationNumericDate` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.MaxDelegationTokenBytes` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.MaxPackedEntitlements` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.MayIssueFor` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.MintEntitlement` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.NewStaticKeyResolver` | — | `createStaticKeyResolver` | Go NewStaticKeyResolver factory folds into the Python class constructor (StaticKeyResolver(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the createStaticKeyResolver factory. |
| `helpers.OnOrigin` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.OutermostSigner` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.PackPresentation` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.ParseEntitlementEndpoint` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.ParseHTTPSURL` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.ParseHost` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.Presentation` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.PresentationTokenType` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.ReceiptCheck` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.Term` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.TermCovered` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.TrustedIssuer` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.VerificationKey` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.VerifiedDelegation` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.VerifiedEntitlement` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `helpers.VerifyDelegation` | — | — | Go-only delegation chain verifier — OPEN DECISION in docs/sdk-parity-matrix.md: the holder-bound JWT profile ships with one verifier, in Go, that the Exchange imports. The TypeScript and Python verifiers are deferred: the Exchange does not need them, and no public issue tracks them yet. When they land, the chain cases in sdk/go/helpers/testdata/delegation-chains.json become a tri-replayed *-vectors.json corpus. The mirrors a case carries (the plaintext Delegation fields next to the token) are replayed only by an Exchange's own tests; nothing in this repository reads them |
| `helpers.VerifyPresentation` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `resolvers.CachedOfferKeyResolverConfig` | — | `CachedOfferKeyResolverOptions` | Go config struct / TS options object folds into Python constructor keyword arguments (CachedOfferKeyResolver(...)); idiomatic Python has no separate options type. |
| `resolvers.DiscoverIssuer` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `resolvers.EntitlementKeyDirectoryMediaType` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `resolvers.EntitlementKeyDirectoryPath` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `resolvers.EntitlementKeyResolver` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `resolvers.EntitlementKeyResolverOptions` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `resolvers.IssuerDiscovery` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `resolvers.NewCachedOfferKeyResolver` | — | `createCachedOfferKeyResolver` | Go NewCachedOfferKeyResolver factory folds into the Python class constructor (CachedOfferKeyResolver(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the createCachedOfferKeyResolver factory. |
| `resolvers.NewEntitlementKeyResolver` | — | — | Go-first entitlement helper — OPEN DECISION in docs/sdk-parity-matrix.md: the profile 1.1 entitlement helpers ship in Go first, because the Exchange, the Broker, the publisher console and the Identity service build on the Go SDK. The Python and TypeScript helpers follow and replace these entries, and the shared entitlement corpus lands with them, when all three SDKs can replay it. |
| `resolvers.NewWBAKeyResolver` | — | `createWBAKeyResolver` | Go NewWBAKeyResolver factory folds into the Python class constructor (WBAKeyResolver(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the createWBAKeyResolver factory. |
| `resolvers.NewWellKnownEndpointResolver` | — | `createWellKnownEndpointResolver` | Go NewWellKnownEndpointResolver factory folds into the Python class constructor (WellKnownEndpointResolver(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the createWellKnownEndpointResolver factory. |
| `resolvers.NewWellKnownKeyResolver` | — | `createWellKnownKeyResolver` | Go NewWellKnownKeyResolver factory folds into the Python class constructor (WellKnownKeyResolver(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the createWellKnownKeyResolver factory. |
| `resolvers.NewWellKnownRequirementsReader` | — | `createWellKnownRequirementsReader` | Go NewWellKnownRequirementsReader factory folds into the Python class constructor (WellKnownRequirementsReader(...)); idiomatic Python exposes the class, not a separate factory symbol. TS keeps the createWellKnownRequirementsReader factory. |
| `resolvers.WellKnownOptions` | — | `WellKnownOptions` | Go options struct (shared by the well-known key/endpoint resolvers) / TS options object folds into Python constructor keyword arguments (WellKnownKeyResolver(...) / WellKnownEndpointResolver(...)); idiomatic Python has no separate options type. |

### Go-idiomatic symbols with no cross-language face (by design)

Go constructs (functional-option builders, `errors.Is` sentinels, value types, context accessors) that Python/TS express idiomatically inline rather than as a named public symbol.

| Go symbol | why no py/ts face |
|---|---|
| `connect.CallMalformed` | Member of the mapped connect.CallErrorKind enum. Go declares each as a package-level constant; Python spells it CallErrorKind.<NAME> and TypeScript as a member of the CallErrorKind literal union, so neither is a top-level export the surface enumerator can see. The TYPE carries the parity claim and the shared corpora pin the values. |
| `connect.CallNotSent` | Member of the mapped connect.CallErrorKind enum. Go declares each as a package-level constant; Python spells it CallErrorKind.<NAME> and TypeScript as a member of the CallErrorKind literal union, so neither is a top-level export the surface enumerator can see. The TYPE carries the parity claim and the shared corpora pin the values. |
| `connect.CallNotSignable` | Member of the mapped connect.CallErrorKind enum. Go declares each as a package-level constant; Python spells it CallErrorKind.<NAME> and TypeScript as a member of the CallErrorKind literal union, so neither is a top-level export the surface enumerator can see. The TYPE carries the parity claim and the shared corpora pin the values. |
| `connect.CallOption` | Go functional-option type for the per-call knobs; py/ts pass options objects (TS ClientOptions / CallOptions, Python ClientConfig and keyword arguments). |
| `connect.CallRefused` | Member of the mapped connect.CallErrorKind enum. Go declares each as a package-level constant; Python spells it CallErrorKind.<NAME> and TypeScript as a member of the CallErrorKind literal union, so neither is a top-level export the surface enumerator can see. The TYPE carries the parity claim and the shared corpora pin the values. |
| `connect.CallTooLarge` | Member of the mapped connect.CallErrorKind enum. Go declares each as a package-level constant; Python spells it CallErrorKind.<NAME> and TypeScript as a member of the CallErrorKind literal union, so neither is a top-level export the surface enumerator can see. The TYPE carries the parity claim and the shared corpora pin the values. |
| `connect.CallUnknown` | Member of the mapped connect.CallErrorKind enum. Go declares each as a package-level constant; Python spells it CallErrorKind.<NAME> and TypeScript as a member of the CallErrorKind literal union, so neither is a top-level export the surface enumerator can see. The TYPE carries the parity claim and the shared corpora pin the values. |
| `connect.CallUnreachable` | Member of the mapped connect.CallErrorKind enum. Go declares each as a package-level constant; Python spells it CallErrorKind.<NAME> and TypeScript as a member of the CallErrorKind literal union, so neither is a top-level export the surface enumerator can see. The TYPE carries the parity claim and the shared corpora pin the values. |
| `connect.ClientOption` | Go functional-option type for the client; py/ts pass options objects (TS ClientOptions / CallOptions, Python ClientConfig and keyword arguments). |
| `connect.ExecuteOption` | Go type alias kept for continuity with the original execute-only option name; py/ts have one per-call options shape and no alias to mirror. |
| `connect.NewValidateInterceptor` | Go protovalidate interceptor. The two JSON clients DO check an outbound request, against its generated model rather than through an interceptor — a field-level check, not protovalidate's cross-field CEL — so what has no counterpart is the interceptor, not the validation (see connect.Validation). |
| `connect.WithAgentKey` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithContentTimeout` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithEndpointResolver` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithGuardedBaseTransport` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithHTTPClient` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithIdempotencyKey` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithInterceptors` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithKeyResolver` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithMaxContentBytes` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithOfferKey` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithPeerTransport` | Go functional-option builder; py/ts pass options via kwargs/options objects (Python Client(http=), TypeScript ClientOptions.guardedSend and contentDispatcher). |
| `connect.WithProofWindow` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithRegistrationRequirements` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithRequestIDFunc` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithRequester` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithRootCAs` | Go functional-option builder taking an x509.CertPool; Python's Client takes verify= (an ssl.SSLContext) and TypeScript's ClientOptions takes ca (PEM certificates). |
| `connect.WithSignWindow` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithSignatureAgent` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithSigner` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connect.WithStrictDecoding` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connectserver.AsConnectError` | Go-only Connect error mapping; TS/Python emit reject-reason tokens only (matrix SERVER-role reject-mapping row). |
| `connectserver.AttachDetail` | Go-only Connect ErrorDetail attach; TS/Python emit reject-reason tokens only (matrix SERVER-role reject-mapping row). |
| `connectserver.AttachErrorDetail` | Go-only Connect ErrorDetail attach; TS/Python emit reject-reason tokens only (matrix SERVER-role reject-mapping row). |
| `connectserver.ClassifyReject` | Go-only reject classifier; part of the Go Connect handler binding (connectserver-handler DECISION). |
| `connectserver.DefaultMaxRequestBytes` | Go-only per-request read cap on the Connect handler binding; py/ts expose no server binding, so there is no cap to name (see the connectserver-handler DECISION). |
| `connectserver.EmitUnpopulatedJSONCodec` | Go connect-go codec; n/a for TS/Python (no Connect binding) per the matrix Codec row. |
| `connectserver.ErrReplayed` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `connectserver.IsBodyTooLarge` | Go-only predicate over net/http's *http.MaxBytesError; py/ts expose no server binding, so there is no read-cap refusal to classify (see the connectserver-handler DECISION). |
| `connectserver.NewErrorDetail` | Go-only Connect ErrorDetail envelope build (the build half of AttachErrorDetail, exposed for callers that set a typed reason before attaching); TS/Python emit reject-reason tokens only (matrix SERVER-role reject-mapping row). |
| `connectserver.ReasonBrokenChain` | Member of the mapped connectserver.RejectReason enum. Python spells it RejectReason.<NAME> and TypeScript as a literal-union member; neither is a top-level export. |
| `connectserver.ReasonHopBudget` | Member of the mapped connectserver.RejectReason enum. Python spells it RejectReason.<NAME> and TypeScript as a literal-union member; neither is a top-level export. |
| `connectserver.ReasonReplay` | Member of the mapped connectserver.RejectReason enum. Python spells it RejectReason.<NAME> and TypeScript as a literal-union member; neither is a top-level export. |
| `connectserver.ReasonSignature` | Member of the mapped connectserver.RejectReason enum. Python spells it RejectReason.<NAME> and TypeScript as a literal-union member; neither is a top-level export. |
| `connectserver.RejectCode` | Go-only reject-to-connect.Code mapping; TS/Python emit reject-reason tokens only (matrix SERVER-role reject-mapping row). |
| `connectserver.RequestKeyResolver` | Go functional-option type: the Go server face chooses a request's key source through an option; py/ts pass the key resolver to the verify call, so the application already chooses it per request. |
| `connectserver.ServerOption` | Part of the Go-only Connect handler binding; see the connectserver-handler DECISION in docs/sdk-parity-matrix.md. |
| `connectserver.WithEmitUnpopulated` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connectserver.WithInterceptors` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connectserver.WithKeyResolver` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connectserver.WithMaxRequestBytes` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connectserver.WithMaxSignatureAge` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connectserver.WithMaxSignatures` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connectserver.WithOnReject` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connectserver.WithReplayStore` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connectserver.WithRequestIDFunc` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `connectserver.WithRequestKeyResolver` | Go functional-option builder; py/ts pass options via kwargs/options objects, and their verify calls take the key resolver per request. |
| `connectserver.WriteReject` | Go-only Connect-over-HTTP reject responder; TS/Python emit reject-reason tokens and write no response of their own (matrix SERVER-role reject-mapping row). |
| `core.DefaultRequestID` | Go default request-id minter; py/ts mint request-ids inline. |
| `core.ErrOfferExpired` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `core.RequestIDFunc` | Go request-id function type; py/ts pass a callable inline. |
| `core.RequestIDMiddleware` | Go-only request-id middleware (matrix SERVER-role request-id row: TS/Py absent). |
| `core.SigningOption` | Go functional-option type for the signing transport; py/ts pass options objects. |
| `core.WithAppendSigner` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `core.WithClock` | Go functional-option builder for the clock the default window reads. Python passes the same clock as SigningTransportOptions(now=...); the TypeScript default window reads Date.now and takes no clock option. |
| `core.WithCoverPrevious` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `core.WithSignPredicate` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `core.WithSignatureAgent` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `core.WithSignerSource` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `core.WithWindow` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `helpers.AcceptSignatureFor` | Go maps a verification error to its Accept-Signature value; py/ts carry the value on the verification verdict (accept_signature / acceptSignature), so no error-to-value function exists to mirror. |
| `helpers.AgentBinding` | Go value struct holding the four proof header values; Python returns a dataclass of the same name from fora_sdk.pop, and TS returns a prepared request, so TS names no public type and the pair is not a one-to-one face. |
| `helpers.AgentIDParam` | Signed-URL query-parameter name; language-idiomatic inline constant, no cross-language public face. |
| `helpers.AlgEd25519` | RFC 9421 alg tag constant; inlined per language. |
| `helpers.AllSignaturesFromContext` | Go context.Context accessor; py/ts thread multisig state explicitly. |
| `helpers.AudienceAccepted` | Member of the mapped helpers.AudienceVerdict vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared audience corpus pins the token every language must answer. |
| `helpers.AudienceEmpty` | Member of the mapped helpers.AudienceVerdict vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared audience corpus pins the token every language must answer. |
| `helpers.AudienceMalformed` | Member of the mapped helpers.AudienceVerdict vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared audience corpus pins the token every language must answer. |
| `helpers.AudienceMismatch` | Member of the mapped helpers.AudienceVerdict vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared audience corpus pins the token every language must answer. |
| `helpers.AudienceNoVerdict` | Member of the mapped helpers.AudienceVerdict vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared audience corpus pins the token every language must answer. |
| `helpers.BrokerKeyIDPrefix` | Deprecated Go constant kept for the v1 module surface; keyids are RFC 7638 thumbprints and nothing reads a relay prefix, so py/ts have no counterpart. |
| `helpers.CheckRegistrationDataStruct` | Go-only raw-Struct face of the mapped helpers.CheckRegistrationData, and deliberately absent from the ports: it exists because a payload with NO JSON REPRESENTATION loses the evidence for that when Go converts a Struct to a map. The class has two members and the conversion erases both — a non-finite number becomes the string "NaN", "Infinity" or "-Infinity", which a payload may also carry legitimately, and a Value with no member of its kind oneof set becomes nil, which is also what a real JSON null gives — so the check has to run before the conversion. Python and TypeScript are handed a decoded object rather than protobuf nodes: it keeps the real float, so their check_registration_data / checkRegistrationData already see the non-finite member, and the unset-kind member has no spelling in either language. A second entry point there would be an alias with nothing to do. The verdict vocabulary is what the three share, and the registration-schema corpus pins it; neither member has a vector in any language, because JSON cannot write either value down. |
| `helpers.CheckStrictMessage` | Go check of an already-decoded proto.Message, which is how the Go client holds a binary answer and every ErrorDetail; py/ts hold only proto-JSON, so check_strict/checkStrict over the decoded JSON is the whole of their check and there is no message object to pass. |
| `helpers.ComponentParam` | Go value type for an RFC 9421 covered-component parameter; TypeScript exports a type of that name, and Python models components inline. |
| `helpers.CoveredComponent` | Go value type for an RFC 9421 covered component; TypeScript exports a type of that name, and Python models components inline. |
| `helpers.DefaultMaxSignatures` | The hop budget a verifier applies when none is given, 8. Python and TypeScript apply the same value inside their verifiers and do not export it; the multisig-chain corpus pins it. |
| `helpers.DelegationAdvisoryShadowsClaim` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationAudienceMismatch` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationAudienceWidened` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationBadAlg` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationBadClaim` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationBadJWK` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationBadSignature` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationBadTyp` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationChildIssuerMismatch` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationCritPresent` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationExpired` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationExpiryWidened` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationHolderMismatch` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationJWKMismatch` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationMalformed` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationMissingClaim` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationNotYetValid` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationOversized` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationScopeWidened` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationTooDeep` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationUnknownClaim` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationUnsupportedRestriction` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.DelegationUntrustedIssuer` | Member of the DelegationFailure token set of the Go-only delegation verifier (see the delegation verifier DECISION); delegation-chains.json pins the tokens. |
| `helpers.ErrAcceptanceRequesterEmpty` | Go errors.Is sentinel for an acceptance that names an empty requester; py raises ValueError and ts throws from the canonical-bytes and signing faces, and the shared refused-acceptance vectors pin that every language refuses the same inputs. |
| `helpers.ErrAcceptanceSignatureInvalid` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrAudienceIdentity` | Go errors.Is sentinel for an unusable configured Exchange identity; py/ts raise/throw instead of exporting sentinels. |
| `helpers.ErrBrokenSignatureChain` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrDigestMismatch` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrDirectoryResponseUnsigned` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrEmptyIdempotencyKey` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrEmptyMoney` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrExpired` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrFutureCreated` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrInvalidHost` | Go errors.Is sentinel for an unusable host reference; py/ts raise/throw instead of exporting sentinels. |
| `helpers.ErrInvalidKeyLength` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrInvalidNonce` | Go errors.Is sentinel for a nonce outside the base64url alphabet; py raises ValueError and ts throws instead of exporting sentinels. |
| `helpers.ErrInvalidPoPInput` | Go errors.Is sentinel for a proof input that cannot be written into a signature base; py/ts raise/throw instead of exporting sentinels. |
| `helpers.ErrKeyIDMismatch` | Go errors.Is sentinel for a keyid that is not the presented key's thumbprint; py/ts raise/throw instead of exporting sentinels. |
| `helpers.ErrMalformedSignatureInput` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrMeteredEstimateNotPositive` | Go errors.Is sentinel for a metered offer that states an estimate of zero or less; py raises ValueError and ts throws from the same faces, and the shared offer-verify vectors pin that every language refuses the same inputs. |
| `helpers.ErrMissingContentDigest` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrMissingCreated` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrMissingExpires` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrMissingRequiredComponent` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrMissingSignature` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrMissingSignatureInput` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrMissingTargetURI` | Go errors.Is sentinel for a proof requested without the URL it binds; py/ts raise/throw instead of exporting sentinels. |
| `helpers.ErrOfferExpired` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrOfferSignatureInvalid` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrOfferTermPriced` | Go errors.Is sentinel for an offer whose term carries pricing; py raises ValueError and ts throws from the same faces, and the shared offer-verify vectors pin that every language rejects the same offers. |
| `helpers.ErrProofOfPossessionMismatch` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrRequestAcceptanceSignatureInvalid` | Go errors.Is sentinel; py/ts return false for a request-acceptance mismatch rather than exporting a sentinel. |
| `helpers.ErrSignatureAgentForm` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrSignatureAgentIgnored` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrSignatureAgentNotKeyDirectory` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrSignatureAgentNotOrigin` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrSignatureAgentRequired` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrSignatureLabel` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrSignatureLifetime` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrSignatureLifetimeTooLong` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrSignatureTag` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrSignatureVerify` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrTooManyHops` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrURLExpired` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrURLMissingExpiry` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrURLMissingSignature` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrURLNotAgentBound` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrURLSignatureInvalid` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrUnknownFields` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.ErrUnsupportedAlgorithm` | Go errors.Is sentinel; py/ts express verification failures via typed failure unions / exception classes, not per-reason named sentinels. |
| `helpers.FromContext` | Go context.Context accessor; py/ts thread verified-request state explicitly. |
| `helpers.HintAbsent` | Member of the mapped helpers.HintState vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared discovery-hint corpus pins the token every language must answer. |
| `helpers.HintListed` | Member of the mapped helpers.HintAgreement vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared discovery-hint corpus pins the token every language must answer. |
| `helpers.HintMalformed` | Member of the mapped helpers.HintState vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared discovery-hint corpus pins the token every language must answer. |
| `helpers.HintNoExchange` | Member of the mapped helpers.HintAgreement vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared discovery-hint corpus pins the token every language must answer. |
| `helpers.HintUnlisted` | Member of the mapped helpers.HintAgreement vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared discovery-hint corpus pins the token every language must answer. |
| `helpers.HintValid` | Member of the mapped helpers.HintState vocabulary. Python and TypeScript spell it as a literal rather than a named export, and the shared discovery-hint corpus pins the token every language must answer. |
| `helpers.IssuerAuthorized` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.IssuerBlocked` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.IssuerNotListed` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.MaxAcceptedSignatureLifetime` | The 24-hour ceiling a verifier holds on a signature's lifetime. Python and TypeScript apply the same value inside their verifiers and do not export it; the verify-request-neg, multisig-chain and pop corpora pin it. |
| `helpers.MissingComponentError` | Go typed error behind errors.Is(ErrMissingRequiredComponent); py/ts report the refusal as a reason token and carry the Accept-Signature value on the verdict. |
| `helpers.NewEd25519Signer` | Go Ed25519 Signer constructor; py/ts inject a sign function rather than constructing a named signer. |
| `helpers.NewEd25519SignerFromSeed` | Go Ed25519 Signer-from-seed constructor; py/ts inject a sign function rather than constructing a named signer. |
| `helpers.PoPBadAgentKey` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPBadCoveredComponents` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPBadSignatureAgent` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPBadTag` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPError` | Go typed error carrying the refusal token and the Accept-Signature value; py/ts return them on the verdict (PopResult.reason / accept_signature, acceptSignature). |
| `helpers.PoPExpired` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPFailure` | Go string type for the shared delivery-proof refusal tokens; py returns the token as a str on PopResult.reason and TS types it as the PopFailure literal union, so the tokens, pinned by pop-vectors.json, carry the parity claim. |
| `helpers.PoPFutureCreated` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPKeyIDMismatch` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPLifetime` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPMalformedSignature` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPMissingAgentKey` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPMissingCreated` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPMissingExpires` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPMissingSignature` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPSignatureInvalid` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPThumbprintMismatch` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPUnsupportedAlg` | Member of the PoPFailure token set. Python returns the token as a str and TypeScript as a member of the PopFailure literal union, so neither is a top-level export; pop-vectors.json pins the tokens. |
| `helpers.PoPVerifyOptions` | Go options struct for VerifyAgentBinding; py/ts pass now (and the injectable verify primitive) as arguments. |
| `helpers.ReasonAgentMismatch` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonAudienceMismatch` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonBadSignature` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonDelegationTooLarge` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonDirectoryUnavailable` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonDuplicateEntitlement` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonExpired` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonHolderMismatch` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonInvalidInput` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonIssuerBlocked` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonIssuerNotListed` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonKeyOutsideWindow` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonLinksUnsupported` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonMalformedEntitlement` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonMalformedPresentation` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonNoDelegation` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonNoEntitlementEndpoint` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonNoPresentation` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonNotYetValid` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonOutlivesKey` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonOutlivesPeriod` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonOutsidePeriod` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonOverLifetimeCap` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonRevokedKey` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonTooManyEntitlements` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.ReasonUnknownKey` | Member of the CheckReason or IssuerVerdict set of the Go-first entitlement helpers (see the entitlement helpers DECISION). Go declares each as a package-level constant; the TYPE carries the parity claim. |
| `helpers.RedactURL` | Go query-stripping helper for a signed URL headed to a log; py/ts redact inline at the log site. |
| `helpers.RegistrationDataAccepted` | Member of the mapped helpers.RegistrationDataVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.RegistrationDataNoVerdict` | Member of the mapped helpers.RegistrationDataVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.RegistrationDataTooDeep` | Member of the mapped helpers.RegistrationDataVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.RegistrationDataTooLarge` | Member of the mapped helpers.RegistrationDataVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.RegistrationDataTooManyMembers` | Member of the mapped helpers.RegistrationDataVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.RegistrationDataUncanonicalizable` | Member of the mapped helpers.RegistrationDataVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.RegistrationSchemaCompileTimeout` | Go-only wall-clock backstop on compilation, not part of the accepted/refused contract and deliberately absent from the ports: Go's runtime preempts, while a CPU-bound spin holds CPython's interpreter and blocks Node's event loop, so a timer there cannot interrupt the work it names. What bounds all three identically is static — the size, depth and evaluation caps and the pattern alphabet — and no admitted schema should ever reach this timeout. |
| `helpers.RequestAcceptancePayload` | Go typed-protobuf builder for the request-acceptance payload; Python and TypeScript build their language-native payload objects inside the mapped canonicalizer/client. |
| `helpers.RetrievalAuthFailureReasonFromToken` | Go exposes the delivery edge's refusal-token table as an L1 lookup, because the Exchange and the client both read it; in the ports the content leg is its only consumer, so each keeps the SAME table private to that module. The table is the protocol's own record — fora.proto names the token beside each enum value — never derived from the enum's spelling, and synthesized-detail-vectors.json replays every recorded token in all three languages so the three copies cannot come apart again. |
| `helpers.SchemaAccepted` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaCompileTimeout` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaMalformed` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaNoVerdict` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaNotPublished` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaRefChainTooLong` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaRefCycle` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaRemoteRef` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaTooComplex` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaTooDeep` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaTooLarge` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaUncompilable` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaUnsafePattern` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SchemaWrongDialect` | Member of the mapped helpers.SchemaVerdict vocabulary. Python and TypeScript spell it as a literal; the shared registration-schema corpus pins the token. |
| `helpers.SharedValidator` | Go protovalidate validator singleton; TS/Python ship no protovalidate face. |
| `helpers.SignOfferAcceptanceWith` | Go Signer-custody variant of SignOfferAcceptance so the SDK never holds the key; py/ts pass key material directly to their single acceptance signer. |
| `helpers.SignRequestAcceptanceWith` | Go Signer-custody variant of SignRequestAcceptance; Python custody is a SigningTransport method and TypeScript passes its CryptoKey directly. |
| `helpers.SignatureAgentFromContext` | Go context.Context accessor; py/ts thread signature-agent state explicitly. |
| `helpers.SignedURL` | Go signed-URL result value type; py/ts return language-native result objects. |
| `helpers.Signer` | Go Signer interface; py/ts inject a sign function (TS Ed25519SignFn; Python a signing callable) rather than a named Signer type — divergent handle shape, not a missing operation. |
| `helpers.ThumbprintBytes` | Go raw-[32]byte thumbprint variant; py/ts expose only the string thumbprint. |
| `helpers.URLBadExpiryEncoding` | Member of the URLFailure token set. Python returns the token as a str and TypeScript as a member of the VerifyFailure literal union, so neither is a top-level export. |
| `helpers.URLBadSignatureEncoding` | Member of the URLFailure token set. Python returns the token as a str and TypeScript as a member of the VerifyFailure literal union, so neither is a top-level export. |
| `helpers.URLExpired` | Member of the URLFailure token set. Python returns the token as a str and TypeScript as a member of the VerifyFailure literal union, so neither is a top-level export. |
| `helpers.URLFailure` | Go string type for the shared signed-URL refusal tokens, the Reason of the RefusalError VerifyURLEd25519 returns; py returns the token as a str on SignedUrlResult.reason and TS types it as the VerifyFailure literal union; every token has at least one refused signedurl row. |
| `helpers.URLMissingExpiry` | Member of the URLFailure token set. Python returns the token as a str and TypeScript as a member of the VerifyFailure literal union, so neither is a top-level export. |
| `helpers.URLMissingSignature` | Member of the URLFailure token set. Python returns the token as a str and TypeScript as a member of the VerifyFailure literal union, so neither is a top-level export. |
| `helpers.URLSignatureMismatch` | Member of the URLFailure token set. Python returns the token as a str and TypeScript as a member of the VerifyFailure literal union, so neither is a top-level export. |
| `helpers.Validate` | Go protovalidate wrapper; TS/Python ship no validation interceptor (matrix SERVER-role validation row: TS/Py absent). |
| `helpers.VerifiedAgentBinding` | Go result struct for VerifyAgentBinding; py/ts return the PopResult verdict, which carries the same signature_agent / signatureAgent (the directory origin) but not yet the KeyDirectory URL; their pop-vectors.json replays compute expected_key_directory from the origin until the ports add the field. |
| `helpers.VerifiedRequest` | Go verified-request result value type; py/ts return language-native verdict objects, which carry the signature_agent / signatureAgent origin but not yet the KeyDirectory URL; their wba-signature-agent-vectors.json replays compute expected_key_directory from the origin until the ports add the field. |
| `helpers.VerifiedURL` | Go verified-URL result value type (PoP via CheckProofOfPossession); py/ts expose verify_agent_binding/verifyAgentBinding. |
| `helpers.VerifyMultisigRequestResolved` | Go resolver-injected multisig-verify overload; py/ts expose a single multisig-verify entry point. |
| `helpers.VerifyOffer` | Go low-level offer-signature verify; py/ts route offer verification through the Verifier face (core.Verifier). |
| `helpers.VerifyOptions` | Go options struct for verify; py/ts pass options via kwargs/options objects. |
| `helpers.VerifyPresentedOffer` | Go low-level presented-offer freshness verify; py/ts route offer verification through the Verifier face. |
| `helpers.VerifyRequestAcceptanceProjection` | Go Exchange-server projection gate; Python and TypeScript currently ship agent clients, while canonical sign/verify remains at parity and shared vectors pin the payload. |
| `helpers.VerifyRequestResolved` | Go resolver-injected VerifyRequest overload; py/ts expose a single verify entry point. |
| `helpers.WithSignatureAgent` | Go functional-option builder; py/ts pass options via kwargs/options objects. |
| `resolvers.ActiveKeyScanOptions` | Go scan-options struct; py/ts pass scan options inline. |
| `resolvers.ContentFetchOptions` | Go options struct for the content-download leg; Python takes its values as ClientConfig fields, its roots as Client(verify=) and its client as Client(http=), TS through ClientOptions (contentTimeoutMs, maxContentBytes, ca, contentDispatcher). |
| `resolvers.ContentFetcher` | Go value that owns the content-download leg; py/ts fold it into the client's fetch verb, which is the only caller either has. |
| `resolvers.FetchError` | Go typed error for the content leg; py/ts report a delivery failure through the client's own CallError, so a caller branches on one failure type for every verb. |
| `resolvers.FetchFailure` | Go failure-class enum for the content leg; py/ts fold the same classes into CallErrorKind rather than carrying a second, parallel taxonomy. |
| `resolvers.FetchMalformed` | Member of the resolvers.FetchFailure enum, which is itself a documented Go-only divergence — the ports fold the same classes into CallErrorKind. The shared content-fetch corpus pins the class every language must answer. |
| `resolvers.FetchNotSignable` | Member of the resolvers.FetchFailure enum, which is itself a documented Go-only divergence — the ports fold the same classes into CallErrorKind. The shared content-fetch corpus pins the class every language must answer. |
| `resolvers.FetchRefused` | Member of the resolvers.FetchFailure enum, which is itself a documented Go-only divergence — the ports fold the same classes into CallErrorKind. The shared content-fetch corpus pins the class every language must answer. |
| `resolvers.FetchTooLarge` | Member of the resolvers.FetchFailure enum, which is itself a documented Go-only divergence — the ports fold the same classes into CallErrorKind. The shared content-fetch corpus pins the class every language must answer. |
| `resolvers.FetchUnknown` | Member of the resolvers.FetchFailure enum, which is itself a documented Go-only divergence — the ports fold the same classes into CallErrorKind. The shared content-fetch corpus pins the class every language must answer. |
| `resolvers.FetchUnreachable` | Member of the resolvers.FetchFailure enum, which is itself a documented Go-only divergence — the ports fold the same classes into CallErrorKind. The shared content-fetch corpus pins the class every language must answer. |
| `resolvers.NewContentFetcher` | Go constructor for the content-download leg; py/ts fold construction into their client, so there is no fetcher to build separately. |
| `resolvers.NewGuardedTransport` | Go constructor composing the SSRF dial guard and the https-only scheme check in one transport over a caller's base transport; py/ts keep the dial guard separate (ssrf_guard / ssrfGuard, the counterparts of SSRFGuard) and add the scheme check in their guarded client. |
| `resolvers.NewGuardedTransportWithRootCAs` | NewGuardedTransport with a root pool: it composes the SSRF dial guard, the https-only scheme check and the pool in one transport; py/ts keep the dial guard separate (ssrf_guard / ssrfGuard, the counterparts of SSRFGuard only), take the roots through verify= / ca, and add the scheme check in their guarded client. |
| `resolvers.ProofSigner` | Go interface seam that keeps key custody out of the dialing tier; py/ts inject a signing callable instead of a named interface. |
| `resolvers.ReadOptions` | Go options struct for the document readers; Python takes the same values as keyword arguments (http=, now=, verify=) and TS as an options object (ReadDocumentOptions). |
| `resolvers.SSRFCheckRedirect` | Go redirect-policy hook; py/ts apply the same checks inside the clients they build (Python's guarded_client, guarded_async_client and the well-known key resolver's client; TypeScript's createGuardedFetch and the document reads) and expose none as a separate hook. |

## Cross-language conformance-vector replay

Go renders each corpus the registry `sdk/parity/corpora.json` lists, except the ones ADR-002 rule 7 names as written by hand; Python and TS replay every one. The corpus-contract gate holds the un-replayed count at **zero with no exemption mechanism**, so every corpus below is referenced by all three trees.

| Corpus | go | python | ts |
|---|---|---|---|
| `conformance/corpus/crossfield.json` | ✅ | ✅ | ✅ |
| `sdk/go/connect/testdata/client-request-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/connect/testdata/connect-error-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/connect/testdata/error-detail-wire-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/connect/testdata/purchase-refusal-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/connect/testdata/refusal-header-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/connect/testdata/synthesized-detail-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/connect/testdata/transport-failure-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/core/testdata/signing-window-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/acceptance-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/audience-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/directory-response-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/discovery-hint-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/error-detail-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/hashurl-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/host-rule-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/idempotency-validate-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/licenseterm-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/manifest-version-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/money-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/multisig-chain-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/offer-verify-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/pop-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/registration-schema-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/request-acceptance-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/scope-match-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/scopes-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/sign-request-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/signedurl-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/thumbprint-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/verify-request-accept-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/verify-request-neg-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/wba-appendix-e-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/wba-signature-agent-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/wire-canonical-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/wire-constants-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/wire-names-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/helpers/testdata/wire-null-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/active-ed25519-key-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/content-fetch-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/directory-signature-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/document-check-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/document-fetch-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/endpoint-vet-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/license-digest-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/offer-key-clamp-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/resolver-default-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/revocation-evaluation-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/revocation-membership-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/ssrf-address-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/ssrf-hostset-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/ssrf-redirect-scheme-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/ssrf-redirect-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/ssrf-scheme-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/wba-join-vectors.json` | ✅ | ✅ | ✅ |
| `sdk/go/resolvers/testdata/wba-url-vectors.json` | ✅ | ✅ | ✅ |

