#!/usr/bin/env bash
# Doc-conformance gate.
#
# Fails if an identifier that was REMOVED or RENAMED from the wire contract
# reappears in the docs. This is the documentation counterpart to the gen-drift
# gate: just as a stale `gen/` fails the build, stale prose should too.
#
# Maintenance: when you remove or rename a proto identifier, add the old name
# here. Historical-record files (changelogs, design-history) are excluded — they
# legitimately say "X was removed".
set -uo pipefail
cd "$(dirname "$0")/.."

# Removed / renamed identifiers that must not appear in current docs.
patterns=(
  # Requester reshape
  'license_id' 'licenseId' 'BuyerLicenseID'
  'IntermediaryHop' '"intermediaries"'
  # Requester.billing_ref dropped: billing keys on the verified
  # caller identity and the account minted at Register, never on a request
  # field. Only the Requester-scoped forms are banned — the bare identifier
  # stays live (RegisterResponse / GetAccountStatusResponse account handle).
  # Covered forms: the dotted token (with an optional markdown-escaped
  # underscore, billing\_ref) and the adjacent possessive/prose form
  # ("the Requester's billing_ref"). JSON examples are gated by the
  # conformance candidate detector (TestDocMarkedExamplesValidate), not this
  # grep — do not widen these into a proximity pattern; it would
  # false-positive on the live account-handle prose (e.g. the
  # ACCOUNT_INACTIVE comment in fora.proto, which keeps the words "account (the"
  # between the possessive and the identifier so this pattern does not match it).
  '[Rr]equester\.billing\\?_ref' '[Rr]equester\.[Bb]illingRef'
  "[Rr]equester'?s?[[:space:]]+\`?billing\\\\?_ref"
  # the manifest's registration field became a block: registration_schema (a flat
  # Struct) is now account_registration.data_schema, so the old name must not
  # linger in prose, tables or example payloads.
  #
  # Anchored on word boundaries, unlike most patterns here, because the SDK face
  # that implements the SUCCESSOR field's rules is legitimately named for it:
  # CompileRegistrationSchema / compile_registration_schema /
  # registrationSchemaDialect all contain the banned string as a substring while
  # naming the live contract, and they appear in the GENERATED parity matrix, which
  # cannot be edited to appease a grep. A boundary keeps the ban on the identifier
  # (`registration_schema`, `WellKnownManifest.registration_schema`) and off the
  # longer names that merely contain it — `_` and a following capital are both word
  # characters, so neither side of the successor names ever matches.
  '\bregistration_schema\b' '\bregistrationSchema\b'
  # the single billing-reference denial split into ACCOUNT_NOT_REGISTERED ("no
  # account — call Register") and ACCOUNT_INACTIVE ("account exists, awaiting
  # operator activation"); the two are different agent actions, so the old
  # conflated name must not survive anywhere it could still be read as live.
  'BILLING_REF_INACTIVE'
  # request signatures live in HTTP headers (RFC 9421), not message fields
  'caller_signature' 'agent_signature' 'orchestrator_signature' 'broker_signature'
  # the scalar offer_signature pair is gone: the execute-request now reflects the
  # FULL signed Offer back (offer.signature carries the hex Ed25519 signature).
  # offer_id stays live.
  'offer_signature' 'offer_signature_algorithm'
  # token / vocabulary — both the hyphenated token form and the prose spelling;
  # the canonical optional delegation format is biscuit-v3 (NEVER v2), and
  # entitlement denials are format-neutral ("entitlement token", not "biscuit").
  # The banned v2 spellings are split string literals so they don't appear
  # verbatim in the repo; the runtime patterns still match both the hyphenated
  # token and the spaced prose form.
  'biscuit-''v2' 'Biscuit ''v2'
  # 'revshare' is intentionally NOT denylisted: it is a live CoMP ext identifier
  # (comp.license[].revshare) and scope prefix (revshare:...). The retired FORA
  # *pricing model* is guarded via the enum-constant patterns below instead.
  'PER_ACCESS' 'REVENUE_SHARE'
  'PRICING_MODEL_ATTRIBUTION' 'PRICING_MODEL_CONTRIBUTION'
  'spdx_expression'
  # collapsed reason enums
  'FUNCTION_PROHIBITED' 'GEO_RESTRICTED' 'USER_CATEGORY_PROHIBITED'
  'INVALID_LICENSE' 'EXPIRED_LICENSE' 'DELEGATION_EXPIRED'
  # CoMP Package is an ext profile, not a core Offer field
  '"package":'
  # Removed CoMP Go path (req.Aisystem.Aisysuse.…). Narrow Go-path patterns only,
  # so legitimate CoMP JSON keys elsewhere don't false-positive.
  'req\.Aisystem' '\.Aisysuse\.'
  # Fields from the deleted AccessRestrictions message — express as Quota now.
  'max_display_words'
  # Underscore function tokens — the registered FORA vocabulary is dashed
  # (ai-input/ai-train/ai-index). Lowercase underscore forms are wrong; CoMP's
  # uppercase AI_INPUT enum is unaffected (case-sensitive).
  'ai_input' 'ai_train' 'ai_index'
  # real-company example names that must stay generic. Split string literal so the
  # banned word does not appear verbatim anywhere in the repo (the runtime pattern
  # is still [Bb]loomberg).
  '[Bb]loom''berg'
  # Identity split (#16): keys moved out of the manifest (WellKnownManifest.
  # public_keys / invalidation_url) into the WBA directory (WBAFile.keys /
  # revocation_url), and the per-key `kid` label was dropped in favour of the
  # RFC 7638 thumbprint (the RFC 9421 keyid). The `"kid"` pattern is anchored to
  # the JSON-key form so it does NOT collide with the live `keyid` identifier or
  # with legitimate "keys carry no kid" prose.
  'public_keys' 'invalidation_url' 'KeyInvalidationList' '"kid"[[:space:]]*:'
  # The offer content signature is a hex-encoded detached Ed25519 signature over
  # RFC 8785 JCS — it was documented as a JWS from the initial snapshot without
  # any implementation ever producing one, and the wording was corrected
  # everywhere at once. These are the retired phrasings of that claim. The bare
  # token "JWS" stays legal: Delegation.token genuinely is a JWT (base64url-
  # encoded JWS), and fora.proto:1851 legitimately says "(NOT a JWS)".
  'JWS \(alg=EdDSA\)' 'JWS \(EdDSA\)' 'JWS / Ed25519' 'EdDSA via JWS'
  'JWS EdDSA signature' 'JWS Compact Serialization on Offer'
  'JWS for content signatures' 'Offer JWS' 'JWS alg'
  # Delivery URLs are signed with Ed25519 by the Exchange -- a base64url-no-pad
  # signature over "GET\n<canonical URL>" -- and verified with its published
  # PUBLIC key; the CloudFront-native path uses RSA, verified by the CDN. No
  # implementation ever used HMAC and no secret ever reaches a delivery endpoint.
  # These are the retired phrasings of that claim. The bare token "HMAC" stays
  # legal on purpose: a page may name HMAC as the alternative this scheme
  # rejects, and the changelog entry above does exactly that. Only the phrasings
  # that assert HMAC IS the scheme are denied.
  'HMAC-SHA256 signed URL' 'HMAC signed URL' 'HMAC-signed URL' 'URL HMAC'
  'HMAC [Cc]anonicalization' 'hmac-sha256-' 'hex for HMAC' 'HMAC verification'
  'HMAC secret' 'hmacSecret' 'HMAC_SECRET' 'CDNGenericHMAC' 'Generic HMAC'
  'Exchange.{1,8}CDN shared secret' 'shared secret between Exchange and CDN'
  'signingMode' '"hmac"'
  # The signed URL carries no transaction-id parameter and no `expires`; the
  # parameters are agent_id, exp, kid and sig, and reconciliation joins on
  # signed_url_hash. Anchored to the URL forms so the patterns do NOT collide
  # with the legitimate slog field name `txn_id` in Go samples.
  '&txn_id=' '[?]txn_id=' 'txn_id=txn-' 'baseURL.nexpires'
  # A metered offer no longer has to carry an estimate: without one the purchase
  # charges one unit at the rate (1 x R) instead of E x R, and either charge is
  # final; a usage report is only a record. The rule that required one was replaced by
  # offer.metered.estimate_positive (an estimate that is stated is positive), and
  # the Go sentinel for a missing estimate by ErrMeteredEstimateNotPositive.
  'offer\.metered\.requires_estimate' 'ErrMeteredEstimateMissing'
  # A metered purchase's charge is final: estimate x rate, or one unit's rate.
  # estimate_tolerance_bps and the settlement on the usage report were removed
  # before any release, with the SDK helpers that computed it. The field was
  # never released, so the proto does not reserve its number or name.
  'pricing\.estimate_tolerance\.requires_per_unit' '"?estimate_tolerance_bps"?[[:space:]]*:'
  'estimateTolerance' 'EstimateToleranceBps' 'MeteredSettlement'
  'metered_settlement' 'meteredSettlement' 'SettleMeteredUsage' 'settle_metered_usage'
  'settleMeteredUsage' 'settling-a-metered-purchase'
  # The edge serves no publisher document: a provider's fora.json and rsl.txt are
  # files on its origin, and the edge forwards both addresses for every client. So
  # no serving mode picks a source for them, no Exchange endpoint hands them to an
  # edge, and no edge store answers the domain-verification challenge. These are the
  # retired phrasings of those claims, with the CLI that was said to drive them.
  # fora-verify is NOT listed: the contract's domain-verification messages name that
  # path, and the RPC pair stays. The /provider/ pattern names the two documents
  # because /provider/{domain}/transactions is a live audit route.
  'fora-cli' 'auto-serve' 'serving_mode' 'servingMode' 'exchange_api_url' 'exchangeApiUrl'
  '/provider/\{domain\}/(fora\.json|rsl\.txt)'
  # A Broker's catalog search turns a query and its filters into catalog URIs, and
  # URIs the agent names win: the Broker then uses neither the query nor the filters,
  # so it never merges a search with named URIs. The filters are applied by that
  # search, not translated into each Exchange's own query format, and in v1 the
  # search is already a source of URIs. These are the retired phrasings of those
  # claims. "maps these to Exchange-specific" is NOT listed: the comment on
  # DiscoveryRequest.search_filters in fora.proto still says it.
  'plus a search query to discover additional' 'merges results from all modes'
  'In v1, all URIs come from the agent' 'native query format of each Exchange'
)

# Files where naming a removed identifier is legitimate (they record history).
exclude_re='(reference/changelog\.mdx|docs/design-history\.md|proto/CHANGELOG\.md)'
# Drop the hits in those files from `path:line:text` hit lines, by the path alone:
# a line elsewhere may name a history file and still carry what a section refuses.
drop_history() { grep -Ev "^[^:]*${exclude_re}:" || true; }

# Search roots. `proto/fora` is included so the gate also catches stale wire
# identifiers / orphan comments in the source of truth itself (e.g.
# a banner that survived the message it described). Only `proto/fora` — NOT
# `proto/comp` — because comp.proto mirrors the external CoMP standard, which
# has its own vocabulary (e.g. a legitimate `revshare` field) that the FORA
# removal denylist must not police.
# Authored documentation prose only — NOT website/src/data (data modules such as
# standards.mjs, not authored prose) and NOT website/src/components (code).
roots=(website/src/content docs proto/fora)

status=0

# Hard-coded paths the positive-fact checks below depend on. Assert up front so a
# rename fails loudly here instead of silently skipping a check — a grep against a
# missing file just yields no matches and would false-pass.
proto_fora='proto/fora/v1/fora.proto'
event_types='website/src/content/docs/components/transaction-log/event-types.mdx'
auth='website/src/content/docs/protocol/authentication.mdx'
for f in "$proto_fora" "$event_types" "$auth"; do
  [ -f "$f" ] || { echo "::error::check-doc-conformance: required file missing (renamed? update this script): $f"; status=1; }
done

# A pattern that does not compile can never match, so it reports clean forever.
# `?txn_id=` shipped exactly that way. BSD grep -- the one on the macOS runner --
# rejects a leading `?` with "repetition-operator operand invalid" and exits 2,
# which `2>/dev/null` hid and `|| true` swallowed, so the pattern was dead there
# and nobody could see it. GNU grep accepts the same pattern, so a Linux-only
# check never notices. Compile every pattern against empty input first: exit 0 or
# 1 means it compiled, 2 or more means it did not and the run fails.
assert_ere() {
  printf '' | grep -E -- "$1" >/dev/null 2>&1
  [ "$?" -lt 2 ] && return 0
  echo "::error::check-doc-conformance: pattern is not a valid ERE, so it can never match: $1"
  return 1
}

# --- 1. Denylist: removed/renamed identifiers must not reappear -------------
for p in "${patterns[@]}"; do
  assert_ere "$p" || { status=1; continue; }
  hits=$(grep -rEn -- "$p" "${roots[@]}" 2>/dev/null | drop_history)
  if [ -n "$hits" ]; then
    echo "::error::removed/renamed identifier still present: ${p}"
    echo "$hits"
    status=1
  fi
done

# --- 1b. Banned vocabulary: non-canonical role synonyms ---------------------
# The contract's two roles are Requester (the AI/demand side) and Provider (the
# content/supply side). "Buyer"/"Seller" are pre-standardization synonyms; left
# in PROSE they drift the vocabulary the proto and the rest of the docs
# standardize on (the "Buyer's balance" class).
#
# This bans the PROSE word only. The boundary `(^|[^A-Za-z0-9._/-])…([^…]|$)`
# (ERE, so it also works under BSD grep in ci-local) deliberately does NOT match
# identifiers/URLs/tokens where the word is glued to `. _ / -`: the live CoMP
# field `comp.seller`, code like `buyer_lid` / `QueryByBuyer`, `buyer.example.com`,
# the `fora-ai-buyer` user-agent, or the ordinary word "re·seller". Those are
# protocol facts, not synonym drift. Each entry is "pattern#canonical" (`#`
# delimiter, since the pattern itself contains `|`).
bound_l='(^|[^A-Za-z0-9._/-])'
bound_r='([^A-Za-z0-9._/-]|$)'
vocab=(
  "${bound_l}[Bb]uyers?${bound_r}#Requester"
  "${bound_l}[Ss]ellers?${bound_r}#Provider"
)
for entry in "${vocab[@]}"; do
  p=${entry%%#*}; canon=${entry#*#}
  assert_ere "$p" || { status=1; continue; }
  hits=$(grep -rEn -- "$p" "${roots[@]}" 2>/dev/null | drop_history)
  if [ -n "$hits" ]; then
    echo "::error::non-canonical role vocabulary (prose) — use '${canon}' (Requester/Provider are the standard role terms):"
    echo "$hits"
    status=1
  fi
done

# --- 1c. Enum wire numbers must not appear in prose ------------------------
# Docs cite an enum by its named constant, never its wire integer: nobody sends
# the number, they send the name, and a hand-typed number is the one thing that
# can silently drift from the proto (a page once said "value 9" for a 7). The
# named constant is autolinked / directive-rendered and cannot drift; the number
# adds nothing a reader needs. Ban `SOME_CONSTANT (value N)` outright so the
# generator's guarantees aren't bypassed by a parenthesised integer in a
# sentence. Matches an ALL_CAPS constant (optionally back-ticked) directly
# followed by a "(value N)" annotation.
num_hits=$(grep -rEn -- '[A-Z][A-Z0-9_]{4,}`?[[:space:]]*\(value[[:space:]]*[0-9]+\)' "${roots[@]}" 2>/dev/null | drop_history)
if [ -n "$num_hits" ]; then
  echo "::error::enum wire number hand-typed in prose — cite the named constant only, drop the '(value N)':"
  echo "$num_hits"
  status=1
fi

# --- 1d. Deprecated, never-sent values must not be named in the guides ------
# OFFER_ABSENCE_REASON_SCOPE_INSUFFICIENT and DENIAL_REASON_SCOPE_INSUFFICIENT
# are deprecated and never sent: a URI whose terms are all hidden is answered
# with NOT_IN_CATALOG, like an unknown URI (the existence-hiding rule on
# LicenseTerm.scopes).
# The guides once told an Exchange to send them and an agent how to react to
# them. The proto must keep naming them (the numbers stay reserved), so this
# check skips proto/fora and covers only the authored guides. The reference
# tables render both values from the descriptor, marked deprecated, without the
# directive source ever naming them, so the ban does not reach the reference.
deprecated_roots=(website/src/content docs)
dep_hits=$(grep -rEn -- 'SCOPE_INSUFFICIENT' "${deprecated_roots[@]}" 2>/dev/null | drop_history)
if [ -n "$dep_hits" ]; then
  echo "::error::deprecated, never-sent reason named in the guides — describe the existence-hiding rule (a URI with no visible term is answered NOT_IN_CATALOG) instead:"
  echo "$dep_hits"
  status=1
fi

# --- 2. Positive facts: required identifiers MUST be documented -------------
# A denylist is necessary but not sufficient: it cannot catch a value that was
# silently dropped from a "closed enum" table or a registry that drifted. These
# assertions fail the build when a live wire value is missing from the doc that
# claims to enumerate it.

# (The former "every DenialReason value appears in event-types.mdx" check was
# removed: event-types now renders the enum via `::proto-enum{name=DenialReason}`,
# which emits every value straight from the proto — coverage is structural, and the
# remark-proto guard forbids re-introducing a hand-typed copy. The grep here would
# only have searched the directive source, not the rendered values.)

# Delegation-claim registry guard. Apart from the JWT-only claims below,
# registered claims are named `fora_<field>` for a deprecated Delegation proto
# field (the profile 1.0 mirrors). Derive claim names from the authentication page
# and require each remaining claim to map to such a field, so typos and orphaned
# mirror claims fail the build. The profile 1.1 claims, in the case arm below, are
# JWT-only, and their strict claim lists close the set.
# Scope the field lookup to the deprecated fields of the Delegation message only:
# grepping the whole proto would falsely accept e.g. `fora_offer_id` (offer_id
# exists on TransactionItem, not Delegation), and the 1.1 fields `presentation`
# and `links` have no claim. Each declaration is joined onto one line first, so a
# field whose options wrap is still read whole.
deleg_block=$(awk '/^message Delegation \{/,/^\}/' "$proto_fora" \
  | awk '/^[[:space:]]*\/\//{next} {decl = decl $0} /;/{print decl; decl = ""}' \
  | grep 'deprecated = true' || true)
claim_n=0
while read -r claim; do
  [ -z "$claim" ] && continue
  claim_n=$((claim_n + 1))
  # Chain structure, advisory metadata and the profile 1.1 claims live only
  # inside the signed tokens.
  case "$claim" in
    fora_parent|fora_advisory) continue ;;
    fora_ent|fora_prev|fora_quotas|fora_period_start|fora_period_end) continue ;;
  esac
  field=${claim#fora_}
  # Defensive: only [a-z_] field names are expected. Reject anything else rather
  # than interpolate it into the grep pattern below, so a future change to the
  # extraction regex can never smuggle a regex metacharacter into the match.
  if ! [[ "$field" =~ ^[a-z_]+$ ]]; then
    echo "::error::registered delegation claim '${claim}' has an unexpected field name '${field}' (only [a-z_] permitted)"
    status=1
    continue
  fi
  if ! grep -qE "[[:space:]]${field}[[:space:]]*=" <<<"$deleg_block"; then
    echo "::error::registered delegation claim '${claim}' has no matching deprecated '${field}' field on the Delegation proto message"
    status=1
  fi
done < <(grep -oE 'fora_[a-z][a-z_]*' "$auth" | sort -u)
if [ "$claim_n" -eq 0 ]; then
  echo "::error::doc-conformance: no fora_* delegation claims found in ${auth} — extraction drifted; this check would pass vacuously"
  status=1
fi

# --- 3. Wrong-org references -----------------------------------------------
# The project lives at github.com/FORA-Protocol. The pre-rename org literal must not
# appear anywhere — code, docs, config, copyright. The match is case-sensitive: an org,
# a module path or a package name is written in lower case, while the company's name in
# prose ("Postindustria runs the console on this site") is a fact about an operator,
# not a stale reference. The literal is built from two pieces below so this script
# does not contain it verbatim, and therefore scans its own file too (no
# self-exclusion blind spot).
old_org='postin''dustria'
# The company's own website, postindustria.com, is a link to the company, not a
# stale org reference, so a match followed by ".com" is allowed.
org_hits=$(git grep -nE "${old_org}([^.]|\.[^c]|\.c[^o]|\.co[^m]|$)" -- . 2>/dev/null || true)
if [ -n "$org_hits" ]; then
  echo "::error::stale '${old_org}' org reference (the project is github.com/FORA-Protocol):"
  echo "$org_hits"
  status=1
fi

# --- 4. Pre-rename protocol-name residue -----------------------------------
# The protocol is FORA (Federated Open Resource Access). The pre-rename name must
# not reappear — not in code, docs, config, generated output or fixtures. Same
# construction as the org guard above: the literal is built from two pieces so this
# script does not contain it verbatim and therefore scans its own file too.
#
# A bare case-insensitive match is safe here, which is unusual for a four-letter
# token. It was verified at rename time that the tree contains no ordinary English
# use of the old name — none of its compounds (the vehicle-incline sense, the
# gradual-increase sense) appears anywhere — and no third-party package embeds it,
# so every hit is the old brand and there is no allowlist to maintain. Note this
# comment may not spell the token either: the guard scans its own file.
old_name='ra''mp'
name_hits=$(git grep -niI "$old_name" -- . 2>/dev/null || true)
if [ -n "$name_hits" ]; then
  echo "::error::pre-rename '${old_name}' residue (the protocol is FORA):"
  echo "$name_hits"
  status=1
fi

# --- 5. Real companies the example cast replaced ----------------------------
# Examples once used real companies as their actors (a publisher, an agent's
# operator or product, a verifier, a law firm, a data vendor). The fictional cast
# replaced them, and these are the hosts and identifiers they acted under (a
# scanner maker's name, and its registered DICOM UID root), so an example that
# drifts back to one fails here, in any tracked file: code, tests, corpora, pages
# and docs. The list is the recast's, so it holds companies only. The registries
# and public bodies the docs cite where the text is about them (arXiv, Crossref,
# a patent office, an official journal) are not actors and are not listed, nor is
# a host the docs still cite as a real article's source. The patterns built on
# the name a company's examples used refuse the forms the recast replaced: its
# hosts, its company names, and the ids, scopes and namespaces built on the name.
# They do not refuse the bare word, because ACME is also the RFC 8555 protocol the
# proto cites, and a host-rule test uses it after an underscore. A match is
# case-blind and may start a line. Each pattern is built from two pieces, like the guards above,
# so this script scans its own file too; the history files are left out, as in
# section 1.
replaced_hosts=(
  'dn''b\.com' 'true''pic\.com' 'kirk''land\.com' 'wolters''kluwer\.com' 'tci''a\.org'
  'cancerimaging''archive\.net' '(research|agents?|iam|fora-internal)\.acm''e\.com'
  'acm''e[ -](ai|corp|gmbh|research)' '(^|[^_a-z])acm''e\.(example|internal)'
  '[-_:/"]acm''e([-_/":<]|$)'
  'anthro''pic\.com' 'clau''de\.ai' 'apne''ws\.com' '(^|[^a-z])a''p\.org' 'arstech''nica\.com'
  'digi''cert\.com' 'double''verify\.com' 'elsev''ier\.com' 'gum''gum\.com' 'hea''rst\.com'
  'integral''ads\.com' '(^|[^a-z])natu''re\.com' 'np''r\.org' 'nyti''mes\.com' 'pod''trac\.com'
  'reu''ters\.com' 'science''direct\.com' 'sprin''ger\.com' 'springer''nature\.com'
  'stanf''ord\.edu' 'plo''s\.org' 'core''logic'
  '(^|[^a-z])ge medical ''systems' '(^|[^0-9.])1\.2\.840\.''113619'
)
for p in "${replaced_hosts[@]}"; do
  assert_ere "$p" || { status=1; continue; }
  host_hits=$(git grep -niIE -- "$p" -- . 2>/dev/null | drop_history)
  if [ -n "$host_hits" ]; then
    echo "::error::a real company the example cast replaced is back: $p"
    echo "$host_hits"
    status=1
  fi
done

if [ "$status" -eq 0 ]; then
  echo "doc-conformance: clean"
fi
exit "$status"
