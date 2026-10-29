# Browser acquisition contract

Status: active subordinate contract for the experimental, unshipped native reset.
This document defines validation and join requirements, not live provider support.
Synthetic fixtures establish only the predicates exercised by the focused local
tests. No browser, provider, or production enrollment gate is claimed here.

## Declarations and production gate

`extensions/shared/adapters.mjs` and `src/browser_bridge.zig` carry matching fixed
provider declarations. Callers cannot supply an identity URL, cookie/storage
allowlist, audience, purpose, renewal owner, binding, or browser partition policy.

| Adapter | Fixed identity reader | Acquisition status |
| --- | --- | --- |
| Codex | Unreviewed; empty endpoint | `blocked_pending_schema_proof` |
| Claude | Unreviewed; empty endpoint | `blocked_pending_schema_proof` |
| GitHub | `GET https://api.github.com/user`, declared but unverified | `blocked_pending_schema_proof` |
| Fixture | `GET https://fixture.invalid/account` | Test-only explicit fixture |

A nonempty endpoint is not provider proof. Production enablement requires a
reviewed response schema and independently verified provider identity, exact
cookie/storage declarations, and the complete daemon join below. Until then the
extension performs no credential read and native import returns
`NeedsProviderAdapterProof`. An adapter object, fixture response, schema, or
successful source connection cannot relax this gate.

All declarations use purpose `identity_observation`, audience equal to the exact
HTTPS provider origin, and renewal authority `external`. Browser read permission
is not API-call authorization. Import never transfers refresh ownership.

## Capsule schema and fidelity

Protocol v1 `browser.importGrant` capsules require `kind`, `purpose`, `audience`,
`renewalAuthority`, `browserBound`, `capturedAt`, `context`, `cookies`, and
`storage`; `expiresAt` is optional. `kind` is `browser_session`. Every authority
field must equal the selected fixed declaration, and unknown fields are refused.
The complete compact serialized capsule, including context and schema overhead,
is limited to 128 KiB in both JavaScript and native decode, not merely the sum of
secret values.

Cookies are limited to exact declared name, domain, path, and `hostOnly` tuples;
independent name/path lists cannot create undeclared cross-product tuples.
Secure transport, bounded values, SameSite syntax, session/persistent expiry
shape, and duplicate detection are mandatory. Storage is limited to exact
origin/key declarations. Every capsule, including storage-only import, carries
its selected `storeId` and exact partition/FPI context. Every cookie must match
that capsule context; mixed or undeclared contexts are refused rather than
flattened. `unpartitioned` declarations reject any partition key and require an
absent/empty first-party domain. `origin` declarations require the exact provider
origin as `topLevelSite` and the declared first-party domain.

`capturedAt` and `expiresAt` are nonnegative integral Unix seconds. Capture may
not be in the future beyond the bounded clock-skew allowance. Expiry must be
after capture and daemon receipt, and no later than any persistent cookie expiry.
Acquisition uses the earliest persistent provider expiry. Session cookies retain
unknown provider expiry instead of receiving an invented lifetime. Custody may
shorten validity but never extend it; expiry is checked again at admission and
materialization.

`browserBound=false` with binding `reusable` is currently exercised only by the
fixture. A `browser_required` declaration cannot be materialized as a portable
Cookie header. `src/browser_grant.zig` independently checks exact audience,
store, partition/FPI, path, expiry, and declaration scope and carries purpose,
audience, context, custody ceiling, and provider expiry with scoped headers.
Transport deep-copies that metadata and admits browser authorization only for an
`identity_observation` purpose and a fixed identity endpoint whose exact HTTPS
origin, host, and path match. In particular, a `github.com` browser audience is
not authority for `api.github.com/user`; this creates no GitHub acquisition path.

## Required daemon join

The engine lane must complete all of these before changing any production
`grantExport`/`ExportCapability` value:

1. Resolve the connected authorized source and exact browser provenance, check
   disconnect/forget tombstones and generations, and keep the operation bounded.
2. Persist a secret-free mutation intent before credential work. Bind its stable
   operation/request identity to method, adapter, source, provenance, authority
   fields, context metadata, and a cryptographic capsule digest. Same identity
   plus same intent returns the original receipt; same identity plus a different
   intent conflicts. Lost replies remain indeterminate and cannot replay accepted
   work or duplicate enrollment. A read-only `browser.importOutcome` query uses a
   fresh correlation ID plus the original operation/request ID and exact source,
   provenance and context. It returns bounded `pending`, `success` or `failure`
   metadata without a capsule; terminal failure uses a fixed redacted reason.
   Source-generation changes fence pending completion and settle it as
   `source_changed`, while late provider completions cannot enroll after removal.
3. Materialize only the declared fields in memory, verify identity with the fixed
   HTTPS GET and reviewed response schema, and bind the result to the same source
   context and capsule. Do not follow redirects into caller-selected or different
   authority. Never infer identity from labels, cookies, storage, or browser IDs.
4. Encrypt before every SQLite, journal, or backup write. Atomically commit the
   verified identity/account association, ciphertext grant, external renewal
   ownership, purpose/audience/binding, source lineage, context, expiry ceilings,
   and durable mutation receipt. Erase transient plaintext on all exits.
5. Recheck source/forget generations, provider and custody expiry at commit,
   admission, and materialization. Quarantine ambiguous identity/rotation and
   never restore spent credentials. Browser-bound grants stay browser-bound.

The synthetic fixture join above is implemented in `src/engine.zig` and covered
by provider-free engine tests. Durable authority survives restart, and an
identity-submission failure becomes a terminal redacted failure before any
worker-local capsule can be retained or enrolled late. This remains experimental
and unshipped: production adapters stay disabled, and neither the native
validation/forwarding path nor these synthetic joins are production enrollment,
provider compatibility, or live-continuity evidence.

## Extension join requirements

The extension lane must obtain adapters only through the fixed registry, keep
production acquisition blocked, use selected attended context, and project cookie
events without reading their values. It must retain only opaque source metadata
and secret-free pending mutation identities, never capsules. Retries keep the
original stable identity; superseding disconnects retain their own intent and do
not replay an uncertain import. Optional health capability `import_recovery`
advertises the read-only outcome query, never export or usable account authority.
The extension checks that capability on the same native-health exchange before
posting `browser.importOutcome`; an older daemon without it receives no outcome
call, while the original request stays `completion_unknown` without a provider or
cookie read. Reconcile and cookie-triggered work otherwise query the retained
import's outcome before capture. Pending remains `completion_unknown`, success becomes
`grant_submitted`, and failure becomes `grant_failed`; only a subsequent fresh
reconcile may capture a new capsule. Query errors and wrong source/operation
replies retain the original request. Provider proof and daemon receipts, not a
local `connected` status, are prerequisites for reporting a verified or usable
grant.

Focused synthetic coverage lives in `shared/browser-contract.fixture.test.mjs`,
`shared/bridge.test.mjs`, `src/browser_bridge.zig`, and `src/browser_grant.zig`.
