import test from "node:test";
import assert from "node:assert/strict";
import { ADAPTERS, getAdapter } from "./adapters.mjs";
import { acquireGrant } from "./acquisition.mjs";
import { AcquisitionError, validateCapsule, selectedBrowserContext, MAX_SECRET_BYTES } from "./protocol.mjs";

const fixture = getAdapter("fixture", { allowFixture: true });
const capsule = Object.freeze({
  kind: "browser_session",
  purpose: "identity_observation",
  audience: "https://fixture.invalid",
  renewalAuthority: "external",
  browserBound: false,
  capturedAt: 1000,
  expiresAt: 1200,
  context: Object.freeze({ storeId: "fixture-store", firstPartyDomain: "" }),
  cookies: Object.freeze([Object.freeze({
    name: "omux_fixture_session",
    value: "synthetic-fixture-value",
    domain: "fixture.invalid",
    path: "/",
    secure: true,
    httpOnly: true,
    hostOnly: true,
    session: false,
    sameSite: "strict",
    storeId: "fixture-store",
    expirationDate: 1200,
  })]),
  storage: Object.freeze([]),
});
const fails = code => error => error instanceof AcquisitionError && error.code === code;

test("browser contract fixture fixes authority, audience, binding and expiry", () => {
  assert.equal(validateCapsule(capsule, fixture), capsule);
  assert.equal(fixture.identityMethod, "GET");
  assert.equal(fixture.identityEndpoint, "https://fixture.invalid/account");
  assert.equal(fixture.binding, "reusable");
  assert.equal(fixture.browserBound, false);
  assert.equal(fixture.renewalAuthority, "external");
  for (const [key, value] of [["purpose", "terminal_api"], ["audience", "https://other.invalid"], ["renewalAuthority", "omux"], ["browserBound", true], ["expiresAt", 1201]]) {
    assert.throws(() => validateCapsule({ ...capsule, [key]: value }, fixture));
  }
  const withoutAudience = { ...capsule };
  delete withoutAudience.audience;
  assert.throws(() => validateCapsule(withoutAudience, fixture), fails("invalid_fields"));
  assert.throws(() => validateCapsule({ ...capsule, storage: [{ origin: fixture.origin, key: "omux_fixture_state", value: "" }] }, fixture), fails("invalid_string"));
});

test("browser contract fixture refuses undeclared store partition and FPI expansion", () => {
  for (const context of [
    { partitionKey: { topLevelSite: fixture.origin } },
    { firstPartyDomain: "fixture.invalid" },
    { storeId: "other-store" },
    { storeId: "other-store", partitionKey: { topLevelSite: fixture.origin } },
  ]) {
    const candidate = { ...capsule, cookies: [{ ...capsule.cookies[0], ...context }] };
    assert.throws(() => validateCapsule(candidate, fixture), fails("wrong_cookie_partition"));
  }
});

test("partition keys require absence or one exact object, never null or malformed values", () => {
  const malformed = [null, "https://fixture.invalid", "", {}, [], 0, { topLevelSite: "https://other.invalid" }, { topLevelSite: fixture.origin }, { topLevelSite: fixture.origin, hasCrossSiteAncestor: true }, { topLevelSite: fixture.origin, hasCrossSiteAncestor: "false" }];
  for (const partitionKey of malformed) {
    assert.throws(() => validateCapsule({ ...capsule, cookies: [{ ...capsule.cookies[0], partitionKey }] }, fixture));
    assert.throws(() => validateCapsule({ ...capsule, context: { ...capsule.context, partitionKey } }, fixture));
  }
  const partitionedAdapter = { ...fixture, browserContext: { partition: "origin", firefoxFirstPartyDomain: "fixture.invalid", hasCrossSiteAncestor: false } };
  const context = { storeId: "fixture-store", firstPartyDomain: "fixture.invalid", partitionKey: { topLevelSite: fixture.origin, hasCrossSiteAncestor: false } };
  const partitioned = { ...capsule, context, cookies: [{ ...capsule.cookies[0], firstPartyDomain: "fixture.invalid", partitionKey: context.partitionKey }] };
  assert.equal(validateCapsule(partitioned, partitionedAdapter), partitioned);
  for (const partitionKey of malformed) {
    assert.throws(() => validateCapsule({ ...partitioned, cookies: [{ ...partitioned.cookies[0], partitionKey }] }, partitionedAdapter));
    assert.throws(() => validateCapsule({ ...partitioned, context: { ...context, partitionKey } }, partitionedAdapter));
  }
  const undeclaredAncestor = { ...fixture, browserContext: { partition: "origin", firefoxFirstPartyDomain: "fixture.invalid" } };
  assert.throws(() => selectedBrowserContext("fixture-store", undeclaredAncestor), fails("wrong_cookie_partition"));
  assert.throws(() => validateCapsule(partitioned, undeclaredAncestor), fails("wrong_cookie_partition"));
});

test("storage-only capsules retain context and count complete serialized size", () => {
  const storageOnly = { ...capsule, cookies: [], storage: [{ origin: fixture.origin, key: "omux_fixture_state", value: "synthetic-storage" }] };
  assert.equal(validateCapsule(storageOnly, fixture).context.storeId, "fixture-store");
  const missingContext = { ...storageOnly };
  delete missingContext.context;
  assert.throws(() => validateCapsule(missingContext, fixture), fails("invalid_fields"));
  const storageKeys = Array.from({ length: 16 }, (_, index) => `fixture-${index}`);
  const boundedAdapter = { ...fixture, storageKeys };
  const storage = count => storageKeys.slice(0, count).map(key => ({ origin: fixture.origin, key, value: "x".repeat(MAX_SECRET_BYTES) }));
  validateCapsule({ ...storageOnly, storage: storage(15) }, boundedAdapter);
  assert.throws(() => validateCapsule({ ...storageOnly, storage: storage(16) }, boundedAdapter), fails("capsule_too_large"));
});

test("production declarations have fixed authority but no enabled acquisition path", async () => {
  assert.equal(ADAPTERS.codex.identityEndpoint, "");
  assert.equal(ADAPTERS.claude.identityEndpoint, "");
  assert.equal(ADAPTERS.github.identityMethod, "GET");
  assert.equal(ADAPTERS.github.identityEndpoint, "https://api.github.com/user");
  for (const adapter of Object.values(ADAPTERS)) {
    assert.equal(adapter.audience, adapter.origin);
    assert.equal(adapter.purpose, "identity_observation");
    assert.equal(adapter.renewalAuthority, "external");
    assert.equal(adapter.grantExport, "blocked_pending_schema_proof");
    assert.equal(adapter.cookies.length, 0);
    assert.equal(adapter.storageKeys.length, 0);
    let reads = 0;
    await assert.rejects(acquireGrant({ adapter, cookies: { async getAll() { reads++; } } }), fails("grant_export_unproven"));
    assert.equal(reads, 0);
    assert.throws(() => validateCapsule(capsule, adapter), fails("grant_export_unproven"));
  }
});

test("invalid capture selectors fail before a fixture browser read", async () => {
  for (const options of [{ now: () => Number.NaN }, { now: () => 1000, storeId: "../store" }]) {
    let reads = 0;
    await assert.rejects(acquireGrant({ adapter: fixture, cookies: { async getAll() { reads++; return []; } }, ...options }));
    assert.equal(reads, 0);
  }
});
