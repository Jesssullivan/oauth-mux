import test from "node:test";
import assert from "node:assert/strict";
import { ADAPTERS, getAdapter } from "./adapters.mjs";
import { acquireGrant } from "./acquisition.mjs";
import { AcquisitionError, validateCapsule, MAX_SECRET_BYTES } from "./protocol.mjs";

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
