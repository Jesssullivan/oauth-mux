import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { inflateRawSync } from "node:zlib";
import { ADAPTERS, getAdapter, hostPermission } from "./adapters.mjs";
import { AcquisitionError, makeEnvelope, validateEnvelope, validateCapsule, validateResponse, MAX_SECRET_BYTES } from "./protocol.mjs";
import { acquireGrant, projectCookieChange } from "./acquisition.mjs";
import { BrowserService, publicError } from "./service.mjs";
import { sendNativeRequest } from "./native.mjs";
import "./browser-contract.fixture.test.mjs";

const adapter = getAdapter("fixture", { allowFixture: true });
const fakeValue = "synthetic-test-value";
const cookie = (overrides = {}) => ({ name: "omux_fixture_session", value: fakeValue, domain: "fixture.invalid", path: "/", secure: true, httpOnly: true, hostOnly: true, session: false, sameSite: "lax", storeId: "container-4", expirationDate: 1200.75, ...overrides });
const capsule = (overrides = {}) => ({ kind: "browser_session", purpose: "identity_observation", audience: adapter.audience, renewalAuthority: "external", browserBound: false, capturedAt: 1000, expiresAt: 1200, context: { storeId: "container-4", firstPartyDomain: "" }, cookies: [cookie()], storage: [], ...overrides });
const envelope = (method, extra = {}, overrides = {}) => ({ version: 1, id: "request-1", method, params: { sourceId: "source-1", adapter: "fixture", origin: adapter.origin, context: { storeId: "container-4", firstPartyDomain: "" }, provenance: { browser: "firefox", extensionId: "browser-sources@omux.xoxd.ai", channel: "release" }, ...extra }, ...overrides });
const fixtureOptions = { allowFixture: true };
const fails = (code) => error => error instanceof AcquisitionError && error.code === code;

function event() {
  const listeners = new Set();
  return { addListener(listener) { listeners.add(listener); }, removeListener(listener) { listeners.delete(listener); }, emit(...values) { for (const listener of [...listeners]) listener(...values); }, get size() { return listeners.size; } };
}

function nativePort({ messages = [], healthMessages = [], channel = "release", nativeFailure = false, reply = true, mutationReply, connectRecovery = false, importRecovery = false } = {}) {
  const port = { onMessage: event(), onDisconnect: event(), disconnected: false, postMessage(message) {
    (message.method === "browser.health" ? healthMessages : messages).push(structuredClone(message));
    queueMicrotask(() => {
      if (port.disconnected) return;
      if (nativeFailure && message.method !== "browser.health") port.onDisconnect.emit();
      else if (reply) {
        const response = message.method !== "browser.health" && mutationReply ? mutationReply(message) : { version: 1, id: message.id, result: message.method === "browser.health" ? { status: "ready", custody_available: true, provider_access: false, protocolVersion: 1, channel, capabilities: { source_connection: true, production_export: false, ...(connectRecovery ? { connect_recovery: true } : {}), ...(importRecovery ? { import_recovery: true } : {}) } } : { accepted: true } };
        if (response === null) port.onDisconnect.emit();
        else port.onMessage.emit(response);
      }
    });
  }, disconnect() { port.disconnected = true; port.onDisconnect.emit(); } };
  return port;
}

function browserMock({ selectedAdapter = "fixture", storeId = "container-4", nativeFailure = false, grantCookies = [cookie()], permission = true } = {}) {
  const persisted = {};
  const messages = [];
  const cookieQueries = [];
  const removedPermissions = [];
  const selected = getAdapter(selectedAdapter, fixtureOptions);
  let idCounter = 0;
  const api = {
    runtime: { id: "browser-sources@omux.xoxd.ai", connectNative(host) {
      assert.equal(host, "ai.xoxd.omux");
      return nativePort({ messages, nativeFailure });
    } },
    storage: { local: { async get(key) { return structuredClone({ [key]: persisted[key] }); }, async set(value) { Object.assign(persisted, structuredClone(value)); } } },
    permissions: { async contains(value) { assert.deepEqual(value, { permissions: ["cookies"], origins: [hostPermission(selected)] }); return permission; }, async remove(value) { removedPermissions.push(value); return true; } },
    tabs: { async query() { return [{ id: 7, url: `${selected.origin}/settings`, cookieStoreId: storeId, incognito: false }]; } },
    cookies: { async getAllCookieStores() { return [{ id: "other-container", tabIds: [8] }, { id: storeId, tabIds: [7] }]; }, async getAll(query) {
      cookieQueries.push(query);
      assert.equal(Object.hasOwn(query, "firstPartyDomain"), true, "Firefox FPI queries must declare their exact context");
      return structuredClone(grantCookies.filter(value => (value.firstPartyDomain ?? "") === query.firstPartyDomain && (value.partitionKey ? value.partitionKey.topLevelSite === query.partitionKey?.topLevelSite : !query.partitionKey)));
    } },
  };
  const service = new BrowserService({ api, browserKind: "firefox", randomId: () => `opaque-${++idCounter}`, now: () => 1000, allowFixture: true, readStorage: async (origin, keys, context) => {
    assert.equal(origin, adapter.origin);
    assert.deepEqual(keys, ["omux_fixture_state"]);
    assert.equal(context.storeId, storeId);
    assert.equal(context.browserKind, "firefox");
    assert.deepEqual(context.browserContext, adapter.browserContext);
    return [{ origin, key: "omux_fixture_state", value: "synthetic-storage-value" }];
  } });
  return { service, api, persisted, messages, cookieQueries, removedPermissions };
}

test("production adapters request only fixed provider origins and export no grants", async () => {
  assert.deepEqual(Object.keys(ADAPTERS), ["codex", "claude", "github"]);
  for (const descriptor of Object.values(ADAPTERS)) {
    assert.equal(descriptor.grantExport, "blocked_pending_schema_proof");
    assert.deepEqual(descriptor.cookies, []);
    assert.deepEqual(descriptor.storageKeys, []);
    let queried = false;
    await assert.rejects(acquireGrant({ adapter: descriptor, cookies: { getAll: async () => { queried = true; } } }), fails("grant_export_unproven"));
    assert.equal(queried, false);
  }
  assert.throws(() => getAdapter("fixture"));
  assert.throws(() => getAdapter("__proto__"));
});

test("protocol rejects general control methods, arbitrary origins and extra fields", () => {
  const connect = envelope("browser.connect", { provenance: { browser: "firefox", extensionId: "browser-sources@omux.xoxd.ai", channel: "release" } });
  assert.equal(validateEnvelope(connect, fixtureOptions), connect);
  assert.throws(() => validateEnvelope({ ...connect, method: "accounts.forget" }, fixtureOptions), fails("unsupported_protocol"));
  assert.throws(() => validateEnvelope({ ...connect, version: 2 }, fixtureOptions), fails("unsupported_protocol"));
  assert.throws(() => validateEnvelope({ ...connect, params: { ...connect.params, origin: "https://fixture.invalid/" } }, fixtureOptions), fails("invalid_origin"));
  assert.throws(() => validateEnvelope({ ...connect, params: { ...connect.params, origin: "https://another.invalid" } }, fixtureOptions), fails("wrong_adapter_origin"));
  assert.throws(() => validateEnvelope({ ...connect, params: { ...connect.params, identity: "assumed-from-browser" } }, fixtureOptions), fails("invalid_fields"));
  assert.throws(() => validateEnvelope({ ...connect, params: { ...connect.params, provenance: { ...connect.params.provenance, token: fakeValue } } }, fixtureOptions), fails("invalid_fields"));
  assert.throws(() => validateEnvelope(envelope("browser.disconnect", { capsule: capsule() }), fixtureOptions), fails("invalid_fields"));
  assert.throws(() => validateEnvelope(connect), fails("unsupported_adapter"));
});

test("source requests require selected context and imports cannot cross store or partition", () => {
  const cases = [
    ["browser.connect", {}],
    ["browser.connectOutcome", { operationId: "operation" }],
    ["browser.importOutcome", { operationId: "operation" }],
    ["browser.reconcile", {}],
    ["browser.disconnect", {}],
    ["browser.observation", { observation: { resource: "fixture.calls", unit: "calls", value: 1, observedAt: 1000 } }],
    ["browser.importGrant", { capsule: capsule() }],
  ];
  for (const [method, extra] of cases) {
    const candidate = envelope(method, extra);
    assert.equal(validateEnvelope(candidate, fixtureOptions), candidate);
    const missing = structuredClone(candidate);
    delete missing.params.context;
    assert.throws(() => validateEnvelope(missing, fixtureOptions), fails("invalid_fields"));
  }
  const request = envelope("browser.importGrant", { capsule: capsule() });
  for (const context of [{ storeId: "other-store", firstPartyDomain: "" }, { storeId: "container-4", firstPartyDomain: "", partitionKey: null }, { storeId: "container-4", firstPartyDomain: "", partitionKey: "https://fixture.invalid" }]) {
    assert.throws(() => validateEnvelope({ ...request, params: { ...request.params, context } }, fixtureOptions));
  }
});

test("grant authority stays external and purpose-limited, with bounded provider validity", () => {
  assert.equal(validateCapsule(capsule(), adapter).expiresAt, 1200);
  for (const value of [capsule({ purpose: "terminal_api" }), capsule({ audience: "https://other.invalid" }), capsule({ renewalAuthority: "omux" }), capsule({ browserBound: true })]) assert.throws(() => validateCapsule(value, adapter), fails("invalid_grant_authority"));
  assert.throws(() => validateCapsule(capsule({ expiresAt: 1201 }), adapter), fails("invalid_grant_expiry"));
  assert.throws(() => validateCapsule(capsule({ expiresAt: 1000 }), adapter), fails("expired_grant"));
  assert.throws(() => validateCapsule(capsule({ capturedAt: 0.5 }), adapter), fails("invalid_time"));
  assert.throws(() => validateCapsule(capsule({ cookies: [], storage: [] }), adapter), fails("empty_grant"));
  assert.throws(() => validateCapsule(capsule({ rawHtml: fakeValue }), adapter), fails("invalid_fields"));
  assert.throws(() => validateCapsule(capsule(), ADAPTERS.codex), fails("grant_export_unproven"));
});

test("cookies and storage retain declared scope and reject source mixing", () => {
  const partitionedAdapter = { ...adapter, browserContext: { partition: "origin", firefoxFirstPartyDomain: "fixture.invalid", hasCrossSiteAncestor: false } };
  const partitioned = cookie({ partitionKey: { topLevelSite: adapter.origin, hasCrossSiteAncestor: false }, firstPartyDomain: "fixture.invalid" });
  const withPartition = overrides => capsule({ context: { storeId: "container-4", firstPartyDomain: "fixture.invalid", partitionKey: { topLevelSite: adapter.origin, hasCrossSiteAncestor: false } }, ...overrides });
  assert.throws(() => validateCapsule(capsule({ cookies: [partitioned] }), adapter), fails("wrong_cookie_partition"));
  assert.deepEqual(validateCapsule(withPartition({ cookies: [partitioned] }), partitionedAdapter).cookies[0], partitioned);
  assert.throws(() => validateCapsule(withPartition({ cookies: [cookie()] }), partitionedAdapter), fails("wrong_cookie_partition"));
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ storeId: "a" }), cookie({ storeId: "b" })] }), adapter), fails("wrong_cookie_partition"));
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie(), cookie()] }), adapter), fails("duplicate_cookie"));
  assert.throws(() => validateCapsule(withPartition({ cookies: [partitioned, cookie({ partitionKey: { hasCrossSiteAncestor: false, topLevelSite: adapter.origin }, firstPartyDomain: "fixture.invalid" })] }), partitionedAdapter), fails("duplicate_cookie"));
  assert.throws(() => validateCapsule(withPartition({ cookies: [cookie({ partitionKey: { topLevelSite: "https://other.invalid" }, firstPartyDomain: "fixture.invalid" })] }), partitionedAdapter), fails("wrong_cookie_partition"));
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ firstPartyDomain: "other.invalid" })] }), adapter), fails("wrong_cookie_partition"));
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ hostOnly: false })] }), adapter), fails("undeclared_cookie"));
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ path: "/private" })] }), adapter), fails("undeclared_cookie"));
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ secure: false })] }), adapter), fails("invalid_cookie"));
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ value: "unexpected;cookie" })] }), adapter), fails("invalid_cookie_value"));
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ value: "unexpected cookie" })] }), adapter), fails("invalid_cookie_value"));
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ value: "" })] }), adapter), fails("invalid_string"));
  for (const value of ['unexpected,cookie', 'unexpected"cookie', 'unexpected\\cookie']) assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ value })] }), adapter), fails("invalid_cookie_value"));
  assert.throws(() => validateCapsule(withPartition({ cookies: [partitioned, partitioned] }), partitionedAdapter), fails("duplicate_cookie"));
  assert.throws(() => validateCapsule(capsule({ storage: [{ origin: adapter.origin, key: "all-local-storage", value: fakeValue }] }), adapter), fails("undeclared_storage"));
  assert.throws(() => validateCapsule(capsule({ storage: [{ origin: "https://other.invalid", key: "omux_fixture_state", value: fakeValue }] }), adapter), fails("undeclared_storage"));
});

test("secret payload limits count UTF-8 bytes rather than characters", () => {
  validateCapsule(capsule({ storage: [{ origin: adapter.origin, key: "omux_fixture_state", value: "é".repeat(MAX_SECRET_BYTES / 2) }] }), adapter);
  assert.throws(() => validateCapsule(capsule({ storage: [{ origin: adapter.origin, key: "omux_fixture_state", value: "é".repeat(MAX_SECRET_BYTES / 2 + 1) }] }), adapter), fails("invalid_string"));
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ value: "x".repeat(MAX_SECRET_BYTES + 1) })] }), adapter), fails("invalid_string"));
});

test("unpartitioned acquisition queries only declared cookies and filters unrelated contexts", async () => {
  const good = cookie();
  const values = [good, cookie({ name: "other" }), cookie({ storeId: "other-container" }), cookie({ path: "/private" }), cookie({ expirationDate: 999 }), cookie({ partitionKey: null }), cookie({ partitionKey: "" }), cookie({ partitionKey: "https://fixture.invalid" }), cookie({ partitionKey: {} }), cookie({ partitionKey: { topLevelSite: "https://other.invalid" } }), cookie({ firstPartyDomain: "other.invalid" })];
  const queries = [];
  const captured = await acquireGrant({ adapter, storeId: "container-4", now: () => 1000.4, cookies: { async getAll(query) { queries.push(query); return values; } }, readStorage: async () => [{ origin: adapter.origin, key: "omux_fixture_state", value: "fixture" }] });
  assert.deepEqual(queries, [{ url: "https://fixture.invalid/", name: "omux_fixture_session", storeId: "container-4" }]);
  assert.deepEqual(captured.cookies, [good]);
  assert.equal(captured.capturedAt, 1000);
  assert.equal(captured.expiresAt, 1200);
  assert.equal(captured.renewalAuthority, "external");
  for (const context of [{ storeId: "other-store", firstPartyDomain: "" }, { storeId: "container-4", firstPartyDomain: "", partitionKey: null }]) {
    let reads = 0;
    await assert.rejects(acquireGrant({ adapter, storeId: "container-4", context, now: () => 1000, cookies: { async getAll() { reads++; return [good]; } }, readStorage: async () => [] }));
    assert.equal(reads, 0);
  }
});

test("partitioned Firefox acquisition explicitly supplies adapter-declared partition and FPI context", async () => {
  const partitionedAdapter = { ...adapter, browserContext: { partition: "origin", firefoxFirstPartyDomain: "fixture.invalid", hasCrossSiteAncestor: false } };
  const good = cookie({ partitionKey: { topLevelSite: adapter.origin, hasCrossSiteAncestor: false }, firstPartyDomain: "fixture.invalid" });
  let queried = false;
  const captured = await acquireGrant({ adapter: partitionedAdapter, storeId: "container-4", browserKind: "firefox", now: () => 1000, readStorage: async () => [], cookies: { async getAll(query) {
    assert.deepEqual(query, { url: "https://fixture.invalid/", name: "omux_fixture_session", storeId: "container-4", partitionKey: { topLevelSite: adapter.origin }, firstPartyDomain: "fixture.invalid" });
    queried = true;
    return [good,
      cookie({ partitionKey: null, firstPartyDomain: "fixture.invalid" }),
      cookie({ partitionKey: "", firstPartyDomain: "fixture.invalid" }),
      cookie({ partitionKey: "https://fixture.invalid", firstPartyDomain: "fixture.invalid" }),
      cookie({ partitionKey: {}, firstPartyDomain: "fixture.invalid" }),
      cookie({ firstPartyDomain: "fixture.invalid" })];
  } } });
  assert.equal(queried, true);
  assert.deepEqual(captured.cookies, [good]);
  assert.equal(captured.context.partitionKey.hasCrossSiteAncestor, false);
  for (const partitionKey of [{ topLevelSite: adapter.origin }, { topLevelSite: adapter.origin, hasCrossSiteAncestor: true }, { topLevelSite: adapter.origin, hasCrossSiteAncestor: "false" }]) {
    await assert.rejects(acquireGrant({ adapter: partitionedAdapter, storeId: "container-4", browserKind: "firefox", now: () => 1000, readStorage: async () => [], cookies: { async getAll() {
      return [cookie({ partitionKey, firstPartyDomain: "fixture.invalid" })];
    } } }));
  }
});

test("session cookies preserve unknown expiry without fabricating validity", async () => {
  const sessionCookie = cookie({ session: true });
  delete sessionCookie.expirationDate;
  const captured = await acquireGrant({ adapter, storeId: "container-4", now: () => 1000, cookies: { async getAll() { return [sessionCookie]; } }, readStorage: async () => [] });
  assert.equal(Object.hasOwn(captured, "expiresAt"), false);
  assert.equal(captured.cookies[0].session, true);
  assert.throws(() => validateCapsule(capsule({ cookies: [cookie({ session: true })] }), adapter), fails("invalid_cookie_expiry"));
});

test("observations use typed finite capacity without credential additions", () => {
  const observation = { resource: "fixture.calls", unit: "calls", value: 4, limit: 10, observedAt: 1000, expiresAt: 1100 };
  validateEnvelope(envelope("browser.observation", { observation }), fixtureOptions);
  for (const bad of [{ ...observation, value: NaN }, { ...observation, limit: 3 }, { ...observation, unit: "credits_and_time" }, { ...observation, expiresAt: 1000 }, { ...observation, credential: fakeValue }]) assert.throws(() => validateEnvelope(envelope("browser.observation", { observation: bad }), fixtureOptions));
});

test("native response validates identity and never propagates arbitrary error content", () => {
  assert.equal(validateResponse({ version: 1, id: "request-1", result: { arbitrary: fakeValue } }, "request-1"), true);
  assert.throws(() => validateResponse({ version: 1, id: "another-request", result: {} }, "request-1"), fails("invalid_native_response"));
  assert.throws(() => validateResponse({ version: 1, id: "request-1", error: { code: "rejected", message: fakeValue } }, "request-1"), fails("daemon_rejected_request"));
  assert.deepEqual(publicError(new Error(fakeValue)), { ok: false, code: "request_failed" });
  assert.deepEqual(publicError(new AcquisitionError("native_host_unavailable")), { ok: false, code: "native_host_unavailable" });
});

test("native port deadlines close transport and remove handlers without exposing platform errors", async () => {
  const port = nativePort({ reply: false });
  let deadline;
  let cleared = false;
  const api = { runtime: { connectNative: () => port, lastError: { message: fakeValue } } };
  const request = sendNativeRequest(api, envelope("browser.reconcile"), { setTimer(callback, milliseconds) { assert.equal(milliseconds, 10000); deadline = callback; return 1; }, clearTimer(handle) { assert.equal(handle, 1); cleared = true; } });
  const rejected = assert.rejects(request, fails("native_host_unavailable"));
  deadline();
  await rejected;
  assert.equal(port.disconnected, true);
  assert.equal(port.onMessage.size, 0);
  assert.equal(port.onDisconnect.size, 0);
  assert.equal(cleared, true);
  // Late native delivery cannot resurrect a failed source operation.
  port.onMessage.emit({ version: 1, id: "request-1", result: {} });
});

test("native successful replies close the one-request transport and cancel its deadline", async () => {
  const port = nativePort();
  let cleared = false;
  const api = { runtime: { connectNative: () => port } };
  const response = await sendNativeRequest(api, envelope("browser.reconcile"), { setTimer() { return 1; }, clearTimer() { cleared = true; } });
  assert.equal(response.id, "request-1");
  assert.equal(port.disconnected, true);
  assert.equal(cleared, true);
  assert.equal(port.onMessage.size, 0);
  assert.equal(port.onDisconnect.size, 0);
});

test("connect and reconcile persist opaque provenance only and reuse source after restart", async () => {
  const mock = browserMock();
  assert.deepEqual(await mock.service.command({ command: "connect", adapter: "fixture" }), { ok: true, status: "grant_submitted" });
  assert.deepEqual(mock.messages.map(message => message.method), ["browser.connect", "browser.importGrant"]);
  const firstSourceId = mock.messages[0].params.sourceId;
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, [{ adapter: "fixture", storeId: "container-4", sourceId: firstSourceId, firstPartyDomain: "" }]);
  assert.equal(mock.messages.every(message => message.params.context.storeId === "container-4"), true);
  assert.equal(mock.messages[1].params.context.storeId, mock.messages[1].params.capsule.context.storeId);
  assert.equal(JSON.stringify(mock.persisted).includes(fakeValue), false);
  assert.equal(mock.messages[0].params.provenance.extensionId, mock.api.runtime.id);
  assert.equal(mock.messages.every(message => message.params.provenance.channel === "release"), true);
  assert.equal(mock.messages[1].params.capsule.renewalAuthority, "external");
  const nextService = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => "after-restart", now: () => 1000, allowFixture: true, readStorage: async () => [] });
  await nextService.command({ command: "reconcile", adapter: "fixture" });
  assert.deepEqual(mock.messages.slice(2).map(message => message.method), ["browser.reconcile", "browser.importGrant"]);
  assert.equal(mock.messages.slice(2).every(message => message.params.provenance.channel === "release"), true);
  assert.equal(mock.messages[2].params.sourceId, firstSourceId);
});

test("production connections communicate provenance without reading/exporting credentials", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  const result = await mock.service.command({ command: "connect", adapter: "codex" });
  assert.deepEqual(result, { ok: true, status: "connected_schema_unproven" });
  assert.deepEqual(mock.messages.map(message => message.method), ["browser.connect"]);
  assert.deepEqual(mock.cookieQueries, []);
  await mock.service.command({ command: "reconcile", adapter: "codex" });
  assert.equal(mock.messages.at(-1).method, "browser.reconcile");
  await mock.service.cookieChanged({ removed: false, cookie: cookie() });
  assert.equal(mock.messages.length, 2);
});

test("raw source provenance requires its declared release or development channel", () => {
  for (const method of ["browser.connect", "browser.reconcile", "browser.disconnect"]) {
    const request = envelope(method);
    const missing = structuredClone(request);
    delete missing.params.provenance.channel;
    assert.throws(() => validateEnvelope(missing, fixtureOptions), fails("invalid_fields"));
    assert.equal(validateEnvelope(request, fixtureOptions).params.provenance.channel, "release");
    const wrongChannel = structuredClone(request);
    wrongChannel.params.provenance.channel = "development";
    assert.throws(() => validateEnvelope(wrongChannel, fixtureOptions), fails("incompatible_native_host"));
    const unknownChannel = structuredClone(request);
    unknownChannel.params.provenance.channel = "unknown";
    assert.throws(() => validateEnvelope(unknownChannel, fixtureOptions), fails("invalid_provenance"));
  }
});

test("declared cookie rotation reimports a fresh externally owned capsule without persisting event data", async () => {
  const mock = browserMock();
  await mock.service.command({ command: "connect", adapter: "fixture" });
  await mock.service.cookieChanged({ removed: false, cookie: cookie({ name: "unrelated" }) });
  await mock.service.cookieChanged({ removed: false, cookie: cookie({ storeId: "other-container" }) });
  await mock.service.cookieChanged({ removed: false, cookie: cookie({ partitionKey: { topLevelSite: "https://other.invalid" } }) });
  assert.equal(mock.messages.length, 2);
  mock.api.cookies.getAll = async () => [cookie({ value: "synthetic-rotated-value", expirationDate: 1300 })];
  await mock.service.cookieChanged({ removed: false, cookie: cookie({ value: "untrusted-event-value" }) });
  assert.equal(mock.messages.length, 3);
  const grant = mock.messages.at(-1).params.capsule;
  assert.equal(grant.cookies[0].value, "synthetic-rotated-value");
  assert.equal(grant.expiresAt, 1300);
  assert.equal(grant.renewalAuthority, "external");
  assert.equal(JSON.stringify(mock.persisted).includes("synthetic-rotated-value"), false);
  assert.equal(JSON.stringify(mock.persisted).includes("untrusted-event-value"), false);
  await mock.service.cookieChanged({ removed: true, cookie: cookie() });
  assert.equal(mock.messages.at(-1).method, "browser.reconcile");
  assert.equal(Object.hasOwn(mock.messages.at(-1).params, "capsule"), false);
  assert.equal(mock.persisted.omuxSourceMetadataV1.length, 1);
});

test("cookie event projection never reads the secret value, including blocked production adapters", async () => {
  const eventCookie = cookie();
  Object.defineProperty(eventCookie, "value", { get() { throw new Error("cookie event secret must not be read"); } });
  assert.deepEqual(projectCookieChange({ removed: false, cookie: eventCookie }, fixtureOptions), { adapter: "fixture", storeId: "container-4", removed: false });
  for (const partitionKey of [null, "", "https://fixture.invalid", {}, { topLevelSite: adapter.origin }]) {
    assert.equal(projectCookieChange({ removed: false, cookie: cookie({ partitionKey }) }, fixtureOptions), null);
  }
  assert.equal(projectCookieChange({ removed: false, cookie: eventCookie }), null);
  const mock = browserMock();
  await mock.service.command({ command: "connect", adapter: "fixture" });
  await mock.service.cookieChanged({ removed: false, cookie: eventCookie });
  assert.equal(mock.messages.length, 3);
});

test("cookie event bursts coalesce one scope per store and cap total queued work during a native stall", async () => {
  const mock = browserMock();
  await mock.service.command({ command: "connect", adapter: "fixture" });
  let unblock;
  const blocked = mock.service.serialized(() => new Promise(resolve => { unblock = resolve; }));
  await Promise.resolve();
  const eventCookie = cookie();
  Object.defineProperty(eventCookie, "value", { get() { throw new Error("queued cookie event must not retain/read credentials"); } });
  const promises = [];
  for (let index = 0; index < 1000; index++) promises.push(mock.service.cookieChanged({ removed: false, cookie: eventCookie }));
  assert.equal(mock.service.pendingCookieWork.size, 1);
  assert.equal(new Set(promises).size, 1);
  for (let index = 0; index < 1000; index++) promises.push(mock.service.cookieChanged({ removed: false, cookie: { ...cookie(), storeId: `unregistered-${index}` } }));
  assert.equal(mock.service.pendingCookieWork.size, 64);
  for (const work of mock.service.pendingCookieWork.values()) assert.deepEqual(Object.keys(work.scope).sort(), ["adapter", "removed", "storeId"]);
  unblock();
  await blocked;
  await Promise.all(promises);
  assert.equal(mock.service.pendingCookieWork.size, 0);
  assert.equal(mock.messages.length, 3, "one registered store imports once; unregistered store events never call the provider");
});

test("disconnect retains metadata on bridge failure, then removes source and permission on success", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  await mock.service.command({ command: "connect", adapter: "codex" });
  const originalNative = mock.api.runtime.connectNative;
  mock.api.runtime.connectNative = () => { throw new Error(fakeValue); };
  await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex" }), fails("native_host_unavailable"));
  assert.equal(mock.persisted.omuxSourceMetadataV1.length, 1);
  assert.deepEqual(mock.removedPermissions, []);
  mock.api.runtime.connectNative = originalNative;
  await mock.service.command({ command: "disconnect", adapter: "codex" });
  assert.equal(mock.messages.at(-1).method, "browser.disconnect");
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
  assert.deepEqual(mock.removedPermissions, [{ origins: ["https://chatgpt.com/*"], permissions: ["cookies"] }]);
});

test("permissions revocation disconnects the daemon source and retains no grants", async () => {
  const mock = browserMock({ selectedAdapter: "claude" });
  await mock.service.command({ command: "connect", adapter: "claude" });
  await mock.service.permissionsRemoved({ origins: ["https://claude.ai/*"] });
  assert.equal(mock.messages.at(-1).method, "browser.disconnect");
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
});

test("provider permission removal isolates other providers; cookie permission removal detaches all remaining sources", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  mock.api.permissions.contains = async () => true;
  await mock.service.command({ command: "connect", adapter: "codex" });
  mock.api.tabs.query = async () => [{ id: 7, url: "https://github.com/settings", cookieStoreId: "container-4", incognito: false }];
  await mock.service.command({ command: "connect", adapter: "github" });
  await mock.service.permissionsRemoved({ origins: ["https://chatgpt.com/*"] });
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1.map(source => source.adapter), ["github"]);
  assert.equal(mock.messages.at(-1).params.adapter, "codex");
  await mock.service.permissionsRemoved({ permissions: ["cookies"] });
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
  assert.equal(mock.messages.at(-1).method, "browser.disconnect");
  assert.equal(mock.messages.at(-1).params.adapter, "github");
});

test("disconnect works after closing provider tabs and losing provider access", async () => {
  const mock = browserMock({ selectedAdapter: "github" });
  await mock.service.command({ command: "connect", adapter: "github" });
  mock.api.tabs.query = async () => [];
  mock.api.permissions.contains = async () => false;
  const result = await mock.service.command({ command: "disconnect", adapter: "github" });
  assert.deepEqual(result, { ok: true, status: "disconnected" });
  assert.equal(mock.messages.at(-1).method, "browser.disconnect");
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
});

test("disconnect resolves a selected Firefox context after the optional cookies API disappears", async () => {
  const mock = browserMock({ selectedAdapter: "github" });
  await mock.service.command({ command: "connect", adapter: "github" });
  mock.api.cookies = undefined;
  mock.api.permissions.contains = async () => false;
  assert.equal((await mock.service.command({ command: "status", adapter: "github" })).connection, "connected_schema_unproven");
  assert.deepEqual(await mock.service.command({ command: "disconnect", adapter: "github" }), { ok: true, status: "disconnected" });
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
});

test("disconnect refuses unrelated and private active tabs rather than guessing a sole source", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  await mock.service.command({ command: "connect", adapter: "codex" });
  for (const tab of [{ id: 7, url: "https://github.com", cookieStoreId: "container-4" }, { id: 7, url: "https://chatgpt.com", cookieStoreId: "container-4", incognito: true }]) {
    mock.api.tabs.query = async () => [tab];
    await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex" }), fails("select_source_context"));
  }
  assert.equal(mock.persisted.omuxSourceMetadataV1.length, 1);
  assert.equal(mock.messages.some(message => message.method === "browser.disconnect"), false);
});

test("incompatible native channel remains an explicit redacted setup diagnostic", () => {
  assert.deepEqual(publicError(new AcquisitionError("incompatible_native_host")), { ok: false, code: "incompatible_native_host" });
});

test("wrong-channel native health prevents source mutation on the same transport", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  const healthMessages = [];
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages, healthMessages, channel: "development" });
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("incompatible_native_host"));
  assert.equal(healthMessages.length, 1);
  assert.equal(healthMessages[0].params.provenance.channel, "release");
  assert.deepEqual(mock.messages, []);
  assert.deepEqual(mock.cookieQueries, []);
  assert.equal(mock.persisted.omuxSourceMetadataV1.length, 1);
  assert.equal((await mock.service.command({ command: "status", adapter: "codex" })).connection, "completion_unknown");
});

test("permission revocation retries after a bridge outage on the next worker start", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  await mock.service.command({ command: "connect", adapter: "codex" });
  const originalNative = mock.api.runtime.connectNative;
  mock.api.runtime.connectNative = () => { throw new Error(fakeValue); };
  await assert.rejects(mock.service.permissionsRemoved({ origins: ["https://chatgpt.com/*"] }), fails("native_host_unavailable"));
  assert.equal(mock.persisted.omuxSourceMetadataV1.length, 1);
  mock.api.runtime.connectNative = originalNative;
  mock.api.permissions.contains = async () => false;
  await mock.service.reconcilePermissions();
  assert.equal(mock.messages.at(-1).method, "browser.disconnect");
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
});

test("parallel source operations do not overwrite account source metadata", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  let selectedStore = 0;
  mock.api.tabs.query = async () => [{ id: 7, url: "https://chatgpt.com", cookieStoreId: `store-${++selectedStore}`, incognito: false }];
  mock.api.cookies.getAllCookieStores = async () => [{ id: `store-${selectedStore}`, tabIds: [7] }];
  await Promise.all([mock.service.command({ command: "connect", adapter: "codex" }), mock.service.command({ command: "connect", adapter: "codex" })]);
  assert.equal(mock.persisted.omuxSourceMetadataV1.length, 2);
  assert.equal(new Set(mock.persisted.omuxSourceMetadataV1.map(entry => entry.sourceId)).size, 2);
  mock.api.tabs.query = async () => [{ id: 7, url: "https://chatgpt.com", cookieStoreId: "store-2", incognito: false }];
  mock.api.cookies.getAllCookieStores = async () => [{ id: "store-2", tabIds: [7] }];
  await mock.service.command({ command: "disconnect", adapter: "codex" });
  assert.equal(mock.persisted.omuxSourceMetadataV1.length, 1);
  assert.equal(mock.persisted.omuxSourceMetadataV1[0].storeId, "store-1");
  assert.equal(mock.messages.filter(message => message.method === "browser.disconnect").length, 1);
  assert.deepEqual(mock.removedPermissions, []);
});

test("unknown native completion survives restart with redacted state and stable retry source", async () => {
  const mock = browserMock({ selectedAdapter: "codex", nativeFailure: true });
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const sourceId = mock.persisted.omuxSourceMetadataV1[0].sourceId;
  assert.equal((await mock.service.command({ command: "status", adapter: "codex" })).connection, "completion_unknown");
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages });
  const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => "restart-request", allowFixture: true });
  await restarted.reconcileSources();
  assert.equal(mock.messages.length, 1, "startup never replays uncertain mutations");
  await restarted.command({ command: "connect", adapter: "codex" });
  assert.equal(mock.messages.at(-1).params.sourceId, sourceId);
  assert.equal(mock.messages.at(-1).id, mock.messages[0].id, "explicit retry retains its original request ID");
  assert.equal((await restarted.command({ command: "status", adapter: "codex" })).connection, "connected_schema_unproven");
  assert.equal(JSON.stringify(mock.persisted).includes(fakeValue), false);
  assert.deepEqual(mock.cookieQueries, []);
});

test("revoked permission holds an unknown connect across restart without touching another provider", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  const selectedTabs = mock.api.tabs.query;
  mock.api.permissions.contains = async () => true;
  mock.api.tabs.query = async () => [{ id: 7, url: "https://github.com/settings", cookieStoreId: "github-store", incognito: false }];
  mock.api.cookies.getAllCookieStores = async () => [{ id: "github-store", tabIds: [7] }];
  await mock.service.command({ command: "connect", adapter: "github" });
  const independent = structuredClone(mock.persisted.omuxSourceMetadataV1[0]);
  const independentState = mock.persisted.omuxSourceStatesV1[independent.sourceId];
  mock.api.tabs.query = selectedTabs;
  mock.api.cookies.getAllCookieStores = async () => [{ id: "container-4", tabIds: [7] }];
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages, nativeFailure: true });
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const original = structuredClone(mock.messages.at(-1));
  const pending = structuredClone(mock.persisted.omuxSourceRequestsV1[original.params.sourceId]);
  mock.api.permissions.contains = async value => value.origins[0] === "https://github.com/*";
  mock.api.cookies = undefined;
  mock.api.tabs.query = async () => { throw new Error("revocation must not reopen a provider context"); };
  const metadata = structuredClone(mock.persisted.omuxSourceMetadataV1);
  const before = mock.messages.length;
  mock.service.randomId = () => { throw new Error("removal must not allocate another identity"); };
  await assert.rejects(mock.service.permissionsRemoved({ origins: ["https://chatgpt.com/*"] }), fails("connect_outcome_unknown"));
  assert.equal(mock.messages.length, before);
  assert.deepEqual(mock.messages.at(-1), original);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1[original.params.sourceId], pending);
  assert.equal(mock.persisted.omuxSourceStatesV1[original.params.sourceId], "pending_disconnect");
  const restartMessages = [];
  mock.api.runtime.connectNative = () => nativePort({ messages: restartMessages });
  const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => { throw new Error("startup removal must not allocate another identity"); }, readStorage: async () => { throw new Error("revocation must not capture grants"); } });
  await assert.rejects(restarted.reconcilePermissions(), fails("connect_outcome_unknown"));
  assert.deepEqual(restartMessages, []);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, metadata);
  assert.equal(mock.persisted.omuxSourceStatesV1[independent.sourceId], independentState);
  assert.equal(mock.persisted.omuxSourceStatesV1[original.params.sourceId], "pending_disconnect");
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, { [original.params.sourceId]: pending });
  assert.deepEqual(mock.cookieQueries, []);
  assert.deepEqual(mock.removedPermissions, []);
});

test("selected disconnect holds only its unknown connect without new read permission", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  await mock.service.command({ command: "connect", adapter: "codex" });
  const independent = structuredClone(mock.persisted.omuxSourceMetadataV1[0]);
  const independentState = mock.persisted.omuxSourceStatesV1[independent.sourceId];
  mock.api.tabs.query = async () => [{ id: 7, url: "https://chatgpt.com/settings", cookieStoreId: "second-store", incognito: false }];
  mock.api.cookies.getAllCookieStores = async () => [{ id: "second-store", tabIds: [7] }];
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages, nativeFailure: true });
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const original = structuredClone(mock.messages.at(-1));
  mock.api.permissions.contains = async () => { throw new Error("disconnect must not request browser read authority"); };
  mock.api.cookies = undefined;
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages });
  const before = mock.messages.length;
  const metadata = structuredClone(mock.persisted.omuxSourceMetadataV1);
  const requests = structuredClone(mock.persisted.omuxSourceRequestsV1);
  mock.service.randomId = () => { throw new Error("removal must not allocate another identity"); };
  await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex" }), fails("connect_outcome_unknown"));
  assert.equal(mock.messages.length, before);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, metadata);
  assert.equal(mock.persisted.omuxSourceStatesV1[independent.sourceId], independentState);
  assert.equal(mock.persisted.omuxSourceStatesV1[original.params.sourceId], "pending_disconnect");
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, requests);
  assert.deepEqual(mock.removedPermissions, []);
  assert.deepEqual(mock.cookieQueries, []);
});

test("selected disconnect settles a lost reconcile acknowledgement without reading or disconnecting another context", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  await mock.service.command({ command: "connect", adapter: "codex" });
  const independent = structuredClone(mock.persisted.omuxSourceMetadataV1[0]);
  const independentState = mock.persisted.omuxSourceStatesV1[independent.sourceId];
  mock.api.tabs.query = async () => [{ id: 7, url: "https://chatgpt.com/settings", cookieStoreId: "second-store", incognito: false }];
  mock.api.cookies.getAllCookieStores = async () => [{ id: "second-store", tabIds: [7] }];
  await mock.service.command({ command: "connect", adapter: "codex" });
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages, nativeFailure: true });
  await assert.rejects(mock.service.command({ command: "reconcile", adapter: "codex" }), fails("native_host_unavailable"));
  const original = structuredClone(mock.messages.at(-1));
  assert.equal(original.method, "browser.reconcile");
  mock.api.permissions.contains = async () => { throw new Error("disconnect must not read or renew browser authority"); };
  mock.api.cookies = undefined;
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages });
  const before = mock.messages.length;
  assert.deepEqual(await mock.service.command({ command: "disconnect", adapter: "codex" }), { ok: true, status: "disconnected" });
  assert.deepEqual(mock.messages[before], original);
  assert.equal(mock.messages[before + 1].method, "browser.disconnect");
  assert.deepEqual(mock.messages[before + 1].params, original.params);
  assert.notEqual(mock.messages[before + 1].id, original.id);
  assert.equal(mock.messages.length, before + 2);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, [independent]);
  assert.deepEqual(mock.persisted.omuxSourceStatesV1, { [independent.sourceId]: independentState });
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, {});
  assert.deepEqual(mock.removedPermissions, []);
  assert.deepEqual(mock.cookieQueries, []);
});

test("unsettled reconcile cannot publish disconnect and keeps its original request across worker restart", async () => {
  const cases = [
    { name: "wrong request", code: "invalid_native_response", mutationReply: message => ({ version: 1, id: `${message.id}-wrong`, result: { accepted: true } }) },
    { name: "false acceptance", code: "invalid_native_response", mutationReply: message => ({ version: 1, id: message.id, result: { accepted: false } }) },
    { name: "daemon refusal", code: "daemon_rejected_request", mutationReply: message => ({ version: 1, id: message.id, error: { code: "ServiceBusy", message: fakeValue } }) },
    { name: "unresolved transport", code: "native_host_unavailable", nativeFailure: true },
    { name: "unqualified channel", code: "incompatible_native_host", channel: "development" },
  ];
  for (const scenario of cases) {
    const mock = browserMock({ selectedAdapter: "codex" });
    await mock.service.command({ command: "connect", adapter: "codex" });
    mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages, nativeFailure: true });
    await assert.rejects(mock.service.command({ command: "reconcile", adapter: "codex" }), fails("native_host_unavailable"));
    const original = structuredClone(mock.messages.at(-1));
    const metadata = structuredClone(mock.persisted.omuxSourceMetadataV1);
    const requests = structuredClone(mock.persisted.omuxSourceRequestsV1);
    mock.api.cookies = undefined;
    const attempts = [];
    mock.api.runtime.connectNative = () => nativePort({ messages: attempts, ...scenario });
    await assert.rejects(mock.service.permissionsRemoved({ origins: ["https://chatgpt.com/*"] }), fails(scenario.code), scenario.name);
    assert.deepEqual(attempts, scenario.channel ? [] : [original], scenario.name);
    assert.deepEqual(mock.persisted.omuxSourceMetadataV1, metadata, scenario.name);
    assert.deepEqual(mock.persisted.omuxSourceRequestsV1, requests, scenario.name);
    assert.equal(mock.persisted.omuxSourceStatesV1[original.params.sourceId], "pending_disconnect", scenario.name);
    const recovered = [];
    mock.api.runtime.connectNative = () => nativePort({ messages: recovered });
    mock.api.permissions.contains = async () => { throw new Error("pending disconnect must not require read permission"); };
    let nextId = 0;
    const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => `reconcile-restart-${++nextId}` });
    await restarted.reconcilePermissions();
    assert.deepEqual(recovered[0], original, scenario.name);
    assert.equal(recovered[1].method, "browser.disconnect", scenario.name);
    assert.notEqual(recovered[1].id, original.id, scenario.name);
    assert.equal(recovered.length, 2, scenario.name);
    assert.deepEqual(mock.persisted.omuxSourceMetadataV1, [], scenario.name);
    assert.deepEqual(mock.persisted.omuxSourceRequestsV1, {}, scenario.name);
    assert.deepEqual(mock.cookieQueries, [], scenario.name);
  }
});

test("unknown connect removal refuses before consulting native replies and keeps original uncertainty", async () => {
  const cases = [
    { name: "wrong request", code: "invalid_native_response", mutationReply: message => ({ version: 1, id: `${message.id}-wrong`, result: { accepted: true } }) },
    { name: "missing acceptance", code: "invalid_native_response", mutationReply: message => ({ version: 1, id: message.id, result: {} }) },
    { name: "false acceptance", code: "invalid_native_response", mutationReply: message => ({ version: 1, id: message.id, result: { accepted: false } }) },
    { name: "nonboolean acceptance", code: "invalid_native_response", mutationReply: message => ({ version: 1, id: message.id, result: { accepted: "true" } }) },
    { name: "daemon refusal", code: "daemon_rejected_request", mutationReply: message => ({ version: 1, id: message.id, error: { code: "ServiceBusy", message: fakeValue } }) },
    { name: "unresolved transport", code: "native_host_unavailable", nativeFailure: true },
    { name: "unqualified channel", code: "incompatible_native_host", channel: "development" },
  ];
  for (const scenario of cases) {
    const mock = browserMock({ selectedAdapter: "codex", nativeFailure: true });
    await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
    const original = structuredClone(mock.messages[0]);
    const metadata = structuredClone(mock.persisted.omuxSourceMetadataV1);
    const requests = structuredClone(mock.persisted.omuxSourceRequestsV1);
    mock.api.cookies = undefined;
    const attempts = [];
    mock.api.runtime.connectNative = () => nativePort({ messages: attempts, ...scenario });
    await assert.rejects(mock.service.permissionsRemoved({ origins: ["https://chatgpt.com/*"] }), fails("connect_outcome_unknown"), scenario.name);
    assert.deepEqual(attempts, [], scenario.name);
    assert.deepEqual(mock.persisted.omuxSourceMetadataV1, metadata, scenario.name);
    assert.deepEqual(mock.persisted.omuxSourceRequestsV1, requests, scenario.name);
    assert.equal(mock.persisted.omuxSourceStatesV1[original.params.sourceId], "pending_disconnect", scenario.name);
    const recovered = [];
    mock.api.runtime.connectNative = () => nativePort({ messages: recovered });
    // Durable disconnect intent suffices even if permission readback is absent.
    mock.api.permissions.contains = async () => { throw new Error("pending disconnect must not depend on read permission"); };
    const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => { throw new Error("removal must not allocate another identity"); } });
    await assert.rejects(restarted.reconcilePermissions(), fails("connect_outcome_unknown"), scenario.name);
    await restarted.reconcileSources();
    assert.deepEqual(recovered, [], scenario.name);
    assert.deepEqual(mock.persisted.omuxSourceMetadataV1, metadata, scenario.name);
    assert.deepEqual(mock.persisted.omuxSourceRequestsV1, requests, scenario.name);
    assert.equal(mock.persisted.omuxSourceStatesV1[original.params.sourceId], "pending_disconnect", scenario.name);
    assert.deepEqual(mock.cookieQueries, [], scenario.name);
  }
});

test("lost connect reply never gains new authority during removal even after explicit daemon disconnect", async () => {
  for (const outcome of ["not_forwarded", "committed", "disconnected_later"]) {
    const mock = browserMock({ selectedAdapter: "codex" });
    // Adversarial effect model: any Connect dispatch can authorize and advance
    // generation. This is not an authenticated daemon source-status readback.
    const daemon = { status: "absent", generation: 0, authorizedAt: null, grants: [], tombstones: ["retained-tombstone"], independent: { status: "connected", generation: 7 } };
    let originalPort;
    mock.api.runtime.connectNative = () => {
      const port = nativePort({ messages: mock.messages, nativeFailure: true });
      const post = port.postMessage;
      port.postMessage = message => {
        if (message.method === "browser.connect" && outcome !== "not_forwarded") {
          daemon.status = "connected";
          daemon.generation++;
          daemon.authorizedAt = 1000;
        }
        post(message);
      };
      return (originalPort = port);
    };
    await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
    if (outcome === "disconnected_later") {
      daemon.status = "disconnected";
      daemon.generation++;
    }
    const authority = structuredClone(daemon);
    const requests = structuredClone(mock.persisted.omuxSourceRequestsV1);
    const metadata = structuredClone(mock.persisted.omuxSourceMetadataV1);
    const original = structuredClone(mock.messages[0]);
    const before = mock.messages.length;
    mock.api.cookies = undefined;
    mock.api.permissions.contains = async () => { throw new Error("removal must not acquire browser authority"); };
    mock.api.runtime.connectNative = () => { throw new Error("unknown removal must not contact native host"); };
    mock.service.randomId = () => { throw new Error("unknown removal must not allocate another identity"); };
    await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex" }), fails("connect_outcome_unknown"), outcome);
    originalPort.onMessage.emit({ version: 1, id: original.id, result: { accepted: true } });
    assert.deepEqual(mock.persisted.omuxSourceRequestsV1, requests, "late reply cannot settle original outcome after closed transport");
    const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: mock.service.randomId, readStorage: async () => { throw new Error("removal must not capture grants"); } });
    await assert.rejects(restarted.reconcilePermissions(), fails("connect_outcome_unknown"), outcome);
    await restarted.reconcileSources();
    assert.deepEqual(daemon, authority, outcome);
    assert.equal(mock.messages.length, before, outcome);
    assert.deepEqual(mock.persisted.omuxSourceMetadataV1, metadata, outcome);
    assert.deepEqual(mock.persisted.omuxSourceRequestsV1, requests, outcome);
    assert.equal(mock.persisted.omuxSourceStatesV1[original.params.sourceId], "pending_disconnect", outcome);
    assert.deepEqual(mock.removedPermissions, [], outcome);
    assert.deepEqual(mock.cookieQueries, [], outcome);
  }
});

test("interrupted removal state write retains unknown Connect identity for startup refusal", async () => {
  const mock = browserMock({ selectedAdapter: "codex", nativeFailure: true });
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const metadata = structuredClone(mock.persisted.omuxSourceMetadataV1);
  const requests = structuredClone(mock.persisted.omuxSourceRequestsV1);
  const sourceId = metadata[0].sourceId;
  const originalSet = mock.api.storage.local.set;
  mock.api.storage.local.set = async value => {
    await originalSet(value);
    if (value.omuxSourceStatesV1?.[sourceId] === "pending_disconnect") throw new Error("interrupted-after-removal-intent-write");
  };
  await assert.rejects(mock.service.permissionsRemoved({ permissions: ["cookies"] }), /interrupted-after-removal-intent-write/);
  assert.equal(mock.messages.length, 1);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, requests);
  assert.equal(mock.persisted.omuxSourceStatesV1[sourceId], "pending_disconnect");
  mock.api.storage.local.set = originalSet;
  mock.api.runtime.connectNative = () => { throw new Error("restart must not replay original Connect"); };
  mock.api.permissions.contains = async () => { throw new Error("durable removal must not reread permission"); };
  mock.api.cookies = undefined;
  const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => { throw new Error("restart must retain original request"); } });
  await assert.rejects(restarted.reconcilePermissions(), fails("connect_outcome_unknown"));
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, metadata);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, requests);
  assert.equal(mock.messages.length, 1);
});

test("disconnect never erases malformed pending or superseded authority", async () => {
  for (const [pending, code] of [
    [{ id: "", method: "browser.connect" }, "invalid_source_metadata"],
    [{ id: "pending-original", method: "browser.connect", superseded: { id: "older-connect", method: "browser.connect" } }, "invalid_source_metadata"],
    [{ id: "pending-original", method: "browser.connect", extra: true }, "invalid_source_metadata"],
    [{ id: "pending-disconnect", method: "browser.disconnect", superseded: { id: "pending-original", method: "browser.connect" } }, "invalid_source_metadata"],
    [{ id: "pending-original", method: "browser.disconnect", superseded: { id: "pending-original", method: "browser.importGrant" } }, "invalid_source_metadata"],
    [{ id: "pending-disconnect", method: "browser.disconnect", superseded: { id: "pending-original", method: "browser.importGrant", capsule: {} } }, "invalid_source_metadata"],
  ]) {
    const mock = browserMock({ selectedAdapter: "codex", nativeFailure: true });
    await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
    const sourceId = mock.persisted.omuxSourceMetadataV1[0].sourceId;
    mock.persisted.omuxSourceRequestsV1[sourceId] = structuredClone(pending);
    const before = mock.messages.length;
    mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages });
    await assert.rejects(mock.service.permissionsRemoved({ origins: ["https://chatgpt.com/*"] }), fails(code));
    assert.equal(mock.messages.length, before);
    assert.deepEqual(mock.persisted.omuxSourceRequestsV1[sourceId], pending);
    assert.equal(mock.persisted.omuxSourceStatesV1[sourceId], "pending_disconnect");
    assert.equal(mock.persisted.omuxSourceMetadataV1.length, 1);
  }
});

test("pending connection interrupted before dispatch cannot be replayed by permission cleanup", async () => {
  const mock = browserMock({ selectedAdapter: "codex", permission: false });
  const source = { adapter: "codex", storeId: "container-4", sourceId: "interrupted-connection" };
  const original = { id: "original-before-dispatch", method: "browser.connect" };
  mock.persisted.omuxSourceMetadataV1 = [source];
  mock.persisted.omuxSourceStatesV1 = { [source.sourceId]: "pending_connection" };
  mock.persisted.omuxSourceRequestsV1 = { [source.sourceId]: original };
  mock.api.cookies = undefined;
  mock.api.runtime.connectNative = () => { throw new Error("unissued Connect must stay unissued during cleanup"); };
  const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => { throw new Error("cleanup cannot invent a replacement identity"); } });
  await assert.rejects(restarted.reconcilePermissions(), fails("connect_outcome_unknown"));
  await restarted.reconcileSources();
  assert.deepEqual(mock.messages, []);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, [source]);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, { [source.sourceId]: original });
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "pending_disconnect");
  assert.deepEqual(mock.cookieQueries, []);
  assert.deepEqual(mock.removedPermissions, []);
});

test("explicit disconnect supersedes a lost import reply, preserves removal intent and never replays the capsule after restart", async () => {
  const mock = browserMock();
  await mock.service.command({ command: "connect", adapter: "fixture" });
  const source = structuredClone(mock.persisted.omuxSourceMetadataV1[0]);
  const independent = { adapter: "fixture", storeId: "independent-store", sourceId: "independent-source" };
  mock.persisted.omuxSourceMetadataV1.push(independent);
  mock.persisted.omuxSourceStatesV1[independent.sourceId] = "connected_schema_unproven";
  let originalPort;
  mock.api.runtime.connectNative = () => (originalPort = nativePort({ messages: mock.messages, nativeFailure: true }));
  await assert.rejects(mock.service.cookieScopeChanged({ adapter: "fixture", storeId: source.storeId, removed: false }), fails("native_host_unavailable"));
  const original = structuredClone(mock.messages.at(-1));
  assert.equal(original.method, "browser.importGrant");
  const before = mock.messages.length;
  mock.api.cookies = undefined;
  mock.api.permissions.contains = async () => { throw new Error("removal must not acquire provider data"); };
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages, nativeFailure: true });
  await assert.rejects(mock.service.command({ command: "disconnect", adapter: "fixture" }), fails("native_host_unavailable"));
  const removal = structuredClone(mock.messages.at(-1));
  assert.equal(mock.messages.length, before + 1);
  assert.equal(removal.method, "browser.disconnect");
  assert.notEqual(removal.id, original.id);
  assert.equal(removal.params.sourceId, original.params.sourceId);
  assert.equal(Object.hasOwn(removal.params, "capsule"), false);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1[source.sourceId], {
    id: removal.id, method: "browser.disconnect",
    superseded: { id: original.id, method: "browser.importGrant" },
  });
  const retainedRemoval = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
  originalPort.onMessage.emit({ version: 1, id: original.id, result: { accepted: true } });
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1[source.sourceId], retainedRemoval);
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "pending_disconnect");
  assert.equal(JSON.stringify(mock.persisted).includes(fakeValue), false);
  const recovered = [];
  mock.api.runtime.connectNative = () => nativePort({ messages: recovered });
  // Keep the independent context authorized while recovering only the removal.
  mock.api.permissions.contains = async () => true;
  const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => "unused-restart-id", allowFixture: true });
  await restarted.reconcilePermissions();
  assert.deepEqual(recovered, [removal]);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, [independent]);
  assert.deepEqual(mock.persisted.omuxSourceStatesV1, { [independent.sourceId]: "connected_schema_unproven" });
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, {});
  assert.deepEqual(mock.removedPermissions, []);
});

test("superseding disconnect refuses an import ID collision before replacing the original request or dispatching", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  await mock.service.command({ command: "connect", adapter: "codex" });
  const source = mock.persisted.omuxSourceMetadataV1[0];
  const pending = { id: "pending-import", method: "browser.importGrant" };
  mock.persisted.omuxSourceRequestsV1[source.sourceId] = structuredClone(pending);
  mock.service.randomId = () => pending.id;
  const before = mock.messages.length;
  await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex" }), fails("invalid_source_metadata"));
  assert.equal(mock.messages.length, before);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1[source.sourceId], pending);
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "pending_disconnect");
});

test("startup holds unknown Connect removals while other cleanup retains the eight-send budget across workers", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  const unknown = Array.from({ length: 5 }, (_, index) => ({ adapter: "codex", storeId: `unknown-store-${index}`, sourceId: `unknown-source-${index}` }));
  const removable = Array.from({ length: 10 }, (_, index) => ({ adapter: "codex", storeId: `removal-store-${index}`, sourceId: `removal-source-${index}` }));
  const entries = [...unknown, ...removable];
  const originalRequests = Object.fromEntries(unknown.map((entry, index) => [entry.sourceId, { id: `original-connect-${index}`, method: "browser.connect" }]));
  mock.persisted.omuxSourceMetadataV1 = structuredClone(entries);
  mock.persisted.omuxSourceStatesV1 = Object.fromEntries(entries.map(entry => [entry.sourceId, "completion_unknown"]));
  mock.persisted.omuxSourceRequestsV1 = { ...structuredClone(originalRequests), ...Object.fromEntries(removable.map((entry, index) => [entry.sourceId, { id: `original-removal-${index}`, method: "browser.disconnect" }])) };
  mock.api.permissions.contains = async () => false;
  mock.api.cookies = undefined;
  let nextId = 0;
  const restart = () => new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => `cleanup-health-${++nextId}`, monotonicNow: () => 0 });
  const first = restart();
  await assert.rejects(first.reconcilePermissions(), fails("connect_outcome_unknown"));
  assert.equal(mock.messages.length, 8);
  for (let index = 0; index < 8; index++) {
    assert.equal(mock.messages[index].method, "browser.disconnect");
    assert.equal(mock.messages[index].id, `original-removal-${index}`);
    assert.equal(mock.messages[index].params.sourceId, removable[index].sourceId);
  }
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, [...unknown, ...removable.slice(8)]);
  assert.equal(mock.persisted.omuxSourceCleanupCursorV1, removable[8].sourceId);
  assert.equal(first.activeBudget, null);
  await first.reconcileSources();
  assert.equal(mock.messages.length, 8, "source reconciliation cannot renew cleanup's startup budget");
  await restart().reconcilePermissions();
  assert.ok(mock.persisted.omuxSourceLifecycleV1.degraded.includes("cleanup_failed"));
  assert.equal(mock.messages.length, 10);
  assert.equal(mock.messages[8].id, "original-removal-8");
  assert.equal(mock.messages[9].id, "original-removal-9");
  assert.equal(mock.messages.every(message => message.method === "browser.disconnect"), true);
  assert.equal(nextId, 10, "unknown Connect removal allocates no fresh mutation or health identity");
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, unknown);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, originalRequests);
  assert.deepEqual(mock.persisted.omuxSourceStatesV1, Object.fromEntries(unknown.map(entry => [entry.sourceId, "pending_disconnect"])));
  assert.deepEqual(mock.cookieQueries, []);
  assert.deepEqual(mock.removedPermissions, []);
});

test("startup shares a monotonic aggregate deadline across permission and source reconciliation", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  await mock.service.command({ command: "connect", adapter: "codex" });
  const entries = Array.from({ length: 12 }, (_, index) => ({ adapter: "codex", storeId: `store-${index}`, sourceId: `source-${index}` }));
  mock.persisted.omuxSourceMetadataV1 = entries;
  mock.persisted.omuxSourceStatesV1 = Object.fromEntries(entries.map(entry => [entry.sourceId, "connected_schema_unproven"]));
  let clock = 0;
  const timeouts = [];
  let requestIndex = 0;
  mock.api.runtime.connectNative = () => {
    const port = nativePort({ messages: mock.messages });
    const post = port.postMessage;
    port.postMessage = message => { if (message.method !== "browser.health") clock += 4000; post(message); };
    return port;
  };
  const service = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => `budget-${++requestIndex}`, monotonicNow: () => clock, nativeOptions: { setTimer(callback, timeout) { timeouts.push(timeout); return 1; }, clearTimer() {} } });
  await service.reconcilePermissions();
  await service.reconcileSources();
  assert.deepEqual(timeouts, [10000, 6000, 2000]);
  assert.equal(mock.messages.length, 4);
  assert.equal(mock.persisted.omuxSourceMetadataV1.length, 12);
  assert.equal(service.activeBudget, null);
});

test("startup caps item count and leaves remaining sources for an explicit subsequent event", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  const entries = Array.from({ length: 12 }, (_, index) => ({ adapter: "codex", storeId: `store-${index}`, sourceId: `source-${index}` }));
  mock.persisted.omuxSourceMetadataV1 = entries;
  mock.persisted.omuxSourceStatesV1 = Object.fromEntries(entries.map(entry => [entry.sourceId, "connected_schema_unproven"]));
  let requestIndex = 0;
  const service = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => `item-${++requestIndex}`, monotonicNow: () => 0 });
  await service.reconcileSources();
  assert.equal(mock.messages.length, 8);
  assert.equal(mock.messages.every(message => message.method === "browser.reconcile"), true);
  assert.equal(mock.persisted.omuxSourceMetadataV1.length, 12);
  await Promise.resolve();
  assert.equal(mock.messages.length, 8, "there is no automatic continuation loop");
  await service.reconcileSources();
  assert.equal(mock.messages[8].params.sourceId, "source-8", "the next explicit event starts with deferred sources");
});

function cleanupContexts(count) {
  const mock = browserMock({ selectedAdapter: "codex" });
  const entries = Array.from({ length: count }, (_, index) => ({ adapter: "codex", storeId: `cleanup-store-${index}`, sourceId: `cleanup-source-${index}` }));
  mock.persisted.omuxSourceMetadataV1 = structuredClone(entries);
  mock.persisted.omuxSourceStatesV1 = Object.fromEntries(entries.map(entry => [entry.sourceId, "pending_disconnect"]));
  mock.persisted.omuxSourceRequestsV1 = Object.fromEntries(entries.map((entry, index) => [entry.sourceId, { id: `original-removal-${index}`, method: "browser.disconnect" }]));
  mock.api.permissions.contains = async () => { throw new Error("pending removal needs no read permission"); };
  mock.api.cookies = undefined;
  let nextId = 0;
  const restart = (options = {}) => new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => `cleanup-health-${++nextId}`, monotonicNow: () => 0, ...options });
  return { ...mock, entries, restart };
}

test("cleanup continues past repeatedly unaccepted removals after worker restart within the eight-send budget", async () => {
  const mock = cleanupContexts(12);
  const blocked = new Set(mock.entries.slice(0, 8).map(entry => entry.sourceId));
  // These sources initially lost permission, rather than recording removal.
  mock.persisted.omuxSourceStatesV1 = Object.fromEntries(mock.entries.map(entry => [entry.sourceId, "connected_schema_unproven"]));
  mock.api.permissions.contains = async () => false;
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages, mutationReply: message => ({ version: 1, id: message.id, result: { accepted: !blocked.has(message.params.sourceId) } }) });
  const first = mock.restart();
  await assert.rejects(first.reconcilePermissions(), fails("invalid_native_response"));
  assert.equal(mock.messages.length, 8);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, mock.entries);
  await first.reconcileSources();
  assert.equal(mock.messages.length, 8, "source reconciliation cannot renew the shared startup budget");
  await mock.restart().reconcilePermissions();
  assert.ok(mock.persisted.omuxSourceLifecycleV1.degraded.includes("cleanup_failed"));
  assert.equal(mock.messages.length, 12);
  assert.deepEqual(mock.messages.slice(8, 12).map(message => message.params.sourceId), mock.entries.slice(8).map(entry => entry.sourceId));
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, mock.entries.slice(0, 8), "later revoked contexts complete despite earlier failures");
  for (const message of mock.messages) {
    assert.equal(message.method, "browser.disconnect");
    assert.equal(message.id, `original-removal-${mock.entries.findIndex(entry => entry.sourceId === message.params.sourceId)}`);
  }
  assert.equal(mock.messages.some(message => message.method === "browser.importGrant"), false);
  assert.deepEqual(mock.cookieQueries, []);
  assert.deepEqual(mock.removedPermissions, [], "startup cleanup does not request or broaden provider permission");
});

test("cleanup advances after a failed request consumes the original startup deadline", async () => {
  const mock = cleanupContexts(3);
  let clock = 0;
  mock.api.runtime.connectNative = () => {
    const port = nativePort({ messages: mock.messages, nativeFailure: true });
    const post = port.postMessage;
    port.postMessage = message => { if (message.method !== "browser.health") clock = 10000; post(message); };
    return port;
  };
  const first = mock.restart({ monotonicNow: () => clock });
  await assert.rejects(first.reconcilePermissions(), fails("native_host_unavailable"));
  await first.reconcileSources();
  assert.equal(mock.messages.length, 1);
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages });
  await mock.restart().reconcilePermissions();
  assert.deepEqual(mock.messages.slice(1).map(message => message.params.sourceId), ["cleanup-source-1", "cleanup-source-2"]);
  await mock.restart().reconcilePermissions();
  assert.equal(mock.messages.at(-1).params.sourceId, "cleanup-source-0");
  assert.equal(mock.messages.at(-1).id, "original-removal-0");
  await mock.restart().reconcileSources();
  assert.deepEqual(mock.persisted.omuxSourceLifecycleV1.degraded, []);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, {});
});

test("invalid cleanup cursor refuses before permission reads, metadata changes or native dispatch", async () => {
  for (const cursor of [null, 0, "", "bad source", "x".repeat(129), { sourceId: "cleanup-source-0" }]) {
    const mock = cleanupContexts(1);
    mock.persisted.omuxSourceCleanupCursorV1 = cursor;
    const before = structuredClone(mock.persisted);
    await assert.rejects(mock.restart().reconcilePermissions(), fails("invalid_source_metadata"));
    assert.deepEqual(mock.persisted, before);
    assert.deepEqual(mock.messages, []);
  }
});

test("a removed cursor target does not create source authority or strand remaining cleanup", async () => {
  const mock = cleanupContexts(2);
  mock.persisted.omuxSourceCleanupCursorV1 = "already-removed-source";
  await mock.restart().reconcilePermissions();
  assert.deepEqual(mock.messages.map(message => message.params.sourceId), mock.entries.map(entry => entry.sourceId));
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
  assert.equal(mock.messages.some(message => message.method !== "browser.disconnect"), false);
});

test("cleanup cursor write failure preserves original removal and dispatches no work", async () => {
  const mock = cleanupContexts(2);
  const before = structuredClone(mock.persisted);
  mock.api.storage.local.set = async () => { throw new Error("synthetic-storage-unavailable"); };
  await assert.rejects(mock.restart().reconcilePermissions(), /synthetic-storage-unavailable/);
  assert.deepEqual(mock.persisted, before);
  assert.deepEqual(mock.messages, []);
});

test("cleanup does not dispatch when persisting its cursor consumes the startup deadline", async () => {
  const mock = cleanupContexts(2);
  let clock = 0;
  const save = mock.api.storage.local.set;
  mock.api.storage.local.set = async value => { await save(value); if (Object.hasOwn(value, "omuxSourceCleanupCursorV1")) clock = 10000; };
  const service = mock.restart({ monotonicNow: () => clock });
  await service.reconcilePermissions();
  await service.reconcileSources();
  assert.deepEqual(mock.messages, []);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, mock.entries);
  assert.equal(mock.persisted.omuxSourceCleanupCursorV1, "cleanup-source-1");
});

test("ambiguous disconnected-tab selection cannot disconnect multiple authorized contexts", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  await mock.service.command({ command: "connect", adapter: "codex" });
  mock.api.tabs.query = async () => [{ id: 7, url: "https://chatgpt.com", cookieStoreId: "second-store" }];
  mock.api.cookies.getAllCookieStores = async () => [{ id: "second-store", tabIds: [7] }];
  await mock.service.command({ command: "connect", adapter: "codex" });
  mock.api.tabs.query = async () => [];
  await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex" }), fails("select_source_context"));
  assert.equal(mock.persisted.omuxSourceMetadataV1.length, 2);
  assert.equal(mock.messages.some(message => message.method === "browser.disconnect"), false);
});

test("pending disconnect is retried at startup even when browser permission remains", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  await mock.service.command({ command: "connect", adapter: "codex" });
  const original = mock.api.runtime.connectNative;
  mock.api.runtime.connectNative = () => { throw new Error(fakeValue); };
  await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex" }), fails("native_host_unavailable"));
  assert.equal((await mock.service.command({ command: "status", adapter: "codex" })).connection, "pending_disconnect");
  mock.api.runtime.connectNative = original;
  await mock.service.reconcileSources();
  assert.equal(mock.messages.length, 1);
  await mock.service.reconcilePermissions();
  assert.equal(mock.messages.at(-1).method, "browser.disconnect");
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
});

test("source context requires consent, correct active origin and matching cookie store", async () => {
  const denied = browserMock({ permission: false });
  await assert.rejects(denied.service.command({ command: "connect", adapter: "fixture" }), fails("provider_permission_required"));
  assert.deepEqual(denied.messages, []);
  const wrongOrigin = browserMock();
  wrongOrigin.api.tabs.query = async () => [{ id: 7, url: "https://other.invalid", cookieStoreId: "container-4" }];
  await assert.rejects(wrongOrigin.service.command({ command: "connect", adapter: "fixture" }), fails("open_provider_tab"));
  const privateWindow = browserMock();
  privateWindow.api.tabs.query = async () => [{ id: 7, url: adapter.origin, cookieStoreId: "container-4", incognito: true }];
  await assert.rejects(privateWindow.service.command({ command: "connect", adapter: "fixture" }), fails("open_provider_tab"));
  const missingStore = browserMock();
  missingStore.api.cookies.getAllCookieStores = async () => [{ id: "container-4", tabIds: [8] }];
  await assert.rejects(missingStore.service.command({ command: "connect", adapter: "fixture" }), fails("cookie_store_unavailable"));
});

test("popup commands cannot provide capsules, arbitrary fetches, or raw native methods", async () => {
  const mock = browserMock();
  for (const command of [{ command: "importGrant", adapter: "fixture" }, { command: "connect", adapter: "fixture", capsule: capsule() }, { command: "connect", adapter: "fixture", url: "https://other.invalid" }]) await assert.rejects(mock.service.command(command), fails("invalid_command"));
  assert.deepEqual(mock.messages, []);
});

test("background source operations accept only this extension's trusted popup sender", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  const popupUrl = "moz-extension://test-installation/shared/popup.html";
  mock.api.runtime.getURL = path => `moz-extension://test-installation/${path}`;
  mock.api.runtime.onMessage = event();
  mock.api.permissions.onRemoved = event();
  mock.api.permissions.onAdded = event();
  mock.api.cookies.onChanged = event();
  mock.api.action = { async setBadgeText() {} };
  const previous = Object.getOwnPropertyDescriptor(globalThis, "browser");
  Object.defineProperty(globalThis, "browser", { configurable: true, value: mock.api });
  try {
    await import("./background.mjs?sender-security-test");
    const request = sender => new Promise(resolve => mock.api.runtime.onMessage.emit({ command: "connect", adapter: "codex" }, sender, resolve));
    for (const sender of [{ id: "another-extension", url: popupUrl }, { id: mock.api.runtime.id, url: "https://github.com" }, { id: mock.api.runtime.id, url: popupUrl, tab: { id: 7 } }]) assert.deepEqual(await request(sender), { ok: false, code: "request_failed" });
    assert.deepEqual(mock.messages, []);
    assert.deepEqual(await request({ id: mock.api.runtime.id, url: popupUrl }), { ok: true, status: "connected_schema_unproven" });
    assert.equal(mock.messages.length, 1);
    assert.equal(mock.messages[0].method, "browser.connect");
  } finally {
    if (previous) Object.defineProperty(globalThis, "browser", previous);
    else delete globalThis.browser;
  }
});

test("explicit saved removal works without browser read access and preserves independent contexts", async () => {
  const mock = browserMock({ selectedAdapter: "codex", permission: false });
  const selected = { adapter: "codex", storeId: "saved-a", sourceId: "saved-source-a" };
  const sameProvider = { adapter: "codex", storeId: "saved-b", sourceId: "saved-source-b" };
  const otherProvider = { adapter: "github", storeId: "saved-c", sourceId: "saved-source-c" };
  mock.persisted.omuxSourceMetadataV1 = [selected, sameProvider, otherProvider];
  mock.persisted.omuxSourceStatesV1 = Object.fromEntries([selected, sameProvider, otherProvider].map(source => [source.sourceId, "connected_schema_unproven"]));
  mock.persisted.omuxSourceRequestsV1 = { [otherProvider.sourceId]: { id: "independent-original", method: "browser.reconcile" } };
  mock.api.tabs.query = async () => { throw new Error("browser read unavailable"); };
  mock.api.cookies = undefined;
  mock.api.permissions.contains = async () => { throw new Error("no permission read for removal"); };
  const status = await mock.service.command({ command: "status", adapter: "codex" });
  assert.equal(status.connection, "select_source_context");
  assert.deepEqual(status.sources.map(source => source.sourceId), [selected.sourceId, sameProvider.sourceId]);
  assert.deepEqual(await mock.service.command({ command: "disconnect", adapter: "codex", sourceId: selected.sourceId }), { ok: true, status: "disconnected" });
  assert.deepEqual(mock.messages.map(message => [message.method, message.params.sourceId]), [["browser.disconnect", selected.sourceId]]);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, [sameProvider, otherProvider]);
  assert.deepEqual(mock.persisted.omuxSourceStatesV1, { [sameProvider.sourceId]: "connected_schema_unproven", [otherProvider.sourceId]: "connected_schema_unproven" });
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, { [otherProvider.sourceId]: { id: "independent-original", method: "browser.reconcile" } });
  assert.deepEqual(mock.cookieQueries, []);
  assert.deepEqual(mock.removedPermissions, []);
});

test("saved removal refuses stale, foreign and malformed selectors before any mutation", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  mock.persisted.omuxSourceMetadataV1 = [{ adapter: "github", storeId: "saved", sourceId: "foreign-source" }];
  const before = structuredClone(mock.persisted);
  mock.api.tabs.query = async () => { throw new Error("must not inspect active context"); };
  mock.api.permissions.contains = async () => { throw new Error("must not inspect permission"); };
  for (const command of [
    { command: "connect", adapter: "codex", sourceId: "foreign-source" },
    { command: "reconcile", adapter: "codex", sourceId: "foreign-source" },
    { command: "status", adapter: "codex", sourceId: "foreign-source" },
    { command: "disconnect", adapter: "codex", sourceId: "" },
    { command: "disconnect", adapter: "codex", sourceId: "bad/source" },
    { command: "disconnect", adapter: "codex", sourceId: "foreign-source", capsule: capsule() },
  ]) await assert.rejects(mock.service.command(command), fails("invalid_command"));
  for (const sourceId of ["foreign-source", "stale-source"]) await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex", sourceId }), fails("source_not_connected"));
  assert.deepEqual(mock.persisted, before);
  assert.deepEqual(mock.messages, []);
  assert.deepEqual(mock.cookieQueries, []);
  assert.deepEqual(mock.removedPermissions, []);
});

test("saved removal keeps unknown Connect identity across restart and projects only its category", async () => {
  const mock = browserMock({ selectedAdapter: "codex", nativeFailure: true });
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const source = structuredClone(mock.persisted.omuxSourceMetadataV1[0]);
  const original = structuredClone(mock.persisted.omuxSourceRequestsV1);
  const beforeMessages = mock.messages.length;
  mock.api.cookies = undefined;
  mock.api.tabs.query = async () => [];
  mock.api.permissions.contains = async () => { throw new Error("no read authority"); };
  const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => { throw new Error("must retain original identity without new work"); } });
  await assert.rejects(restarted.command({ command: "disconnect", adapter: "codex", sourceId: source.sourceId }), fails("connect_outcome_unknown"));
  assert.deepEqual(publicError(new AcquisitionError("connect_outcome_unknown")), { ok: false, code: "connect_outcome_unknown" });
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, original);
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "pending_disconnect");
  const status = await restarted.command({ command: "status", adapter: "codex" });
  assert.deepEqual(status.sources, [{ ...source, status: "pending_disconnect", pendingOperation: "connect", pendingOutcome: null }]);
  assert.equal(JSON.stringify(status).includes(original[source.sourceId].id), false);
  assert.equal(mock.messages.length, beforeMessages);
  assert.deepEqual(mock.removedPermissions, []);
  mock.persisted.omuxSourceRequestsV1[source.sourceId].capsule = {};
  await assert.rejects(restarted.command({ command: "status", adapter: "codex" }), fails("invalid_source_metadata"));
  assert.equal(mock.messages.length, beforeMessages);
});

test("saved Disconnect lost reply retries removal only with the original identity", async () => {
  const mock = browserMock({ selectedAdapter: "github", nativeFailure: true, permission: false });
  const source = { adapter: "github", storeId: "saved", sourceId: "saved-source" };
  mock.persisted.omuxSourceMetadataV1 = [source];
  mock.api.tabs.query = async () => { throw new Error("no tab lookup"); };
  mock.api.cookies = undefined;
  mock.api.permissions.contains = async () => { throw new Error("no permission lookup"); };
  await assert.rejects(mock.service.command({ command: "disconnect", adapter: "github", sourceId: source.sourceId }), fails("native_host_unavailable"));
  const original = structuredClone(mock.messages[0]);
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "pending_disconnect");
  assert.equal((await mock.service.command({ command: "status", adapter: "github" })).sources[0].pendingOperation, "disconnect");
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages });
  const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => "health-only" });
  await restarted.command({ command: "disconnect", adapter: "github", sourceId: source.sourceId });
  assert.deepEqual(mock.messages.map(message => [message.method, message.id, message.params.sourceId]), [["browser.disconnect", original.id, source.sourceId], ["browser.disconnect", original.id, source.sourceId]]);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, {});
  assert.deepEqual(mock.removedPermissions, [{ origins: ["https://github.com/*"], permissions: ["cookies"] }]);
});

let popupModelId = 0;
async function popupModel(run, sendMessage) {
  const element = (dataset = {}, stored = false) => {
    const listeners = new Map();
    return { dataset, value: "", checked: false, disabled: false, textContent: "", children: [],
      hasAttribute(name) { return stored && name === "data-stored-context"; },
      addEventListener(name, listener) { listeners.set(name, listener); },
      async emit(name) { await listeners.get(name)?.(); },
      replaceChildren(...children) { this.children = children; this.value = ""; },
    };
  };
  const fields = Object.fromEntries(["status", "adapter", "consent", "stored-context", "stored-context-label", "removal-note", "connection", "identity", "grant", "availability", "health", "custody", "bridge", "provider-access", "capability", "lifecycle"].map(id => [id, element()]));
  fields.adapter.value = "codex";
  const buttons = [element({ command: "connect" }), element({ command: "reconcile" }), element({ command: "disconnect" }), element({ command: "disconnect" }, true)];
  const calls = [];
  const permissionRequests = [];
  const api = { runtime: { async sendMessage(command) { calls.push(structuredClone(command)); return sendMessage(command); } }, storage: { onChanged: event() }, permissions: { async request(value) { permissionRequests.push(value); return true; } } };
  const globals = new Map(["browser", "document"].map(key => [key, Object.getOwnPropertyDescriptor(globalThis, key)]));
  Object.defineProperty(globalThis, "browser", { configurable: true, value: api });
  Object.defineProperty(globalThis, "document", { configurable: true, value: { querySelector: selector => fields[selector.slice(1)], querySelectorAll: () => buttons, createElement: () => element() } });
  const settle = () => new Promise(resolve => setImmediate(resolve));
  try {
    await import(`./popup.mjs?stored-removal-model-${++popupModelId}`);
    await settle();
    await run({ fields, buttons, calls, permissionRequests, api, settle });
  } finally {
    for (const [key, previous] of globals) if (previous) Object.defineProperty(globalThis, key, previous); else delete globalThis[key];
  }
}
const popupStatus = (sources = []) => ({ ok: true, revision: 0, degraded: [], sources, connection: "select_source_context", identity: "unverified", grant: "unproven" });
const popupHealth = { ok: true, protocolVersion: 1, status: "ready", capabilities: { source_connection: true, production_export: false }, provider_access: false };

test("real popup makes saved removal explicit, clears consent and distinguishes unresolved Connect after reopening", async () => {
  const source = { adapter: "codex", sourceId: "opaque-source", storeId: "opaque-store", status: "pending_disconnect", pendingOperation: "connect" };
  for (let reopened = 0; reopened < 2; reopened++) await popupModel(async ({ fields, buttons, calls, permissionRequests, settle }) => {
    assert.equal(buttons[0].disabled, true);
    assert.equal(buttons[3].disabled, true);
    await buttons[3].emit("click");
    assert.equal(calls.some(command => command.command === "disconnect"), false);
    fields.consent.checked = true;
    await fields.consent.emit("change");
    fields["stored-context"].value = source.sourceId;
    await fields["stored-context"].emit("change");
    await settle();
    assert.equal(fields.consent.checked, false);
    assert.equal(buttons[0].disabled, true);
    assert.match(fields["stored-context-label"].textContent, /Codex \/ ChatGPT/);
    assert.match(fields["removal-note"].textContent, /original Connect outcome is unknown/);
    await buttons[3].emit("click");
    assert.deepEqual(calls.filter(command => command.command === "disconnect"), [{ command: "disconnect", adapter: "codex", sourceId: source.sourceId }]);
    assert.match(fields.status.textContent, /historical requests cannot be recovered/);
    assert.equal(calls.some(command => command.command === "connect"), false);
    assert.deepEqual(permissionRequests, []);
  }, command => command.command === "health" ? popupHealth : command.command === "status" ? popupStatus([source]) : { ok: false, code: "connect_outcome_unknown" });
});

test("real popup projects durable degradation without exposing its storage code", async () => {
  await popupModel(async ({ fields }) => {
    assert.equal(fields.lifecycle.textContent, "Attention required");
    assert.match(fields.status.textContent, /updates need attention/);
    assert.equal(fields.status.textContent.includes("cookie_work_overflow"), false);
  }, command => command.command === "health" ? popupHealth : { ...popupStatus(), revision: 4, degraded: ["cookie_work_overflow"] });
});

test("real popup fences delayed status and removal replies when provider selection changes", async () => {
  let resolveRemoval;
  let resolveOldStatus;
  let delayOldStatus = false;
  const source = { adapter: "codex", sourceId: "saved-source", storeId: "saved-store", status: "pending_disconnect", pendingOperation: "disconnect" };
  await popupModel(async ({ fields, buttons, calls, permissionRequests, api, settle }) => {
    fields["stored-context"].value = source.sourceId;
    await fields["stored-context"].emit("change");
    await settle();
    assert.match(fields["removal-note"].textContent, /previous Disconnect reply/);
    const removal = buttons[3].emit("click");
    await settle();
    delayOldStatus = true;
    // A delayed read for the previous provider is superseded by a newer choice.
    fields.adapter.value = "codex";
    await fields.adapter.emit("change");
    await settle();
    fields.consent.checked = true;
    fields.adapter.value = "github";
    await fields.adapter.emit("change");
    await settle();
    resolveOldStatus(popupStatus([source]));
    resolveRemoval({ ok: false, code: "native_host_unavailable" });
    await removal;
    assert.equal(fields.consent.checked, false);
    assert.equal(fields["stored-context"].value, "");
    assert.equal(buttons[3].disabled, true);
    assert.match(fields["stored-context-label"].textContent, /GitHub/);
    assert.equal(fields["stored-context"].children.length, 1);
    assert.doesNotMatch(fields.status.textContent, /Omux is unavailable/);
    assert.deepEqual(calls.filter(command => command.command === "disconnect"), [{ command: "disconnect", adapter: "codex", sourceId: source.sourceId }]);
    assert.deepEqual(permissionRequests, []);
    api.storage.onChanged.emit({ omuxSourceRequestsV1: {} }, "local");
    await settle();
    assert.equal(fields["stored-context"].children.length, 1);
  }, command => {
    if (command.command === "health") return popupHealth;
    if (command.command === "disconnect") return new Promise(resolve => { resolveRemoval = resolve; });
    if (command.adapter === "codex" && delayOldStatus) return new Promise(resolve => { resolveOldStatus = resolve; });
    return popupStatus(command.adapter === "codex" ? [source] : []);
  });
});

test("real popup fences removal feedback for another saved context and drops vanished selections", async () => {
  let resolveRemoval;
  let sources = [
    { adapter: "codex", sourceId: "saved-a", storeId: "store-a", status: "connected_schema_unproven", pendingOperation: null },
    { adapter: "codex", sourceId: "saved-b", storeId: "store-b", status: "connected_schema_unproven", pendingOperation: null },
  ];
  await popupModel(async ({ fields, buttons, calls, permissionRequests, api, settle }) => {
    fields["stored-context"].value = "saved-a";
    await fields["stored-context"].emit("change");
    await settle();
    const removal = buttons[3].emit("click");
    await settle();
    fields.consent.checked = true;
    fields["stored-context"].value = "saved-b";
    await fields["stored-context"].emit("change");
    resolveRemoval({ ok: true, status: "disconnected" });
    await removal;
    assert.equal(fields.consent.checked, false);
    assert.equal(fields["stored-context"].value, "saved-b");
    assert.doesNotMatch(fields.status.textContent, /Disconnect acknowledged for the selected context/);
    assert.deepEqual(calls.filter(command => command.command === "disconnect"), [{ command: "disconnect", adapter: "codex", sourceId: "saved-a" }]);
    sources = [];
    api.storage.onChanged.emit({ omuxSourceMetadataV1: {} }, "local");
    await settle();
    assert.equal(fields["stored-context"].value, "");
    assert.equal(buttons[3].disabled, true);
    await buttons[3].emit("click");
    assert.equal(calls.filter(command => command.command === "disconnect").length, 1);
    assert.deepEqual(permissionRequests, []);
  }, command => command.command === "health" ? popupHealth : command.command === "disconnect" ? new Promise(resolve => { resolveRemoval = resolve; }) : popupStatus(sources));
});

function importOutcomeMock({ importRecovery = true } = {}) {
  const mock = browserMock();
  const daemon = { outcomes: new Map(), overrides: new Map(), disconnectQueries: false };
  const fail = (message, code) => ({ version: 1, id: message.id, error: { code, message: "Synthetic refusal" } });
  const connectNative = () => nativePort({ messages: mock.messages, importRecovery, mutationReply(message) {
    const params = message.params;
    if (message.method === "browser.importGrant") {
      daemon.outcomes.set(message.id, { outcome: "pending", source_id: params.sourceId, operation_id: message.id, source_generation: "1" });
      return fail(message, "OperationIndeterminate");
    }
    if (message.method === "browser.importOutcome") {
      const original = daemon.outcomes.get(params.operationId);
      if (!original) return fail(message, "NotFound");
      if (original.source_id !== params.sourceId) return fail(message, "OperationIdConflict");
      if (daemon.disconnectQueries) return null;
      return { version: 1, id: message.id, result: daemon.overrides.get(params.operationId) ?? original };
    }
    return { version: 1, id: message.id, result: { accepted: true } };
  } });
  mock.api.runtime.connectNative = connectNative;
  const restart = () => new BrowserService({ api: mock.api, browserKind: "firefox", allowFixture: true, randomId: (() => { let id = 0; return () => `import-restart-${++id}`; })(), monotonicNow: () => 0 });
  const complete = (operationId, outcome) => {
    const original = daemon.outcomes.get(operationId);
    daemon.outcomes.set(operationId, outcome === "success"
      ? { ...original, outcome, revision: "2", account_id: "opaque-account", grant_id: "opaque-grant", grant_generation: "1" }
      : { ...original, outcome, revision: "2", failure: "provider_unavailable" });
  };
  return { ...mock, daemon, restart, complete, connectNative };
}

async function startUncertainImport(mock) {
  await assert.rejects(mock.service.command({ command: "connect", adapter: "fixture" }), fails("daemon_rejected_request"));
  const source = structuredClone(mock.persisted.omuxSourceMetadataV1[0]);
  const pending = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
  assert.equal(pending.method, "browser.importGrant");
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "completion_unknown");
  return { source, pending };
}

test("delayed import completion recovers by request ID without replaying or retaining its capsule", async () => {
  const mock = importOutcomeMock();
  const { source, pending } = await startUncertainImport(mock);
  const reads = mock.cookieQueries.length;
  assert.deepEqual(await mock.service.command({ command: "reconcile", adapter: "fixture" }), { ok: true, status: "completion_unknown" });
  assert.equal(mock.messages.at(-1).method, "browser.importOutcome");
  assert.equal(mock.messages.at(-1).params.operationId, pending.id);
  assert.equal(Object.hasOwn(mock.messages.at(-1).params, "capsule"), false);
  assert.equal(mock.persisted.omuxSourceRequestsV1[source.sourceId].knownOutcome, "pending");
  await mock.service.cookieScopeChanged({ adapter: "fixture", storeId: source.storeId, removed: false });
  assert.equal(mock.messages.at(-1).method, "browser.importOutcome");
  assert.equal(mock.messages.filter(message => message.method === "browser.importGrant").length, 1);
  const pendingStatus = await mock.service.command({ command: "status", adapter: "fixture" });
  assert.equal(pendingStatus.sources[0].pendingOperation, "import");
  assert.equal(pendingStatus.sources[0].pendingOutcome, "pending");
  assert.equal(JSON.stringify(pendingStatus).includes(pending.id), false);
  mock.complete(pending.id, "success");
  await mock.restart().reconcileSources();
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "grant_submitted");
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, {});
  assert.equal(mock.messages.filter(message => message.method === "browser.importGrant").length, 1);
  assert.equal(mock.cookieQueries.length, reads);
  assert.equal(JSON.stringify(mock.persisted).includes(fakeValue), false);
  const status = await mock.restart().command({ command: "status", adapter: "fixture" });
  assert.equal(status.grant, "unproven");
  assert.equal(JSON.stringify(status).includes(fakeValue), false);
});

test("wrong import outcome operation or source retains uncertainty and blocks capsule replay", async () => {
  for (const field of ["operation_id", "source_id"]) {
    const mock = importOutcomeMock();
    const { source, pending } = await startUncertainImport(mock);
    const original = mock.daemon.outcomes.get(pending.id);
    mock.daemon.overrides.set(pending.id, { ...original, [field]: "wrong-operation-or-source" });
    const before = mock.messages.length;
    await assert.rejects(mock.restart().command({ command: "reconcile", adapter: "fixture" }), fails("invalid_native_response"));
    assert.deepEqual(mock.persisted.omuxSourceRequestsV1[source.sourceId], pending);
    assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "completion_unknown");
    assert.equal(mock.messages.length, before + 1);
    assert.equal(mock.messages.at(-1).method, "browser.importOutcome");
    assert.equal(mock.messages.filter(message => message.method === "browser.importGrant").length, 1);
  }
});

test("terminal import failure clears only the original request and a later reconcile captures fresh authority", async () => {
  const mock = importOutcomeMock();
  const { source, pending } = await startUncertainImport(mock);
  mock.complete(pending.id, "failure");
  assert.deepEqual(await mock.restart().command({ command: "reconcile", adapter: "fixture" }), { ok: true, status: "grant_failed" });
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "grant_failed");
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, {});
  const before = mock.messages.length;
  await assert.rejects(mock.service.command({ command: "reconcile", adapter: "fixture" }), fails("daemon_rejected_request"));
  const retry = mock.messages.slice(before).find(message => message.method === "browser.importGrant");
  assert.ok(retry);
  assert.notEqual(retry.id, pending.id);
  assert.equal(mock.messages.filter(message => message.method === "browser.importOutcome").length, 1);
  assert.equal(JSON.stringify(mock.persisted).includes(fakeValue), false);
});

test("import outcome disconnect retains the original operation and never falls back to capture", async () => {
  const mock = importOutcomeMock();
  const { source, pending } = await startUncertainImport(mock);
  mock.daemon.disconnectQueries = true;
  const before = mock.messages.length;
  await assert.rejects(mock.restart().reconcileSources(), fails("native_host_unavailable"));
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1[source.sourceId], pending);
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "completion_unknown");
  assert.equal(mock.messages.length, before + 1);
  assert.equal(mock.messages.at(-1).method, "browser.importOutcome");
  assert.equal(mock.messages.filter(message => message.method === "browser.importGrant").length, 1);
  assert.equal(JSON.stringify(mock.persisted).includes(fakeValue), false);
});

test("older daemon retains import uncertainty without an unsupported outcome call or credential read", async () => {
  const mock = importOutcomeMock();
  const { source, pending } = await startUncertainImport(mock);
  const reads = mock.cookieQueries.length;
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages });
  for (let attempt = 0; attempt < 2; attempt++) {
    await assert.rejects(mock.restart().command({ command: "reconcile", adapter: "fixture" }), fails("import_outcome_unknown"));
    assert.deepEqual(mock.persisted.omuxSourceRequestsV1[source.sourceId], pending);
    assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "completion_unknown");
  }
  assert.equal(mock.messages.filter(message => message.method === "browser.importOutcome").length, 0);
  assert.equal(mock.messages.filter(message => message.method === "browser.importGrant").length, 1);
  assert.equal(mock.cookieQueries.length, reads);
  assert.equal(JSON.stringify(mock.persisted).includes(fakeValue), false);
  mock.api.runtime.connectNative = mock.connectNative;
  mock.complete(pending.id, "success");
  assert.deepEqual(await mock.restart().command({ command: "reconcile", adapter: "fixture" }), { ok: true, status: "grant_submitted" });
  assert.equal(mock.messages.filter(message => message.method === "browser.importOutcome").length, 1);
  assert.equal(mock.cookieQueries.length, reads);
});

function connectOutcomeMock(selectedAdapter = "codex") {
  const mock = browserMock({ selectedAdapter });
  const daemon = { revision: 1n, sources: new Map(), receipts: new Map(), lose: new Set(), permission: true, revokeOnBootstrap: false };
  mock.api.permissions.contains = async value => { assert.deepEqual(value.permissions, ["cookies"]); return daemon.permission; };
  const intent = message => JSON.stringify({ method: message.method, sourceId: message.params.sourceId, adapter: message.params.adapter, origin: message.params.origin, context: message.params.context, provenance: message.params.provenance, operationId: message.params.operationId, expectedRevision: message.params.expectedRevision, expectedGeneration: message.params.expectedGeneration ?? null });
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages, connectRecovery: true, mutationReply(message) {
    const params = message.params;
    const source = daemon.sources.get(params.sourceId);
    const receipt = daemon.receipts.get(params.operationId);
    const fail = code => ({ version: 1, id: message.id, error: { code, message: "Synthetic refusal" } });
    const result = value => ({ version: 1, id: message.id, result: value });
    if (message.method === "browser.connectOutcome") {
      if (params.expectedRevision === undefined && daemon.revokeOnBootstrap) daemon.permission = false;
      const queryIntent = intent({ ...message, method: "browser.connect" });
      if (receipt && receipt.intent !== queryIntent) return fail("OperationIdConflict");
      if (daemon.lose.delete(message.method)) return null;
      return result({ outcome: receipt ? "committed" : "unknown", source_id: params.sourceId, operation_id: params.operationId, connect_generation: receipt?.result.generation ?? null, connect_revision: receipt?.result.revision ?? null, current_generation: source?.generation.toString() ?? null, current_revision: daemon.revision.toString(), source_status: source?.status ?? "absent", authorized: source?.status === "connected" && source.authorized });
    }
    if (["browser.connect", "browser.disconnect"].includes(message.method) && params.operationId) {
      if (receipt) return receipt.intent === intent(message) ? result(receipt.result) : fail("OperationIdConflict");
      if (params.expectedRevision !== daemon.revision.toString()) return fail("StaleRevision");
      if (message.method === "browser.disconnect" && (!source || source.generation.toString() !== params.expectedGeneration)) return fail("GenerationConflict");
      const next = { generation: (source?.generation ?? 0n) + 1n, status: message.method === "browser.connect" ? "connected" : "disconnected", authorized: message.method === "browser.connect" };
      daemon.sources.set(params.sourceId, next);
      daemon.revision++;
      const original = { accepted: true, source_id: params.sourceId, operation_id: params.operationId, generation: next.generation.toString(), revision: daemon.revision.toString() };
      daemon.receipts.set(params.operationId, { intent: intent(message), result: original });
      if (daemon.lose.delete(message.method)) return null; // Effect committed; reply lost.
      return result(original);
    }
    return result({ accepted: true });
  } });
  const restart = () => new BrowserService({ api: mock.api, browserKind: "firefox", allowFixture: selectedAdapter === "fixture", randomId: (() => { let id = 0; return () => `restarted-${++id}`; })(), monotonicNow: () => 0 });
  return { ...mock, daemon, restart };
}

test("fresh acknowledged fixture Connect captures once while lost-reply recovery never captures", async () => {
  const fresh = connectOutcomeMock("fixture");
  assert.deepEqual(await fresh.service.command({ command: "connect", adapter: "fixture" }), { ok: true, status: "grant_submitted" });
  assert.equal(fresh.messages.filter(message => message.method === "browser.connect").length, 1);
  assert.equal(fresh.messages.filter(message => message.method === "browser.importGrant").length, 1);
  assert.ok(fresh.cookieQueries.length > 0);
  const lost = connectOutcomeMock("fixture");
  lost.daemon.lose.add("browser.connect");
  await assert.rejects(lost.service.command({ command: "connect", adapter: "fixture" }), fails("native_host_unavailable"));
  await lost.restart().reconcileSources();
  assert.equal(lost.messages.filter(message => message.method === "browser.connect").length, 1);
  assert.equal(lost.messages.some(message => message.method === "browser.importGrant"), false);
  assert.deepEqual(lost.cookieQueries, []);
  const source = lost.persisted.omuxSourceMetadataV1[0];
  assert.equal(lost.persisted.omuxSourceStatesV1[source.sourceId], "connected_schema_unproven");
});

test("committed Connect lost reply recovers after worker and popup restart through daemon outcome only", async () => {
  const mock = connectOutcomeMock();
  mock.daemon.lose.add("browser.connect");
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const source = mock.persisted.omuxSourceMetadataV1[0];
  const original = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
  assert.notEqual(original.operationId, original.id);
  const revision = mock.daemon.revision;
  const before = mock.messages.length;
  const restarted = mock.restart();
  await restarted.reconcileSources();
  assert.deepEqual(mock.messages.slice(before).map(message => message.method), ["browser.connectOutcome"]);
  assert.equal(mock.daemon.revision, revision);
  assert.equal(mock.daemon.sources.get(source.sourceId).generation, 1n);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, {});
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "connected_schema_unproven");
  const local = await restarted.command({ command: "status", adapter: "codex" });
  assert.equal(local.identity, "unverified");
  assert.equal(local.grant, "unproven");
  await popupModel(async ({ fields, buttons, calls }) => {
    assert.equal(fields.connection.textContent, "Connected");
    assert.equal(fields.identity.textContent, "Not verified");
    assert.equal(buttons[0].disabled, true);
    assert.equal(calls.some(command => command.command === "connect"), false);
  }, command => command.command === "health" ? popupHealth : local);
  assert.deepEqual(mock.cookieQueries, []);
});

test("lost outcome-query reply retains original operation and retry remains read-only", async () => {
  const mock = connectOutcomeMock();
  mock.daemon.lose.add("browser.connect");
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const source = mock.persisted.omuxSourceMetadataV1[0];
  const original = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
  const revision = mock.daemon.revision;
  const before = mock.messages.length;
  mock.daemon.lose.add("browser.connectOutcome");
  await assert.rejects(mock.restart().reconcileSources(), fails("native_host_unavailable"));
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1[source.sourceId], original);
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "completion_unknown");
  await mock.restart().reconcileSources();
  assert.deepEqual(mock.messages.slice(before).map(message => message.method), ["browser.connectOutcome", "browser.connectOutcome"]);
  assert.deepEqual(mock.messages.slice(before).map(message => message.params.context), [mock.messages[0].params.context, mock.messages[0].params.context]);
  assert.equal(mock.daemon.revision, revision);
  assert.equal(mock.daemon.sources.get(source.sourceId).generation, 1n);
  assert.equal(mock.daemon.receipts.size, 1);
  assert.deepEqual(mock.persisted.omuxSourceRequestsV1, {});
  assert.deepEqual(mock.cookieQueries, []);
});

test("operation ID reuse with conflicting store context is refused without capture", async () => {
  const mock = connectOutcomeMock();
  mock.daemon.lose.add("browser.connect");
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const source = mock.persisted.omuxSourceMetadataV1[0];
  source.storeId = "other-store";
  mock.api.tabs.query = async () => [{ id: 7, url: "https://chatgpt.com/settings", cookieStoreId: "other-store", incognito: false }];
  mock.api.cookies.getAllCookieStores = async () => [{ id: "other-store", tabIds: [7] }];
  await assert.rejects(mock.restart().command({ command: "reconcile", adapter: "codex" }), fails("daemon_rejected_request"));
  assert.deepEqual(mock.messages.map(message => message.method), ["browser.connectOutcome", "browser.connect", "browser.connectOutcome"]);
  assert.notDeepEqual(mock.messages[2].params.context, mock.messages[1].params.context);
  assert.equal(mock.daemon.receipts.size, 1);
  assert.deepEqual(mock.cookieQueries, []);
});

test("exact explicit Connect retry queries immutable outcome without a new authorization or capsule", async () => {
  const mock = connectOutcomeMock();
  mock.daemon.lose.add("browser.connect");
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const sourceId = mock.persisted.omuxSourceMetadataV1[0].sourceId;
  const before = mock.messages.length;
  assert.deepEqual(await mock.service.command({ command: "connect", adapter: "codex" }), { ok: true, status: "connected_schema_unproven" });
  assert.deepEqual(mock.messages.slice(before).map(message => message.method), ["browser.connectOutcome"]);
  assert.equal(mock.daemon.sources.get(sourceId).generation, 1n);
  assert.equal(mock.daemon.receipts.size, 1);
  assert.deepEqual(mock.cookieQueries, []);
});

test("revocation resolves committed Connect and lost removal reply with distinct immutable operation intent", async () => {
  const mock = connectOutcomeMock();
  mock.daemon.lose.add("browser.connect");
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const source = mock.persisted.omuxSourceMetadataV1[0];
  const original = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
  const independent = { adapter: "github", sourceId: "independent-source", storeId: "independent-store" };
  mock.persisted.omuxSourceMetadataV1.push(independent);
  mock.persisted.omuxSourceStatesV1[independent.sourceId] = "connected_schema_unproven";
  mock.daemon.sources.set(independent.sourceId, { generation: 7n, status: "connected", authorized: true });
  mock.daemon.permission = false;
  mock.daemon.lose.add("browser.disconnect");
  const before = mock.messages.length;
  await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex", sourceId: source.sourceId }), fails("native_host_unavailable"));
  const retained = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
  assert.deepEqual(retained.resolvedConnect, { id: original.id, operationId: original.operationId, expectedRevision: original.expectedRevision, generation: "1" });
  assert.notEqual(retained.operationId, original.operationId);
  assert.equal(retained.expectedGeneration, "1");
  assert.deepEqual(mock.messages.slice(before).map(message => message.method), ["browser.connectOutcome", "browser.disconnect"]);
  const revision = mock.daemon.revision;
  await mock.restart().command({ command: "disconnect", adapter: "codex", sourceId: source.sourceId });
  assert.equal(mock.daemon.revision, revision);
  assert.equal(mock.daemon.sources.get(source.sourceId).generation, 2n);
  assert.equal(mock.daemon.sources.get(source.sourceId).status, "disconnected");
  assert.deepEqual(mock.daemon.sources.get(independent.sourceId), { generation: 7n, status: "connected", authorized: true });
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, [independent]);
  assert.equal(mock.messages.filter(message => message.method === "browser.connect").length, 1);
  assert.deepEqual(mock.messages.at(-1).params, mock.messages.at(-2).params);
  assert.deepEqual(mock.cookieQueries, []);
});

test("unknown original outcome and stale generation refuse recovery even when source labels look connected", async () => {
  for (const state of ["unknown", "stale", "expired"]) {
    const mock = connectOutcomeMock();
    mock.daemon.lose.add("browser.connect");
    await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
    const source = mock.persisted.omuxSourceMetadataV1[0];
    const original = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
    if (state === "unknown") mock.daemon.receipts.clear();
    if (state === "stale") { mock.daemon.sources.get(source.sourceId).generation++; mock.daemon.revision++; }
    if (state === "expired") mock.daemon.sources.get(source.sourceId).authorized = false;
    const before = mock.messages.length;
    await assert.rejects(mock.restart().command({ command: "reconcile", adapter: "codex" }), fails(state === "unknown" ? "connect_outcome_unknown" : "source_authority_changed"));
    assert.deepEqual(mock.messages.slice(before).map(message => message.method), ["browser.connectOutcome"]);
    assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "completion_unknown");
    assert.equal(mock.persisted.omuxSourceRequestsV1[source.sourceId].id, original.id);
    assert.equal(mock.persisted.omuxSourceRequestsV1[source.sourceId].operationId, original.operationId);
    assert.deepEqual(mock.cookieQueries, []);
  }
});

test("permission revoked during fresh outcome preflight refuses Connect before mutation dispatch", async () => {
  const mock = connectOutcomeMock();
  mock.daemon.revokeOnBootstrap = true;
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("provider_permission_required"));
  assert.deepEqual(mock.messages.map(message => message.method), ["browser.connectOutcome"]);
  assert.equal(mock.daemon.sources.size, 0);
  assert.equal(mock.daemon.receipts.size, 0);
  assert.equal(mock.persisted.omuxSourceRequestsV1, undefined);
  assert.deepEqual(mock.cookieQueries, []);
});

test("denied and revoked permission never projects recovered connection or creates a new source authorization", async () => {
  const denied = connectOutcomeMock();
  denied.daemon.permission = false;
  await assert.rejects(denied.service.command({ command: "connect", adapter: "codex" }), fails("provider_permission_required"));
  assert.deepEqual(denied.messages, []);
  assert.deepEqual(denied.persisted, {});
  const mock = connectOutcomeMock();
  mock.daemon.lose.add("browser.connect");
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const source = mock.persisted.omuxSourceMetadataV1[0];
  // Permission disappears during the read-only outcome exchange.
  const connectNative = mock.api.runtime.connectNative;
  mock.api.runtime.connectNative = (...args) => { mock.daemon.permission = false; return connectNative(...args); };
  await assert.rejects(mock.service.command({ command: "reconcile", adapter: "codex" }), fails("disconnect_pending"));
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "pending_disconnect");
  assert.equal(mock.persisted.omuxSourceRequestsV1[source.sourceId].knownOutcome, "committed");
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("provider_permission_required"));
  mock.api.runtime.connectNative = connectNative;
  await mock.restart().reconcilePermissions();
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
  assert.equal(mock.messages.filter(message => message.method === "browser.connect").length, 1);
});

test("interrupted replacement write retains generation-bound removal intent and never replays Connect", async () => {
  const mock = connectOutcomeMock();
  mock.daemon.lose.add("browser.connect");
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const source = mock.persisted.omuxSourceMetadataV1[0];
  const write = mock.api.storage.local.set;
  mock.api.storage.local.set = async value => {
    await write(value);
    if (value.omuxSourceRequestsV1?.[source.sourceId]?.resolvedConnect) throw new Error("Synthetic interrupted removal handover");
  };
  await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex", sourceId: source.sourceId }), /Synthetic interrupted removal handover/);
  const pending = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
  assert.equal(pending.method, "browser.disconnect");
  assert.equal(mock.persisted.omuxSourceStatesV1[source.sourceId], "pending_disconnect");
  assert.equal(mock.messages.some(message => message.method === "browser.disconnect"), false);
  mock.api.storage.local.set = write;
  await mock.restart().reconcilePermissions();
  assert.equal(mock.messages.at(-1).params.operationId, pending.operationId);
  assert.equal(mock.messages.at(-1).params.expectedGeneration, pending.expectedGeneration);
  assert.equal(mock.messages.filter(message => message.method === "browser.connect").length, 1);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
});

test("real popup removal acknowledgement does not claim a newer authorization is absent", async () => {
  let sources = [{ adapter: "codex", sourceId: "saved-original", storeId: "original-store", status: "pending_disconnect", pendingOperation: "disconnect" }];
  await popupModel(async ({ fields, buttons, calls, permissionRequests, settle }) => {
    fields["stored-context"].value = sources[0].sourceId;
    await fields["stored-context"].emit("change");
    await settle();
    await buttons[3].emit("click");
    assert.match(fields.status.textContent, /Disconnect acknowledged for the selected context/);
    assert.match(fields.status.textContent, /does not prove a later authorization in Omux is absent/);
    assert.equal(fields["stored-context"].value, "");
    assert.equal(calls.some(command => command.command === "connect"), false);
    assert.deepEqual(permissionRequests, []);
  }, command => {
    if (command.command === "health") return popupHealth;
    if (command.command === "disconnect") { sources = []; return { ok: true, status: "disconnected" }; }
    return popupStatus(sources);
  });
});

test("post-ACK retirement interruption retains immutable removal identity across restart and newer generation", async () => {
  for (const phase of ["before", "state_only", "after"]) {
    const mock = connectOutcomeMock();
    mock.daemon.lose.add("browser.connect");
    await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
    const source = mock.persisted.omuxSourceMetadataV1[0];
    const original = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
    const write = mock.api.storage.local.set;
    let interrupted = false;
    mock.api.storage.local.set = async value => {
      if (!interrupted && Object.hasOwn(value, "omuxSourceMetadataV1") && !value.omuxSourceMetadataV1.some(entry => entry.sourceId === source.sourceId)) {
        interrupted = true;
        assert.equal(mock.daemon.sources.get(source.sourceId).generation, 2n);
        assert.equal(mock.daemon.sources.get(source.sourceId).status, "disconnected");
        if (phase === "after") await write(value);
        if (phase === "state_only") await write({ omuxSourceStatesV1: value.omuxSourceStatesV1 });
        // An independent explicit actor installs a newer authorization AFTER
        // the original removal ACK. The old receipt cannot remove it again.
        mock.daemon.sources.set(source.sourceId, { generation: 3n, status: "connected", authorized: true });
        mock.daemon.revision++;
        throw new Error("Synthetic interrupted post-ACK retirement");
      }
      await write(value);
    };
    await assert.rejects(mock.service.command({ command: "disconnect", adapter: "codex", sourceId: source.sourceId }), /Synthetic interrupted post-ACK retirement/);
    const pending = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
    assert.equal(pending.method, "browser.disconnect");
    assert.equal(pending.resolvedConnect.operationId, original.operationId);
    assert.equal(pending.expectedGeneration, "1");
    const originalRemoval = structuredClone(mock.messages.at(-1));
    assert.equal(originalRemoval.method, "browser.disconnect");
    const revision = mock.daemon.revision;
    const before = mock.messages.length;
    mock.api.storage.local.set = write;
    await mock.restart().reconcilePermissions();
    if (phase !== "after") {
      assert.deepEqual(mock.messages.slice(before).map(message => message.method), ["browser.disconnect"]);
      assert.deepEqual(mock.messages.at(-1).params, originalRemoval.params);
      assert.deepEqual(mock.persisted.omuxSourceRequestsV1, {});
    } else {
      assert.equal(mock.messages.length, before, "retired metadata cannot dispatch cleanup");
      assert.deepEqual(mock.persisted.omuxSourceRequestsV1[source.sourceId], pending, "unreachable stale descriptor retains no dispatch authority");
    }
    assert.equal(mock.daemon.revision, revision);
    assert.deepEqual(mock.daemon.sources.get(source.sourceId), { generation: 3n, status: "connected", authorized: true });
    assert.equal(mock.daemon.receipts.size, 2);
    assert.equal(mock.messages.filter(message => message.method === "browser.connect").length, 1);
    assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
    assert.deepEqual(mock.cookieQueries, []);
  }
});

test("recovery queries retain the eight-operation cap and durable continuation across workers", async () => {
  const mock = connectOutcomeMock();
  const sources = Array.from({ length: 10 }, (_, index) => ({ adapter: "codex", sourceId: `held-source-${index}`, storeId: `held-store-${index}` }));
  mock.persisted.omuxSourceMetadataV1 = sources;
  mock.persisted.omuxSourceStatesV1 = Object.fromEntries(sources.map(source => [source.sourceId, "completion_unknown"]));
  mock.persisted.omuxSourceRequestsV1 = Object.fromEntries(sources.map((source, index) => [source.sourceId, { id: `held-request-${index}`, method: "browser.connect", operationId: `held-operation-${index}`, expectedRevision: "1" }]));
  await assert.rejects(mock.restart().reconcileSources(), fails("connect_outcome_unknown"));
  assert.equal(mock.messages.length, 8);
  assert.equal(mock.persisted.omuxConnectRecoveryCursorV1, sources[8].sourceId);
  await assert.rejects(mock.restart().reconcileSources(), fails("connect_outcome_unknown"));
  assert.equal(mock.messages.length, 10);
  assert.deepEqual(mock.messages.slice(8, 10).map(message => message.params.sourceId), [sources[8].sourceId, sources[9].sourceId]);
  await assert.rejects(mock.restart().reconcileSources(), fails("connect_outcome_unknown"));
  assert.equal(mock.messages.length, 18);
  assert.equal(mock.messages.every(message => message.method === "browser.connectOutcome"), true);
  assert.equal(mock.daemon.receipts.size, 0);
});

test("unknown Connect outcomes and degraded revisions survive restart with redacted status", async () => {
  const mock = connectOutcomeMock();
  mock.daemon.lose.add("browser.connect");
  await assert.rejects(mock.service.command({ command: "connect", adapter: "codex" }), fails("native_host_unavailable"));
  const source = mock.persisted.omuxSourceMetadataV1[0];
  const pending = structuredClone(mock.persisted.omuxSourceRequestsV1[source.sourceId]);
  mock.daemon.receipts.clear();
  await assert.rejects(mock.restart().reconcileSources(), fails("connect_outcome_unknown"));
  assert.equal(mock.persisted.omuxSourceRequestsV1[source.sourceId].knownOutcome, "unknown");
  const status = await mock.restart().command({ command: "status", adapter: "codex" });
  assert.equal(status.sources[0].pendingOutcome, "unknown");
  assert.equal(status.sources[0].pendingOperation, "connect");
  assert.ok(status.revision > 0);
  assert.ok(status.degraded.includes("reconciliation_failed"));
  assert.equal(JSON.stringify(status).includes(pending.operationId), false);
  assert.equal(JSON.stringify(status).includes(fakeValue), false);
  assert.equal(mock.daemon.receipts.size, 0);
});

test("durable recovery cursor advances past unrecoverable no-send entries across restarts", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  const sources = Array.from({ length: 12 }, (_, index) => ({ adapter: "codex", sourceId: `fair-source-${index}`, storeId: `fair-store-${index}` }));
  mock.persisted.omuxSourceMetadataV1 = sources;
  mock.persisted.omuxSourceStatesV1 = Object.fromEntries(sources.map((source, index) => [source.sourceId, index < 8 ? "completion_unknown" : "connected_schema_unproven"]));
  mock.persisted.omuxSourceRequestsV1 = Object.fromEntries(sources.slice(0, 8).map((source, index) => [source.sourceId, { id: `unrecoverable-${index}`, method: "browser.connect" }]));
  const restart = () => new BrowserService({ api: mock.api, browserKind: "firefox", randomId: (() => { let id = 0; return () => `fair-health-${++id}`; })(), monotonicNow: () => 0 });
  await restart().reconcileSources();
  assert.deepEqual(mock.messages.map(message => message.params.sourceId), sources.slice(8).map(source => source.sourceId));
  assert.equal(mock.persisted.omuxConnectRecoveryCursorV1, sources[0].sourceId);
  await restart().reconcileSources();
  assert.equal(mock.messages.length, 8);
  assert.deepEqual(mock.messages.slice(4).map(message => message.params.sourceId), sources.slice(8).map(source => source.sourceId));
});

test("cookie queue overflow is durably degraded while native work is stalled", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  await mock.service.command({ command: "connect", adapter: "codex" });
  let unblock;
  const blocked = mock.service.serialized(() => new Promise(resolve => { unblock = resolve; }));
  await Promise.resolve();
  for (let index = 0; index < 64; index++) void mock.service.cookieScopeChanged({ adapter: "codex", storeId: `overflow-${index}`, removed: false });
  await mock.service.cookieScopeChanged({ adapter: "codex", storeId: "overflow-dropped", removed: false });
  assert.deepEqual(mock.persisted.omuxSourceLifecycleV1.degraded, ["cookie_work_overflow"]);
  const restarted = new BrowserService({ api: mock.api, browserKind: "firefox", randomId: () => "unused" });
  const status = await restarted.command({ command: "status", adapter: "codex" });
  assert.deepEqual(status.degraded, ["cookie_work_overflow"]);
  assert.ok(status.revision > 0);
  assert.equal(JSON.stringify(mock.persisted).includes(fakeValue), false);
  unblock();
  await blocked;
  await mock.service.queue;
});

test("background reconciles authorized sources even when retained cleanup fails", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  const blocked = { adapter: "codex", sourceId: "cleanup-blocked", storeId: "cleanup-store" };
  const healthy = { adapter: "codex", sourceId: "healthy-source", storeId: "healthy-store" };
  mock.persisted.omuxSourceMetadataV1 = [blocked, healthy];
  mock.persisted.omuxSourceStatesV1 = { [blocked.sourceId]: "pending_disconnect", [healthy.sourceId]: "connected_schema_unproven" };
  mock.persisted.omuxSourceRequestsV1 = { [blocked.sourceId]: { id: "retained-disconnect", method: "browser.disconnect" } };
  mock.api.runtime.getURL = path => `moz-extension://test-installation/${path}`;
  mock.api.runtime.onMessage = event();
  mock.api.permissions.onRemoved = event();
  mock.api.permissions.onAdded = event();
  mock.api.cookies.onChanged = event();
  mock.api.action = { async setBadgeText() {} };
  mock.api.runtime.connectNative = () => nativePort({ messages: mock.messages, mutationReply: message => ({ version: 1, id: message.id, result: { accepted: message.method !== "browser.disconnect" } }) });
  const previous = Object.getOwnPropertyDescriptor(globalThis, "browser");
  Object.defineProperty(globalThis, "browser", { configurable: true, value: mock.api });
  try {
    await import("./background.mjs?independent-reconciliation-test");
    await new Promise(resolve => setImmediate(resolve));
    await new Promise(resolve => setImmediate(resolve));
    assert.deepEqual(mock.messages.map(message => [message.method, message.params.sourceId]), [["browser.disconnect", blocked.sourceId], ["browser.reconcile", healthy.sourceId]]);
    assert.deepEqual(mock.persisted.omuxSourceLifecycleV1.degraded, ["cleanup_failed"]);
  } finally {
    if (previous) Object.defineProperty(globalThis, "browser", previous);
    else delete globalThis.browser;
  }
});

test("reconciliation clears older failures and overflow after successful coverage across bounded runs", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  const sources = Array.from({ length: 10 }, (_, index) => ({ adapter: "codex", sourceId: `cycle-source-${index}`, storeId: `cycle-store-${index}` }));
  mock.persisted.omuxSourceMetadataV1 = sources;
  mock.persisted.omuxSourceStatesV1 = Object.fromEntries(sources.map(source => [source.sourceId, "connected_schema_unproven"]));
  await mock.service.recordDegraded("cookie_work_overflow");
  await mock.service.recordDegraded("reconciliation_failed");
  const restart = () => new BrowserService({ api: mock.api, browserKind: "firefox", randomId: (() => { let id = 0; return () => `cycle-health-${++id}`; })(), monotonicNow: () => 0 });
  await restart().reconcileSources();
  assert.equal(mock.messages.length, 8);
  assert.ok(mock.persisted.omuxSourceLifecycleV1.degraded.includes("cookie_work_overflow"));
  assert.ok(mock.persisted.omuxSourceLifecycleV1.degraded.includes("reconciliation_failed"));
  assert.equal(mock.persisted.omuxSourceLifecycleV1.cycles.reconciliation.remaining.length, 2);
  const status = await restart().reconcileSources();
  assert.equal(mock.messages.length, 10);
  assert.deepEqual(status.degraded, []);
  assert.equal(mock.persisted.omuxSourceLifecycleV1.cycles.reconciliation, null);
});

test("cleanup clears an older failure after successful coverage across bounded runs", async () => {
  const mock = cleanupContexts(10);
  const first = mock.restart();
  await first.recordDegraded("cleanup_failed");
  await first.reconcilePermissions();
  assert.equal(mock.messages.length, 8);
  assert.deepEqual(mock.persisted.omuxSourceLifecycleV1.degraded, ["cleanup_deferred", "cleanup_failed"]);
  assert.equal(mock.persisted.omuxSourceLifecycleV1.cycles.cleanup.remaining.length, 2);
  await mock.restart().reconcilePermissions();
  assert.equal(mock.messages.length, 10);
  assert.deepEqual(mock.persisted.omuxSourceLifecycleV1.degraded, []);
  assert.equal(mock.persisted.omuxSourceLifecycleV1.cycles.cleanup, null);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, []);
});

test("overflow and failure arriving during reconciliation are fenced until a newer successful cycle", async () => {
  const mock = browserMock({ selectedAdapter: "codex" });
  const source = { adapter: "codex", sourceId: "fenced-source", storeId: "fenced-store" };
  mock.persisted.omuxSourceMetadataV1 = [source];
  mock.persisted.omuxSourceStatesV1 = { [source.sourceId]: "connected_schema_unproven" };
  const finish = mock.service.finishCycle.bind(mock.service);
  mock.service.finishCycle = async (kind, ...args) => {
    if (kind === "reconciliation") {
      await mock.service.recordDegraded("cookie_work_overflow");
      await mock.service.recordDegraded("reconciliation_failed");
    }
    return finish(kind, ...args);
  };
  const first = await mock.service.reconcileSources();
  assert.deepEqual(first.degraded, ["cookie_work_overflow", "reconciliation_failed"]);
  assert.equal(mock.persisted.omuxSourceLifecycleV1.cycles.reconciliation, null);
  mock.service.finishCycle = finish;
  const second = await mock.service.reconcileSources();
  assert.deepEqual(second.degraded, []);
  assert.equal(mock.messages.length, 2);
});

test("malformed saved partition context fails closed before selection or native work", async () => {
  const mock = browserMock();
  mock.persisted.omuxSourceMetadataV1 = [{ adapter: "fixture", sourceId: "partition-conflict", storeId: "container-4", partitionKey: null }];
  await assert.rejects(mock.service.command({ command: "status", adapter: "fixture" }), fails("invalid_source_metadata"));
  await assert.rejects(mock.service.command({ command: "connect", adapter: "fixture" }), fails("invalid_source_metadata"));
  assert.deepEqual(mock.messages, []);
  assert.deepEqual(mock.cookieQueries, []);
});

test("disconnect and unsupported forget fence exact context without capsule metadata", async () => {
  const mock = browserMock();
  await mock.service.command({ command: "connect", adapter: "fixture" });
  const source = mock.persisted.omuxSourceMetadataV1[0];
  const independent = { adapter: "fixture", sourceId: "independent-source", storeId: "independent-store", firstPartyDomain: "" };
  mock.persisted.omuxSourceMetadataV1.push(independent);
  mock.persisted.omuxSourceStatesV1[independent.sourceId] = "connected_schema_unproven";
  const status = await mock.service.command({ command: "status", adapter: "fixture" });
  assert.equal(JSON.stringify(status).includes(fakeValue), false);
  assert.equal(JSON.stringify(status).includes("capsule"), false);
  const before = mock.messages.length;
  await assert.rejects(mock.service.command({ command: "forget", adapter: "fixture" }), fails("invalid_command"));
  assert.equal(mock.messages.length, before);
  await mock.service.command({ command: "disconnect", adapter: "fixture", sourceId: source.sourceId });
  const removal = mock.messages.at(-1);
  assert.equal(removal.method, "browser.disconnect");
  assert.deepEqual(removal.params.context, mock.messages[0].params.context);
  assert.deepEqual(mock.persisted.omuxSourceMetadataV1, [independent]);
  assert.equal(JSON.stringify(mock.persisted).includes(fakeValue), false);
  assert.equal(JSON.stringify(mock.persisted).includes("capsule"), false);
});

test("generated manifests grant no blanket sites, page scripts, browser debugging, or fixture origin", async () => {
  const origins = Object.values(ADAPTERS).map(hostPermission);
  for (const kind of ["chromium", "firefox"]) {
    const manifest = JSON.parse(await readFile(new URL(`../${kind}/manifest.json`, import.meta.url), "utf8"));
    assert.equal(manifest.manifest_version, 3);
    assert.deepEqual(manifest.optional_host_permissions, origins);
    assert.deepEqual(manifest.optional_permissions, ["cookies"]);
    assert.equal(manifest.permissions.includes("cookies"), false);
    assert.equal(Object.hasOwn(manifest, "host_permissions"), false);
    assert.equal(Object.hasOwn(manifest, "content_scripts"), false);
    assert.equal(Object.hasOwn(manifest, "externally_connectable"), false);
    assert.equal(manifest.permissions.includes("debugger"), false);
    assert.equal(manifest.permissions.includes("scripting"), false);
    assert.equal(manifest.permissions.includes("webRequest"), false);
    assert.equal(manifest.background.type, "module");
    assert.equal(manifest.action.default_popup, "shared/popup.html");
    assert.equal(JSON.stringify(manifest).includes("fixture.invalid"), false);
    assert.match(manifest.content_security_policy.extension_pages, /connect-src 'none'/);
  }
});

test("Bazel extension archives contain complete root manifests and local module dependencies", async () => {
  for (const kind of ["chromium", "firefox", "firefoxDev"]) {
    const argument = process.argv.find(value => value.startsWith(`--${kind}Archive=`));
    assert.ok(argument, "Bazel must supply the packaged browser artifact");
    const bytes = await readFile(argument.slice(argument.indexOf("=") + 1));
    const entries = new Map();
    let offset = 0;
    while (bytes.readUInt32LE(offset) === 0x04034b50) {
      const flags = bytes.readUInt16LE(offset + 6);
      assert.equal(flags & 8, 0, "archive entries must have known sizes");
      const method = bytes.readUInt16LE(offset + 8);
      const size = bytes.readUInt32LE(offset + 18);
      const nameLength = bytes.readUInt16LE(offset + 26);
      const extraLength = bytes.readUInt16LE(offset + 28);
      const name = bytes.subarray(offset + 30, offset + 30 + nameLength).toString("utf8");
      assert.equal(name.startsWith("/"), false);
      assert.equal(name.split("/").includes(".."), false);
      assert.equal(entries.has(name), false);
      const start = offset + 30 + nameLength + extraLength;
      const compressed = bytes.subarray(start, start + size);
      assert.ok(method === 0 || method === 8);
      entries.set(name, method === 8 ? inflateRawSync(compressed) : compressed);
      offset = start + size;
    }
    assert.equal(bytes.readUInt32LE(offset), 0x02014b50, "archive must contain a central directory");
    const manifest = JSON.parse(entries.get("manifest.json").toString("utf8"));
    if (kind.startsWith("firefox")) {
      const development = kind === "firefoxDev";
      const source = JSON.parse(await readFile(new URL("../firefox/manifest.json", import.meta.url), "utf8"));
      const expected = structuredClone(source);
      if (development) {
        expected.name += " (development)";
        expected.browser_specific_settings.gecko.id = "browser-sources-dev@omux.xoxd.ai";
      }
      assert.deepEqual(manifest, expected, "channel packaging changes only the name and exact Gecko identity");
      assert.equal(Object.hasOwn(manifest, "key"), false);
      const expectedChannel = development
        ? 'export const CHANNEL = "development";\nexport const INSTANCE = "dev";\nexport const NATIVE_HOST = "ai.xoxd.omux.dev";\n'
        : await readFile(new URL("./channel.mjs", import.meta.url), "utf8");
      assert.equal(entries.get("shared/channel.mjs").toString("utf8"), expectedChannel);
      assert.equal([...entries.keys()].some(name => name.startsWith("META-INF/")), false, "local archives remain unsigned");
    }
    for (const resource of [manifest.action.default_popup, manifest.background.service_worker, ...(manifest.background.scripts ?? [])].filter(Boolean)) assert.ok(entries.has(resource), `missing extension resource ${resource}`);
    for (const name of ["shared/service.mjs", "shared/protocol.mjs", "shared/adapters.mjs", "shared/acquisition.mjs", "shared/native.mjs", "shared/popup.mjs", "shared/popup.css"]) assert.ok(entries.has(name));
    assert.equal([...entries.keys()].some(name => name.endsWith(".test.mjs")), false);
    assert.equal(entries.has(`${kind}/manifest.json`), false);
  }
});
