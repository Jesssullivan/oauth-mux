import { AcquisitionError, validateCapsule } from "./protocol.mjs";
import { ADAPTERS, getAdapter } from "./adapters.mjs";

export function projectCookieChange(changeInfo, { allowFixture = false } = {}) {
  const enabled = [...Object.values(ADAPTERS), ...(allowFixture ? [getAdapter("fixture", { allowFixture: true })] : [])].filter(adapter => adapter.grantExport === "enabled");
  if (!enabled.length) return null;
  const cookie = changeInfo?.cookie;
  if (!cookie || typeof changeInfo.removed !== "boolean" || typeof cookie.storeId !== "string" || !cookie.storeId || cookie.storeId.length > 128) return null;
  const adapter = enabled.find(candidate => candidate.cookies.some(rule => rule.name === cookie.name && rule.domain === cookie.domain && rule.path === cookie.path && rule.hostOnly === cookie.hostOnly));
  if (!adapter) return null;
  if (adapter.browserContext.partition === "unpartitioned" && Object.hasOwn(cookie, "partitionKey")) return null;
  if (adapter.browserContext.partition === "origin" && (!Object.hasOwn(cookie, "partitionKey") || cookie.partitionKey?.topLevelSite !== adapter.origin)) return null;
  if ((cookie.firstPartyDomain ?? "") !== adapter.browserContext.firefoxFirstPartyDomain) return null;
  // Deliberately do not touch cookie.value, even when deciding to reject work.
  return { adapter: adapter.id, storeId: cookie.storeId, removed: changeInfo.removed };
}

// Raw values exist only in this function's ephemeral capsule and native message.
export async function acquireGrant({ adapter, storeId, cookies, readStorage, now, browserKind = "chromium" }) {
  if (adapter.grantExport !== "enabled") throw new AcquisitionError("grant_export_unproven");
  if (!["chromium", "firefox"].includes(browserKind) || !["unpartitioned", "origin"].includes(adapter.browserContext?.partition) || typeof adapter.browserContext.firefoxFirstPartyDomain !== "string") throw new AcquisitionError("browser_context_unproven");
  const capturedAt = Math.floor(now());
  if (!Number.isSafeInteger(capturedAt) || capturedAt < 0) throw new AcquisitionError("invalid_capture_time");
  if (typeof storeId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(storeId)) throw new AcquisitionError("invalid_cookie_store");
  const exportedCookies = [];
  for (const rule of adapter.cookies) {
    const query = { url: `${adapter.origin}${rule.path}`, name: rule.name, storeId };
    if (adapter.browserContext.partition === "origin") query.partitionKey = { topLevelSite: adapter.origin };
    if (browserKind === "firefox") query.firstPartyDomain = adapter.browserContext.firefoxFirstPartyDomain;
    const values = await cookies.getAll(query);
    for (const cookie of values) {
      if (cookie.name !== rule.name || cookie.domain !== rule.domain || cookie.path !== rule.path || cookie.hostOnly !== rule.hostOnly || cookie.storeId !== storeId) continue;
      if (adapter.browserContext.partition === "unpartitioned" && Object.hasOwn(cookie, "partitionKey")) continue;
      if (adapter.browserContext.partition === "origin" && (!Object.hasOwn(cookie, "partitionKey") || cookie.partitionKey?.topLevelSite !== adapter.origin)) continue;
      if ((cookie.firstPartyDomain ?? "") !== adapter.browserContext.firefoxFirstPartyDomain) continue;
      if (!cookie.session && cookie.expirationDate <= capturedAt) continue;
      const exported = {};
      for (const key of ["name", "value", "domain", "path", "secure", "httpOnly", "hostOnly", "session", "sameSite", "storeId", "expirationDate", "firstPartyDomain"]) {
        if (Object.hasOwn(cookie, key)) exported[key] = cookie[key];
      }
      if (Object.hasOwn(cookie, "partitionKey")) {
        exported.partitionKey = { topLevelSite: cookie.partitionKey.topLevelSite };
        if (Object.hasOwn(cookie.partitionKey, "hasCrossSiteAncestor")) exported.partitionKey.hasCrossSiteAncestor = cookie.partitionKey.hasCrossSiteAncestor;
      }
      exportedCookies.push(exported);
    }
  }
  const storage = adapter.storageKeys.length ? await readStorage(adapter.origin, adapter.storageKeys, { storeId, browserKind, browserContext: adapter.browserContext }) : [];
  const context = { storeId, firstPartyDomain: adapter.browserContext.firefoxFirstPartyDomain };
  if (adapter.browserContext.partition === "origin") {
    context.partitionKey = { topLevelSite: adapter.origin };
    if (Object.hasOwn(exportedCookies[0]?.partitionKey ?? {}, "hasCrossSiteAncestor")) context.partitionKey.hasCrossSiteAncestor = exportedCookies[0].partitionKey.hasCrossSiteAncestor;
  }
  const capsule = { kind: "browser_session", purpose: adapter.purpose, audience: adapter.audience, renewalAuthority: adapter.renewalAuthority, browserBound: adapter.browserBound, capturedAt, context, cookies: exportedCookies, storage };
  const expiries = exportedCookies.filter(cookie => !cookie.session).map(cookie => Math.floor(cookie.expirationDate));
  if (expiries.length) capsule.expiresAt = Math.min(...expiries);
  return validateCapsule(capsule, adapter);
}
