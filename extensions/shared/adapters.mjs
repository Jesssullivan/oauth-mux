// Declarations are fixed allowlists, not evidence of live provider semantics.
// An empty endpoint or cookie/storage allowlist keeps production export blocked.
const productionAdapters = {
  codex: { id: "codex", label: "Codex / ChatGPT", origin: "https://chatgpt.com", identityEndpoint: "", identityProof: "unreviewed" },
  claude: { id: "claude", label: "Claude", origin: "https://claude.ai", identityEndpoint: "", identityProof: "unreviewed" },
  github: { id: "github", label: "GitHub", origin: "https://github.com", identityEndpoint: "https://api.github.com/user", identityProof: "declared_unverified" },
};

function declaration(descriptor, production) {
  return Object.freeze({
    ...descriptor,
    identityMethod: "GET",
    grantExport: production ? "blocked_pending_schema_proof" : "enabled",
    purpose: "identity_observation",
    audience: descriptor.origin,
    renewalAuthority: "external",
    binding: "reusable",
    browserBound: false,
    cookies: Object.freeze(production ? [] : [Object.freeze({ name: "omux_fixture_session", domain: "fixture.invalid", path: "/", hostOnly: true })]),
    storageKeys: Object.freeze(production ? [] : ["omux_fixture_state"]),
    browserContext: Object.freeze({ partition: "unpartitioned", firefoxFirstPartyDomain: "" }),
  });
}

export const ADAPTERS = Object.freeze(Object.fromEntries(
  Object.entries(productionAdapters).map(([id, descriptor]) => [id, declaration(descriptor, true)]),
));

const FIXTURE = declaration({
  id: "fixture",
  label: "Test fixture",
  origin: "https://fixture.invalid",
  identityEndpoint: "https://fixture.invalid/account",
  identityProof: "fixture_only",
}, false);

export function getAdapter(id, { allowFixture = false } = {}) {
  if (allowFixture && id === "fixture") return FIXTURE;
  if (Object.hasOwn(ADAPTERS, id)) return ADAPTERS[id];
  throw new Error("unsupported_adapter");
}

export function hostPermission(adapter) {
  return `${adapter.origin}/*`;
}
