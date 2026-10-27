# Omux native-continuity parallel execution sprint — 2026-10-27

Status: active experimental implementation plan; no support promotion.

## Outcome

Install Omux and authorize sources once, then use ordinary Claude/Codex/Git entrypoints with compatible account continuity and no routine login, restart, alternate home or native-session fork. Same-process substitution must preserve native history, tools and approvals without replaying accepted streams or tools. Codex is the first native golden proof; Claude and Git remain required for TIN-2057 whole-program completion.

Authority remains `omux-native-account-lifecycle-reset-2026-10-02.md`, `docs/spec/native-adapter-contract.md`, and SC-01–15/NAC-001–018. This plan does not broaden shipped claims.

## Source custody

The original `/srv/fast-local/jess/git/oauth-mux` mixed reset checkout is preserved untouched. Its porcelain manifest is `.goal/omux-original-reset-status-2026-10-27.txt`, SHA256 `2f66d20329efc6603a6f3e36a43e6bad1b5e228bd9a0bb3e69e48fd40c601ecc`; the manifest is an inventory, not a backup.

The integration line is PR #541, `codex/omux-resident-continuity-20261008`, based on `50e80a767c9e269e2beea39b8d0a004ab6d68ed6` and merged with current main at `3079f0bc0393cf1f6c3a47b3b5e8d195d4d90c25`. The earlier detach/compiler/history/SDK commits are contained and are not replayed. Yoga is an audit source, not a wholesale merge unit.

## Execution lanes

All source lanes use separate clean worktrees and exclusive file ownership. One integration owner serializes BUILD/MODULE changes and `src/engine.zig`. Implementation and security/merge review route to Opus; research and first-pass review use Sonnet; mechanical inventories use Haiku. Fable synthesizes but never gates a merge.

| Lane | Linear | Scope and exit |
| --- | --- | --- |
| L1 SDK custody | TIN-5338, TIN-2050 | Genuine sealed public SDK/SOURCE/HUB custody, cold-replay refusal, physical qualification and selector publication only from actual evidence. Fix UID-0-skipped tests. |
| L2 Runtime renewal | TIN-3032, TIN-5336, TIN-2052, TIN-5339 | Review existing paired renewal/reacquisition; complete intent/result replay binding, old-writer adoption/retirement, ambiguous quarantine, bounded upstream revoke and truthful writer/process state. |
| L3 Codex native | TIN-5338, TIN-5421, TIN-1818 | Compile all 60 native methods, package exact CLI, prove per-thread authority, accepted-history ordinary launch/resume, safe retirement and no replay. |
| L4 Linux custody | TIN-2063, TIN-5340, TIN-2078, TIN-2071, TIN-2723, TIN-5335, TIN-2830, TIN-5443 | Original-vault readiness, Home Manager activation, two verified retained accounts across restart, adopted renewal, update/removal and key-loss custody. |
| L5 Browser acquisition | TIN-2720 | Reviewed provider schemas, fixed identity endpoints, partition/expiry/purpose fidelity, durable mutation idempotency and verified encrypted enrollment. Production stays blocked per provider until proved. |
| L6 Browser lifecycle | TIN-5442 | Attended consent, direct production host, selected-context disconnect/reconnect, dev/release coexistence and independent Chromium/Firefox evidence. No automation. |
| L7 State and clients | TIN-1798, TIN-2400, TIN-1803, TIN-2797 | Explicit evidence states, independent lifecycle/grant/entitlement/readiness, fresh grouped observations and truthful redacted clients. |
| L8 Claude native | TIN-2077, TIN-1824 | Exact-version native-boundary research, then authenticated ordinary-launch request substitution with scoped credentials, safe acceptance fences and preserved native state. `claude-as`/exit-resume earns no continuity credit. |
| L9 Git HTTPS | TIN-5341 | Scoped native helper, verified exact-repository identity/permissions, ordinary operations/removal and no accepted-operation replay. |
| L10 Build hygiene | TIN-2050, TIN-2805, TIN-2806 | Complete declared graph, pinned inputs, registered tests, no orphan/legacy/UNAPPLIED authority, bounded output-base/cache custody. |
| L11 Evidence and SPA | TIN-2040, TIN-5342, TIN-734, TIN-2462, TIN-2796 | Measured denominators, runbooks, exact derived facts and claim custody; no inferred SLO/SLA or publication. |
| L12 Verification | TIN-2057 | Independent Opus security/merge review and clean reproduction of exact targets and acceptance receipts. |

## Trains and product gates

1. Baseline/hygiene: current-source focused engine/unit/renewal/SDK/format/docs tests, then complete locked Nix/Bazel build and test graph. Preserve failures; do not narrow the graph.
2. SDK + Codex: genuine SDK producer and package, then ordinary accepted-history launch/resume before handoff.
3. Custody + enrollment: normal original vault, resident activation, two retained compatible accounts and real one-writer renewal under separately authorized live checkpoints.
4. Browser: consent/direct host first, then verified provider acquisition and lifecycle; native-source Codex enrollment does not depend on Chromium.
5. Claude/Git: implement and qualify their exact native boundaries; do not close TIN-2057 after a Codex-only result.
6. Final: clean full build/test/docs graph plus independent exact-source installed/live receipts.

Codex SC-06 requires a real provider-originated pre-acceptance rejection, at most one compatible alternate, unchanged PID/thread, preserved native history/tools/approvals, transport invalidation and no accepted-work replay or routine prompt. Claude must pass independently. Git, SC-01–15 and measured reliability retain their own gates.

Every train updates `.goal/omux-native-continuity-2026-10-27.json`, a durable agent note and existing Linear carriers with exact commit/results/open gates. Local tests prove only local predicates. Normal-vault unlock, provider calls, attended browser consent, main merges, signing, deployment and publication require their own operator checkpoints.
