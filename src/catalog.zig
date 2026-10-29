//! Source authority for adapter support and generated documentation.
//! A declared hook, unit test, or credential parser never establishes live
//! application continuity. Capability promotions require versioned evidence.
const std = @import("std");

pub const Mechanism = enum { declared, implemented };
pub const Evidence = enum { unobserved, synthetic_only, live_proven };
pub const Fact = struct {
    mechanism: Mechanism,
    evidence: Evidence,
};
pub const Capability = struct {
    name: []const u8,
    mechanism: Mechanism,
    evidence: Evidence,
    limitation: []const u8,
};
pub const Adapter = struct {
    id: []const u8,
    display_name: []const u8,
    status: []const u8 = "prototype",
    summary: []const u8,
    ordinary_launch: Fact,
    stock_application_support: bool,
    live_continuity: Evidence,
    capabilities: []const Capability,
    native_reference: []const u8,
};

pub const adapters = [_]Adapter{
    .{ .id = "codex", .display_name = "Codex", .summary = "Omux-developed Codex authentication adapter is experimental; live same-process continuity remains unproved.", .ordinary_launch = .{ .mechanism = .implemented, .evidence = .unobserved }, .stock_application_support = false, .live_continuity = .unobserved, .native_reference = "https://github.com/openai/codex/tree/00c972ed5d6ff6499317fd41b7f23605b8e6850d/codex-rs/app-server", .capabilities = &.{
        .{ .name = "native_capability_handshake", .mechanism = .implemented, .evidence = .unobserved, .limitation = "Bounded read-only authenticated owner V2 Unix packet inspection uses the selected native context; a manual explicit endpoint remains a compatibility override. Legacy WebSocket inspection confers no custody. Installed automatic discovery, ordinary TUI/resume and live continuity require separate proof; stock Codex without the hook reports native_unsupported." },
        .{ .name = "per_thread_request_handoff", .mechanism = .implemented, .evidence = .synthetic_only, .limitation = "Local Bazel state-machine fixtures pass for portable native context; opaque account-bound items fail closed. Live version-bound native-hook evidence is still required." },
        .{ .name = "late_session_attachment", .mechanism = .implemented, .evidence = .unobserved, .limitation = "Requires the compatible native per-thread hook and portable context; live continuity remains unproven. Removal retains custody until reachable native threads acknowledge safe detach." },
        .{ .name = "refresh_ownership_transfer", .mechanism = .declared, .evidence = .unobserved, .limitation = "Native writer must acknowledge retirement before Omux adopts refresh authority." },
    } },
    .{ .id = "git", .display_name = "Git HTTPS", .summary = "Scoped Git credential-helper boundary; no live remote-account proof.", .ordinary_launch = .{ .mechanism = .implemented, .evidence = .unobserved }, .stock_application_support = false, .live_continuity = .unobserved, .native_reference = "https://git-scm.com/docs/gitcredentials", .capabilities = &.{
        .{ .name = "credential_helper", .mechanism = .implemented, .evidence = .unobserved, .limitation = "Uses native get/store/erase boundaries; only declared HTTPS contexts are eligible." },
        .{ .name = "scoped_materialization", .mechanism = .implemented, .evidence = .synthetic_only, .limitation = "Local Bazel host/path/user isolation fixtures pass; live remote-account permissions are still unproven." },
        .{ .name = "in_request_recovery", .mechanism = .declared, .evidence = .unobserved, .limitation = "A helper invocation is the safe boundary; no upload or accepted HTTP request is replayed." },
    } },
    .{ .id = "claude", .display_name = "Claude Code", .summary = "Claude reversible configuration and synthetic-only loopback foundation; no live request-proxy or continuity proof.", .ordinary_launch = .{ .mechanism = .implemented, .evidence = .unobserved }, .stock_application_support = false, .live_continuity = .unobserved, .native_reference = "https://code.claude.com/docs/en/settings", .capabilities = &.{
        .{ .name = "persistent_endpoint_configuration", .mechanism = .implemented, .evidence = .synthetic_only, .limitation = "Reversible settings fixtures cover separate loopback base URL and credential fields; activation remains gated and no native credential writer changes." },
        .{ .name = "managed_request_handoff", .mechanism = .implemented, .evidence = .synthetic_only, .limitation = "Bounded authenticated loopback and fake-upstream request fences only; engine credential filtering, streaming latency, client retry deduplication, OAuth subscription grants and live continuity remain unproven or gated." },
        .{ .name = "existing_process_attachment", .mechanism = .declared, .evidence = .unobserved, .limitation = "Existing processes do not reload startup environment routing; requires a native hook and remains unsupported." },
    } },
};

pub fn find(id: []const u8) ?*const Adapter {
    for (&adapters) |*adapter| if (std.mem.eql(u8, adapter.id, id)) return adapter;
    return null;
}

pub fn json(allocator: std.mem.Allocator) ![]u8 {
    return std.json.Stringify.valueAlloc(allocator, .{ .schema_version = @as(u32, 1), .adapters = adapters }, .{ .whitespace = .indent_2 });
}

test "catalog separates implemented mechanisms from synthetic and live evidence" {
    for (adapters) |adapter| {
        try std.testing.expect(!adapter.stock_application_support);
        try std.testing.expectEqual(Evidence.unobserved, adapter.live_continuity);
        try std.testing.expect(adapter.ordinary_launch.evidence != .live_proven);
        for (adapter.capabilities) |capability| {
            try std.testing.expect(capability.evidence != .live_proven);
            try std.testing.expect(capability.limitation.len > 0);
            if (capability.mechanism == .declared) try std.testing.expectEqual(Evidence.unobserved, capability.evidence);
            if (capability.evidence == .synthetic_only) try std.testing.expectEqual(Mechanism.implemented, capability.mechanism);
        }
    }
    try std.testing.expect(find("codex") != null);
    try std.testing.expect(find("unsupported") == null);

    const bytes = try json(std.testing.allocator);
    defer std.testing.allocator.free(bytes);
    const parsed = try std.json.parseFromSlice(std.json.Value, std.testing.allocator, bytes, .{});
    defer parsed.deinit();
    const first = parsed.value.object.get("adapters").?.array.items[0].object;
    try std.testing.expect(!first.get("stock_application_support").?.bool);
    const capability = first.get("capabilities").?.array.items[0].object;
    try std.testing.expect(capability.contains("mechanism"));
    try std.testing.expect(capability.contains("evidence"));
    try std.testing.expect(!capability.contains("proof"));
}
