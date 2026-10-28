//! Synthetic Claude request-boundary contracts. Claude Code 2.1.308 mods expose
//! turn.step, but its public input only rewrites model/effort, not authorization
//! or renewal ownership. No native or live support is implied by these fences.
const std = @import("std");
const authority = @import("request_authority.zig");
const native_owner = @import("native_owner.zig");

pub const protocol_version: u32 = 1;
pub const provider_key = "claude";
pub const anthropic_audience = "https://api.anthropic.com";
pub const Support = enum { native_unsupported, compatible_hook };
pub const NativeCapabilities = struct {
    protocol_version: u32 = 0,
    ordinary_launch: bool = false,
    per_request_auth: bool = false,
    native_renewal_retired: bool = false,
    preacceptance_failure: bool = false,
    accepted_stream_fence: bool = false,
    tool_execution_fence: bool = false,
    account_transport_invalidation: bool = false,
    native_context_reconstruction: bool = false,
};

pub fn support(capabilities: ?NativeCapabilities) Support {
    const native = capabilities orelse return .native_unsupported;
    if (native.protocol_version != protocol_version or
        !native.ordinary_launch or
        !native.per_request_auth or
        !native.native_renewal_retired or
        !native.preacceptance_failure or
        !native.accepted_stream_fence or
        !native.tool_execution_fence or
        !native.account_transport_invalidation or
        !native.native_context_reconstruction) return .native_unsupported;
    return .compatible_hook;
}

fn validateSecret(value: []const u8) !void {
    if (value.len == 0 or value.len > 16 * 1024) return error.InvalidCredential;
    for (value) |byte| if (byte < 0x21 or byte > 0x7e) return error.InvalidCredential;
}

fn validateHandle(value: []const u8) !void {
    if (value.len == 0 or value.len > 4096) return error.InvalidHandle;
    for (value) |byte| if (byte < 0x20 or byte == 0x7f) return error.InvalidHandle;
}

pub fn authenticateClient(expected: []const u8, presented: []const u8) !void {
    try validateSecret(expected);
    if (presented.len > 16 * 1024) return error.ClientAuthenticationFailed;
    if (expected.len != presented.len) return error.ClientAuthenticationFailed;
    var difference: u8 = 0;
    for (expected, presented) |left, right| difference |= left ^ right;
    if (difference != 0) return error.ClientAuthenticationFailed;
}

pub const Demand = struct {
    provider: []const u8,
    audience: []const u8,
    purpose: []const u8,
    scopes: []const []const u8,
    /// SHA-256 of the complete normalized demand, including resource and units.
    fingerprint: []const u8,
};

fn validateDemand(demand: Demand) !void {
    for ([_][]const u8{ demand.provider, demand.audience, demand.purpose }) |value| try validateHandle(value);
    if (!std.mem.eql(u8, demand.provider, provider_key)) return error.InvalidProvider;
    if (!std.mem.eql(u8, demand.audience, anthropic_audience)) return error.InvalidAudience;
    if (demand.scopes.len > 64) return error.InvalidDemand;
    for (demand.scopes, 0..) |scope, index| {
        try validateHandle(scope);
        for (demand.scopes[0..index]) |prior| if (std.mem.eql(u8, prior, scope)) return error.InvalidDemand;
    }
    if (demand.fingerprint.len != 64) return error.InvalidDemand;
    for (demand.fingerprint) |byte| if (!std.ascii.isHex(byte)) return error.InvalidDemand;
}

fn sameDemand(left: Demand, right: Demand) bool {
    if (!std.mem.eql(u8, left.provider, right.provider) or
        !std.mem.eql(u8, left.audience, right.audience) or
        !std.mem.eql(u8, left.purpose, right.purpose) or
        !std.mem.eql(u8, left.fingerprint, right.fingerprint) or
        left.scopes.len != right.scopes.len) return false;
    for (left.scopes, right.scopes) |a, b| if (!std.mem.eql(u8, a, b)) return false;
    return true;
}

pub const ScopedAccess = struct {
    lease_handle: []const u8,
    account_handle: []const u8,
    grant_generation: u64,
    route_generation: u64,
    expires_at: i64,
    demand: Demand,
    access_authorization: []const u8,
};

fn validateAccess(access: ScopedAccess, now: i64) !void {
    try validateHandle(access.lease_handle);
    try validateHandle(access.account_handle);
    try validateDemand(access.demand);
    try validateSecret(access.access_authorization);
    if (access.grant_generation == 0 or access.route_generation == 0) return error.InvalidCredential;
    if (access.expires_at <= now) return error.LeaseExpired;
}

/// A future trusted dispatcher owns this only for one attempt. Binding never
/// retains these bytes; deinit wipes them before releasing their allocation.
pub const MaterializedAccess = struct {
    allocator: std.mem.Allocator,
    lease_handle: []const u8,
    grant_generation: u64,
    authorization: []u8,

    pub fn init(allocator: std.mem.Allocator, access: ScopedAccess) !MaterializedAccess {
        try validateSecret(access.access_authorization);
        return .{
            .allocator = allocator,
            .lease_handle = access.lease_handle,
            .grant_generation = access.grant_generation,
            .authorization = try allocator.dupe(u8, access.access_authorization),
        };
    }

    pub fn deinit(self: *MaterializedAccess) void {
        std.crypto.secureZero(u8, self.authorization);
        self.allocator.free(self.authorization);
        self.* = undefined;
    }
};

pub const FailureOrigin = enum { provider, transport, client, unknown };
pub const Acceptance = enum { not_accepted, accepted, unknown };
pub const Rejection = struct {
    origin: FailureOrigin,
    acceptance: Acceptance,
    status: u16,
    response_started: bool = true,
    tool_started: bool = true,
    before_native_error: bool = false,
};

fn safePreacceptance(rejection: Rejection) bool {
    return rejection.origin == .provider and
        rejection.acceptance == .not_accepted and
        (rejection.status == 401 or rejection.status == 403 or rejection.status == 429) and
        !rejection.response_started and
        !rejection.tool_started and
        rejection.before_native_error;
}

pub const RouteChange = struct {
    invalidate_account_connections: bool = true,
    clear_incremental_references: bool = true,
    rebuild_from_native_context: bool = true,
    replay_accepted_stream: bool = false,
    repeat_tool_execution: bool = false,
};

const RouteMetadata = struct {
    lease_handle: []const u8,
    account_handle: []const u8,
    grant_generation: u64,
    route_generation: u64,
    demand: Demand,
};

/// Durable app/session/request authority is shared with the native adapter.
/// Route metadata is borrowed and contains no credential material. The actor
/// persists each ledger mutation atomically with its native effect authority.
pub const Binding = struct {
    allocator: std.mem.Allocator,
    application: []const u8,
    session_id: []const u8,
    binding_id: []const u8,
    native_ref: native_owner.NativeRef,
    native: NativeCapabilities,
    expected_client_credential: []const u8,
    native_context_reconstructable: bool = false,
    request_authority: authority.Ledger,
    routes: std.ArrayList(RouteMetadata) = .empty,

    pub fn deinit(self: *Binding) void {
        self.request_authority.deinit();
        self.routes.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn begin(self: *Binding, client_credential: []const u8, request_id: []const u8, access: ScopedAccess, now: i64) !RouteChange {
        try authenticateClient(self.expected_client_credential, client_credential);
        if (support(self.native) != .compatible_hook) return error.NativeUnsupported;
        const request_intent = self.intent(request_id, access.demand);
        if (self.request_authority.record(request_intent.key) != null) return error.AttemptBudgetExhausted;
        try validateAccess(access, now);
        _ = try self.request_authority.checkIssue(request_intent);
        const previous = try self.generationHead();
        const account_changed = if (previous) |current| !std.mem.eql(u8, current.account_id, access.account_handle) else true;
        const generation_changed = if (previous) |current| current.grant_generation != access.grant_generation or current.route_generation != access.route_generation else true;
        if (previous) |current| {
            const same_account = !account_changed;
            if (access.route_generation < current.route_generation or (same_account and access.grant_generation < current.grant_generation)) return error.StaleCredentialGeneration;
        }
        if (account_changed and !self.native_context_reconstructable) return error.NativeContextOpaque;
        try self.routes.ensureUnusedCapacity(self.allocator, 1);
        _ = try self.request_authority.issueWithGenerations(request_intent, access.lease_handle, access.account_handle, access.expires_at, access.grant_generation, access.route_generation);
        self.routes.appendAssumeCapacity(metadata(access));
        return .{
            .invalidate_account_connections = account_changed or generation_changed,
            .clear_incremental_references = account_changed,
            .rebuild_from_native_context = account_changed,
        };
    }

    pub fn handoff(self: *Binding, client_credential: []const u8, request_id: []const u8, rejected_lease_handle: []const u8, rejection: Rejection, alternate: ScopedAccess, now: i64) !RouteChange {
        try authenticateClient(self.expected_client_credential, client_credential);
        if (!safePreacceptance(rejection)) return error.UnprovenHandoff;
        if (!self.native_context_reconstructable) return error.NativeContextOpaque;
        try validateAccess(alternate, now);
        const current = try self.routeForAttempt(request_id, rejected_lease_handle);
        if (!sameDemand(current.demand, alternate.demand)) return error.DemandMismatch;
        if (std.mem.eql(u8, current.lease_handle, alternate.lease_handle) or
            std.mem.eql(u8, current.account_handle, alternate.account_handle) or
            alternate.route_generation <= current.route_generation) return error.InvalidAlternate;
        try self.routes.ensureUnusedCapacity(self.allocator, 1);
        const request_intent = self.intent(request_id, current.demand);
        _ = try self.request_authority.reportForOwner(self.application, current.lease_handle, self.native_ref, .{
            .event = .rejected,
            .pre_acceptance = true,
            .response_started = false,
            .status = rejection.status,
        });
        _ = try self.request_authority.issueWithGenerations(request_intent, alternate.lease_handle, alternate.account_handle, alternate.expires_at, alternate.grant_generation, alternate.route_generation);
        self.routes.appendAssumeCapacity(metadata(alternate));
        return .{};
    }

    pub fn accepted(self: *Binding, client_credential: []const u8, request_id: []const u8, lease_handle: []const u8) !void {
        try authenticateClient(self.expected_client_credential, client_credential);
        _ = try self.report(request_id, lease_handle, .{ .event = .accepted });
    }

    pub fn responseStarted(self: *Binding, client_credential: []const u8, request_id: []const u8, lease_handle: []const u8) !void {
        try self.accepted(client_credential, request_id, lease_handle);
    }

    pub fn toolStarted(self: *Binding, client_credential: []const u8, request_id: []const u8, lease_handle: []const u8) !void {
        try self.accepted(client_credential, request_id, lease_handle);
    }

    pub fn complete(self: *Binding, client_credential: []const u8, request_id: []const u8, lease_handle: []const u8) !void {
        try authenticateClient(self.expected_client_credential, client_credential);
        _ = try self.report(request_id, lease_handle, .{ .event = .completed });
    }

    pub fn abandon(self: *Binding, client_credential: []const u8, request_id: []const u8, lease_handle: []const u8) !void {
        try authenticateClient(self.expected_client_credential, client_credential);
        _ = try self.report(request_id, lease_handle, .{ .event = .abandoned });
    }

    pub fn recoverAfterRestart(self: *Binding) void {
        self.request_authority.recoverAfterRestart();
        self.routes.clearRetainingCapacity();
    }

    fn intent(self: *const Binding, request_id: []const u8, demand: Demand) authority.Intent {
        return .{
            .key = .{ .application = self.application, .session_id = self.session_id, .request_id = request_id },
            .binding_id = self.binding_id,
            .demand_fingerprint = demand.fingerprint,
            .native_ref = self.native_ref,
        };
    }

    fn metadata(access: ScopedAccess) RouteMetadata {
        return .{
            .lease_handle = access.lease_handle,
            .account_handle = access.account_handle,
            .grant_generation = access.grant_generation,
            .route_generation = access.route_generation,
            .demand = access.demand,
        };
    }

    fn generationHead(self: *const Binding) !?authority.GenerationHead {
        if (self.request_authority.generationHeadForNativeBinding(self.application, self.binding_id, self.native_ref)) |head| return head;
        if (self.request_authority.hasNativeBindingHistory(self.application, self.binding_id, self.native_ref)) return error.GenerationAuthorityUnavailable;
        return null;
    }

    fn checkAttempt(self: *const Binding, request_id: []const u8, lease_handle: []const u8) !void {
        const key = authority.Key{ .application = self.application, .session_id = self.session_id, .request_id = request_id };
        const record = self.request_authority.record(key) orelse return error.RequestMismatch;
        const belongs = std.mem.eql(u8, record.first.lease_handle, lease_handle) or
            (if (record.alternate) |alternate| std.mem.eql(u8, alternate.lease_handle, lease_handle) else false);
        if (!belongs) return error.AttemptMismatch;
    }

    fn routeForAttempt(self: *const Binding, request_id: []const u8, lease_handle: []const u8) !RouteMetadata {
        try self.checkAttempt(request_id, lease_handle);
        for (self.routes.items) |route| if (std.mem.eql(u8, route.lease_handle, lease_handle)) return route;
        return error.RouteMetadataUnavailable;
    }

    fn report(self: *Binding, request_id: []const u8, lease_handle: []const u8, evidence: authority.Report) !bool {
        try self.checkAttempt(request_id, lease_handle);
        return self.request_authority.reportForOwner(self.application, lease_handle, self.native_ref, evidence);
    }
};

const fixture_native: NativeCapabilities = .{
    .protocol_version = protocol_version,
    .ordinary_launch = true,
    .per_request_auth = true,
    .native_renewal_retired = true,
    .preacceptance_failure = true,
    .accepted_stream_fence = true,
    .tool_execution_fence = true,
    .account_transport_invalidation = true,
    .native_context_reconstruction = true,
};
const fixture_ref: native_owner.NativeRef = .{
    .owner_id = @splat(7),
    .adapter_epoch = 1,
    .endpoint_generation = 1,
    .thread_instance_generation = 1,
    .attachment_generation = 1,
};
const fixture_scopes = [_][]const u8{"model:request"};
const fixture_demand: Demand = .{
    .provider = provider_key,
    .audience = anthropic_audience,
    .purpose = "request",
    .scopes = &fixture_scopes,
    .fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
};
const fixture_rejection: Rejection = .{
    .origin = .provider,
    .acceptance = .not_accepted,
    .status = 429,
    .response_started = false,
    .tool_started = false,
    .before_native_error = true,
};
const lease_a: [64]u8 = @splat('a');
const lease_b: [64]u8 = @splat('b');
const lease_c: [64]u8 = @splat('c');
const lease_d: [64]u8 = @splat('d');

fn fixtureAccess(lease: []const u8, account: []const u8, route: u64) ScopedAccess {
    return .{
        .lease_handle = lease,
        .account_handle = account,
        .grant_generation = 1,
        .route_generation = route,
        .expires_at = 1000,
        .demand = fixture_demand,
        .access_authorization = "synthetic-access-not-a-real-credential",
    };
}

fn fixtureBinding(allocator: std.mem.Allocator) Binding {
    return .{
        .allocator = allocator,
        .application = "claude",
        .session_id = "native-thread",
        .binding_id = "native-binding",
        .native_ref = fixture_ref,
        .native = fixture_native,
        .expected_client_credential = "synthetic-local-client-credential",
        .native_context_reconstructable = true,
        .request_authority = authority.Ledger.init(allocator, 32),
    };
}

fn restoredBinding(allocator: std.mem.Allocator, saved: authority.Snapshot) !Binding {
    var binding = fixtureBinding(allocator);
    errdefer binding.deinit();
    binding.request_authority.deinit();
    binding.request_authority = try authority.Ledger.fromSnapshot(allocator, 32, saved);
    binding.recoverAfterRestart();
    return binding;
}

test "installed mod shape is not a native authorization hook and renewal retirement is mandatory" {
    const installed_mod: NativeCapabilities = .{ .protocol_version = protocol_version, .ordinary_launch = true };
    try std.testing.expectEqual(Support.native_unsupported, support(installed_mod));
    try std.testing.expectEqual(Support.native_unsupported, support(null));
    var without_retirement = fixture_native;
    without_retirement.native_renewal_retired = false;
    try std.testing.expectEqual(Support.native_unsupported, support(without_retirement));
    var binding = fixtureBinding(std.testing.allocator);
    defer binding.deinit();
    binding.native.native_renewal_retired = false;
    try std.testing.expectError(error.NativeUnsupported, binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account", 1), 0));
}

test "local authentication and scoped valid access precede request mutation" {
    var binding = fixtureBinding(std.testing.allocator);
    defer binding.deinit();
    try std.testing.expectError(error.ClientAuthenticationFailed, binding.begin("wrong", "request", fixtureAccess(&lease_a, "account", 1), 0));
    try std.testing.expectEqual(@as(usize, 0), binding.routes.items.len);
    var expired = fixtureAccess(&lease_a, "account", 1);
    expired.expires_at = 0;
    try std.testing.expectError(error.LeaseExpired, binding.begin("synthetic-local-client-credential", "request", expired, 0));
    var malformed = fixtureAccess(&lease_a, "account", 1);
    malformed.access_authorization = "contains\r\nheader-injection";
    try std.testing.expectError(error.InvalidCredential, binding.begin("synthetic-local-client-credential", "request", malformed, 0));
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account", 1), 0);
    try std.testing.expectEqual(@as(usize, 1), binding.routes.items.len);
}

test "one authenticated preacceptance alternate preserves demand and excludes rejected account" {
    var binding = fixtureBinding(std.testing.allocator);
    defer binding.deinit();
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account-a", 1), 0);
    try std.testing.expectError(error.ClientAuthenticationFailed, binding.handoff("wrong", "request", &lease_a, fixture_rejection, fixtureAccess(&lease_b, "account-b", 2), 0));
    try std.testing.expectError(error.InvalidAlternate, binding.handoff("synthetic-local-client-credential", "request", &lease_a, fixture_rejection, fixtureAccess(&lease_b, "account-a", 2), 0));
    var changed_demand = fixtureAccess(&lease_b, "account-b", 2);
    changed_demand.demand.audience = "https://other.invalid";
    try std.testing.expectError(error.DemandMismatch, binding.handoff("synthetic-local-client-credential", "request", &lease_a, fixture_rejection, changed_demand, 0));
    const change = try binding.handoff("synthetic-local-client-credential", "request", &lease_a, fixture_rejection, fixtureAccess(&lease_b, "account-b", 2), 0);
    try std.testing.expect(change.invalidate_account_connections and change.clear_incremental_references and change.rebuild_from_native_context);
    try std.testing.expect(!change.replay_accepted_stream and !change.repeat_tool_execution);
    try std.testing.expectError(error.AttemptBudgetExhausted, binding.handoff("synthetic-local-client-credential", "request", &lease_b, fixture_rejection, fixtureAccess(&lease_c, "account-c", 3), 0));
    try std.testing.expectError(error.AttemptBudgetExhausted, binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_c, "account-c", 3), 0));
}

test "accepted response and tool execution permanently close substitution" {
    for ([_]bool{ false, true }) |tool| {
        var binding = fixtureBinding(std.testing.allocator);
        defer binding.deinit();
        _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account-a", 1), 0);
        if (tool) {
            try binding.toolStarted("synthetic-local-client-credential", "request", &lease_a);
        } else {
            try binding.responseStarted("synthetic-local-client-credential", "request", &lease_a);
        }
        try std.testing.expectError(error.UnsafeReplay, binding.handoff("synthetic-local-client-credential", "request", &lease_a, fixture_rejection, fixtureAccess(&lease_b, "account-b", 2), 0));
        try binding.complete("synthetic-local-client-credential", "request", &lease_a);
        try std.testing.expectError(error.AttemptBudgetExhausted, binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_c, "account-c", 3), 0));
    }
}

test "restart unknown and abandonment never recycle request authority" {
    var binding = fixtureBinding(std.testing.allocator);
    defer binding.deinit();
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account-a", 1), 0);
    binding.recoverAfterRestart();
    try std.testing.expectError(error.RouteMetadataUnavailable, binding.handoff("synthetic-local-client-credential", "request", &lease_a, fixture_rejection, fixtureAccess(&lease_b, "account-b", 2), 0));
    try std.testing.expectError(error.AttemptBudgetExhausted, binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_c, "account-c", 3), 0));
    try binding.abandon("synthetic-local-client-credential", "request", &lease_a);
    try std.testing.expectError(error.AttemptBudgetExhausted, binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_c, "account-c", 3), std.math.maxInt(i64)));
}

test "only provider preacceptance rejection before native presentation is eligible" {
    const mutations = [_]Rejection{
        .{ .origin = .transport, .acceptance = .not_accepted, .status = 429, .response_started = false, .tool_started = false, .before_native_error = true },
        .{ .origin = .provider, .acceptance = .accepted, .status = 429, .response_started = false, .tool_started = false, .before_native_error = true },
        .{ .origin = .provider, .acceptance = .not_accepted, .status = 500, .response_started = false, .tool_started = false, .before_native_error = true },
        .{ .origin = .provider, .acceptance = .not_accepted, .status = 429, .response_started = true, .tool_started = false, .before_native_error = true },
        .{ .origin = .provider, .acceptance = .not_accepted, .status = 429, .response_started = false, .tool_started = true, .before_native_error = true },
        .{ .origin = .provider, .acceptance = .not_accepted, .status = 429, .response_started = false, .tool_started = false, .before_native_error = false },
    };
    for (mutations) |rejection| {
        var binding = fixtureBinding(std.testing.allocator);
        defer binding.deinit();
        _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account-a", 1), 0);
        try std.testing.expectError(error.UnprovenHandoff, binding.handoff("synthetic-local-client-credential", "request", &lease_a, rejection, fixtureAccess(&lease_b, "account-b", 2), 0));
        try std.testing.expect(binding.request_authority.record(binding.intent("request", fixture_demand).key).?.alternate == null);
    }
}

test "opaque native context blocks adoption and cross-account substitution" {
    var initial = fixtureBinding(std.testing.allocator);
    defer initial.deinit();
    initial.native_context_reconstructable = false;
    try std.testing.expectError(error.NativeContextOpaque, initial.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account-a", 1), 0));
    var binding = fixtureBinding(std.testing.allocator);
    defer binding.deinit();
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account-a", 1), 0);
    binding.native_context_reconstructable = false;
    try std.testing.expectError(error.NativeContextOpaque, binding.handoff("synthetic-local-client-credential", "request", &lease_a, fixture_rejection, fixtureAccess(&lease_b, "account-b", 2), 0));
}

test "new requests preserve native context and invalidate changed account transport" {
    var binding = fixtureBinding(std.testing.allocator);
    defer binding.deinit();
    const initial = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account-a", 1), 0);
    try std.testing.expect(initial.invalidate_account_connections and initial.clear_incremental_references and initial.rebuild_from_native_context);
    try binding.responseStarted("synthetic-local-client-credential", "request", &lease_a);
    try binding.complete("synthetic-local-client-credential", "request", &lease_a);
    var renewed = fixtureAccess(&lease_b, "account-a", 2);
    renewed.grant_generation = 2;
    const same_account = try binding.begin("synthetic-local-client-credential", "next", renewed, 0);
    try std.testing.expect(same_account.invalidate_account_connections);
    try std.testing.expect(!same_account.clear_incremental_references and !same_account.rebuild_from_native_context);
    try binding.abandon("synthetic-local-client-credential", "next", &lease_b);
    try std.testing.expectError(error.StaleCredentialGeneration, binding.begin("synthetic-local-client-credential", "stale", fixtureAccess(&lease_c, "account-a", 1), 0));
    const alternate = try binding.begin("synthetic-local-client-credential", "third", fixtureAccess(&lease_d, "account-b", 3), 0);
    try std.testing.expect(alternate.invalidate_account_connections and alternate.clear_incremental_references and alternate.rebuild_from_native_context);
}

test "A B A and terminal authority cannot recycle after snapshot restart" {
    const allocator = std.testing.allocator;
    var binding = fixtureBinding(allocator);
    defer binding.deinit();
    _ = try binding.begin("synthetic-local-client-credential", "A", fixtureAccess(&lease_a, "account-a", 1), 0);
    try binding.responseStarted("synthetic-local-client-credential", "A", &lease_a);
    try binding.complete("synthetic-local-client-credential", "A", &lease_a);
    _ = try binding.begin("synthetic-local-client-credential", "B", fixtureAccess(&lease_b, "account-b", 2), 0);
    try binding.responseStarted("synthetic-local-client-credential", "B", &lease_b);
    try binding.complete("synthetic-local-client-credential", "B", &lease_b);
    try std.testing.expectError(error.AttemptBudgetExhausted, binding.begin("synthetic-local-client-credential", "A", fixtureAccess(&lease_c, "account-c", 3), 0));
    var restored = try restoredBinding(allocator, binding.request_authority.snapshot());
    defer restored.deinit();
    try std.testing.expectError(error.AttemptBudgetExhausted, restored.begin("synthetic-local-client-credential", "A", fixtureAccess(&lease_c, "account-c", 3), 0));
    try std.testing.expectError(error.AttemptBudgetExhausted, restored.begin("synthetic-local-client-credential", "B", fixtureAccess(&lease_c, "account-c", 3), 0));
}

test "expired abandoned request remains fenced after durable restart" {
    const allocator = std.testing.allocator;
    var binding = fixtureBinding(allocator);
    defer binding.deinit();
    var expiring = fixtureAccess(&lease_a, "account-a", 1);
    expiring.expires_at = 1;
    _ = try binding.begin("synthetic-local-client-credential", "request", expiring, 0);
    try binding.abandon("synthetic-local-client-credential", "request", &lease_a);
    var fresh = fixtureAccess(&lease_b, "account-b", 2);
    fresh.expires_at = std.math.maxInt(i64);
    try std.testing.expectError(error.AttemptBudgetExhausted, binding.begin("synthetic-local-client-credential", "request", fresh, 1000));
    var restored = try restoredBinding(allocator, binding.request_authority.snapshot());
    defer restored.deinit();
    try std.testing.expectError(error.AttemptBudgetExhausted, restored.begin("synthetic-local-client-credential", "request", fresh, 1000));
}

test "native owner mismatch cannot consume durable alternate authority" {
    var binding = fixtureBinding(std.testing.allocator);
    defer binding.deinit();
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account-a", 1), 0);
    binding.native_ref.attachment_generation += 1;
    try std.testing.expectError(error.NativeOwnerMismatch, binding.handoff("synthetic-local-client-credential", "request", &lease_a, fixture_rejection, fixtureAccess(&lease_b, "account-b", 2), 0));
    try std.testing.expect(binding.request_authority.record(binding.intent("request", fixture_demand).key).?.alternate == null);
}

test "secret materialization is per attempt and binding retains metadata only" {
    const allocator = std.testing.allocator;
    var binding = fixtureBinding(allocator);
    defer binding.deinit();
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account-a", 1), 0);
    try binding.abandon("synthetic-local-client-credential", "request", &lease_a);
    try std.testing.expectEqual(@as(usize, 1), binding.routes.items.len);
    var materialized = try MaterializedAccess.init(allocator, fixtureAccess(&lease_a, "account-a", 1));
    try std.testing.expectEqualStrings("synthetic-access-not-a-real-credential", materialized.authorization);
    materialized.deinit();
}

test "delayed primary events cannot mutate alternate and exact replays stay idempotent" {
    var binding = fixtureBinding(std.testing.allocator);
    defer binding.deinit();
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess(&lease_a, "account-a", 1), 0);
    _ = try binding.handoff("synthetic-local-client-credential", "request", &lease_a, fixture_rejection, fixtureAccess(&lease_b, "account-b", 2), 0);
    try std.testing.expectError(error.InvalidTransition, binding.accepted("synthetic-local-client-credential", "request", &lease_a));
    try std.testing.expectError(error.InvalidTransition, binding.responseStarted("synthetic-local-client-credential", "request", &lease_a));
    try std.testing.expectError(error.InvalidTransition, binding.toolStarted("synthetic-local-client-credential", "request", &lease_a));
    try std.testing.expectError(error.ReportMismatch, binding.complete("synthetic-local-client-credential", "request", &lease_a));
    try std.testing.expectError(error.ReportMismatch, binding.abandon("synthetic-local-client-credential", "request", &lease_a));
    try std.testing.expectError(error.AttemptBudgetExhausted, binding.handoff("synthetic-local-client-credential", "request", &lease_a, fixture_rejection, fixtureAccess(&lease_c, "account-c", 3), 0));
    try std.testing.expectError(error.AttemptMismatch, binding.responseStarted("synthetic-local-client-credential", "request", &lease_c));
    const record = binding.request_authority.record(binding.intent("request", fixture_demand).key).?;
    try std.testing.expectEqual(authority.Status.issued, record.alternate.?.state);
    try std.testing.expect(record.alternate.?.accepted_report == null and record.alternate.?.terminal_report == null);
    try std.testing.expectEqual(@as(usize, 2), binding.routes.items.len);
    try binding.responseStarted("synthetic-local-client-credential", "request", &lease_b);
    try binding.responseStarted("synthetic-local-client-credential", "request", &lease_b);
    try binding.complete("synthetic-local-client-credential", "request", &lease_b);
    try binding.complete("synthetic-local-client-credential", "request", &lease_b);
    try std.testing.expectError(error.ReportMismatch, binding.abandon("synthetic-local-client-credential", "request", &lease_b));
    try std.testing.expectEqual(authority.Status.completed, record.alternate.?.state);
    try std.testing.expectEqual(authority.Status.rejected, record.first.state);
}

test "snapshot recovery retains generation head for stale and newer new requests" {
    const allocator = std.testing.allocator;
    var binding = fixtureBinding(allocator);
    defer binding.deinit();
    var original = fixtureAccess(&lease_a, "account-a", 2);
    original.grant_generation = 2;
    _ = try binding.begin("synthetic-local-client-credential", "original", original, 0);
    try binding.responseStarted("synthetic-local-client-credential", "original", &lease_a);
    try binding.complete("synthetic-local-client-credential", "original", &lease_a);
    const json = try std.json.Stringify.valueAlloc(allocator, binding.request_authority.snapshot(), .{});
    defer allocator.free(json);
    const parsed = try std.json.parseFromSlice(authority.Snapshot, allocator, json, .{});
    defer parsed.deinit();
    var restored = try restoredBinding(allocator, parsed.value);
    defer restored.deinit();
    var stale = fixtureAccess(&lease_b, "account-a", 1);
    stale.grant_generation = 1;
    try std.testing.expectError(error.StaleCredentialGeneration, restored.begin("synthetic-local-client-credential", "stale", stale, 0));
    var newer = fixtureAccess(&lease_b, "account-a", 3);
    newer.grant_generation = 3;
    _ = try restored.begin("synthetic-local-client-credential", "newer", newer, 0);
    try restored.responseStarted("synthetic-local-client-credential", "newer", &lease_b);
    try restored.complete("synthetic-local-client-credential", "newer", &lease_b);
    var again = try restoredBinding(allocator, restored.request_authority.snapshot());
    defer again.deinit();
    var stale_after_renewal = fixtureAccess(&lease_c, "account-a", 2);
    stale_after_renewal.grant_generation = 2;
    try std.testing.expectError(error.StaleCredentialGeneration, again.begin("synthetic-local-client-credential", "stale-again", stale_after_renewal, 0));
    try std.testing.expectError(error.AttemptBudgetExhausted, again.begin("synthetic-local-client-credential", "original", fixtureAccess(&lease_c, "account-a", 4), 0));
}

test "missing durable generation head fails closed without weakening request fences" {
    const allocator = std.testing.allocator;
    var binding = fixtureBinding(allocator);
    defer binding.deinit();
    _ = try binding.begin("synthetic-local-client-credential", "original", fixtureAccess(&lease_a, "account-a", 1), 0);
    var legacy = binding.request_authority.records.items[0];
    legacy.first.grant_generation = null;
    legacy.first.route_generation = null;
    var restored = try restoredBinding(allocator, .{ .records = &.{legacy} });
    defer restored.deinit();
    try std.testing.expectError(error.GenerationAuthorityUnavailable, restored.begin("synthetic-local-client-credential", "new", fixtureAccess(&lease_b, "account-b", 2), 0));
    try std.testing.expectError(error.AttemptBudgetExhausted, restored.begin("synthetic-local-client-credential", "original", fixtureAccess(&lease_b, "account-b", 2), 0));
}

test "replacement native owner does not inherit another owner generation head" {
    var binding = fixtureBinding(std.testing.allocator);
    defer binding.deinit();
    _ = try binding.begin("synthetic-local-client-credential", "original", fixtureAccess(&lease_a, "account-a", 9), 0);
    binding.native_ref.attachment_generation += 1;
    const change = try binding.begin("synthetic-local-client-credential", "replacement", fixtureAccess(&lease_b, "account-b", 1), 0);
    try std.testing.expect(change.invalidate_account_connections and change.clear_incremental_references and change.rebuild_from_native_context);
}

test "Claude demand matches acquisition provider and exact Anthropic audience" {
    var binding = fixtureBinding(std.testing.allocator);
    defer binding.deinit();
    var wrong_provider = fixtureAccess(&lease_a, "account-a", 1);
    wrong_provider.demand.provider = "anthropic";
    try std.testing.expectError(error.InvalidProvider, binding.begin("synthetic-local-client-credential", "wrong-provider", wrong_provider, 0));
    for ([_][]const u8{
        "http://api.anthropic.com",
        "https://example.com",
        "https://api.anthropic.com/",
        "https://api.anthropic.com/v1/messages",
    }) |audience| {
        var wrong_audience = fixtureAccess(&lease_a, "account-a", 1);
        wrong_audience.demand.audience = audience;
        try std.testing.expectError(error.InvalidAudience, binding.begin("synthetic-local-client-credential", "wrong-audience", wrong_audience, 0));
    }
    try std.testing.expectEqual(@as(usize, 0), binding.routes.items.len);
    _ = try binding.begin("synthetic-local-client-credential", "compatible", fixtureAccess(&lease_a, "account-a", 1), 0);
    const record = binding.request_authority.record(binding.intent("compatible", fixture_demand).key).?;
    try std.testing.expectEqualStrings("claude", record.intent.key.application);
    try std.testing.expectEqualStrings(fixture_demand.fingerprint, record.intent.demand_fingerprint);
    try std.testing.expectEqualStrings(anthropic_audience, binding.routes.items[0].demand.audience);
}
