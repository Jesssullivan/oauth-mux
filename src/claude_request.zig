//! Synthetic Claude request-boundary contracts. Claude Code 2.1.308 mods expose
//! turn.step, but its public input only rewrites model/effort, not authorization
//! or renewal ownership. No native or live support is implied by these fences.
const std = @import("std");

pub const protocol_version: u32 = 1;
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

fn validateRequestId(value: []const u8) !void {
    if (value.len == 0 or value.len > 64) return error.InvalidRequestId;
    for (value) |byte| if (!std.ascii.isAlphanumeric(byte) and byte != '-' and byte != '_') return error.InvalidRequestId;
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
    fingerprint: []const u8,
};

fn validateDemand(demand: Demand) !void {
    for ([_][]const u8{ demand.provider, demand.audience, demand.purpose }) |value| try validateHandle(value);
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

pub const State = enum { ready, issued, accepted, rejected, completed, abandoned, unknown };

/// One binding owns immutable native history and at most two attempts per request.
/// Strings and credential bytes are borrowed from their authenticated channel owner.
pub const Binding = struct {
    native: NativeCapabilities,
    expected_client_credential: []const u8,
    native_context_reconstructable: bool = false,
    state: State = .ready,
    request_id: ?[]const u8 = null,
    current: ?ScopedAccess = null,
    attempts: u2 = 0,

    pub fn begin(self: *Binding, client_credential: []const u8, request_id: []const u8, access: ScopedAccess, now: i64) !RouteChange {
        try authenticateClient(self.expected_client_credential, client_credential);
        if (support(self.native) != .compatible_hook) return error.NativeUnsupported;
        if (self.state == .unknown) return error.RequestAuthorityUnknown;
        if (self.state == .issued or self.state == .accepted) return error.RequestInProgress;
        try validateRequestId(request_id);
        if (self.request_id) |prior| if (std.mem.eql(u8, prior, request_id)) return error.DuplicateRequest;
        try validateAccess(access, now);
        if (self.current) |current| {
            const same_account = std.mem.eql(u8, current.account_handle, access.account_handle);
            if (access.route_generation < current.route_generation or (same_account and access.grant_generation < current.grant_generation)) return error.StaleCredentialGeneration;
        }
        const account_changed = if (self.current) |current| !std.mem.eql(u8, current.account_handle, access.account_handle) else true;
        const generation_changed = if (self.current) |current| current.grant_generation != access.grant_generation or current.route_generation != access.route_generation else true;
        if (account_changed and !self.native_context_reconstructable) return error.NativeContextOpaque;
        self.state = .issued;
        self.request_id = request_id;
        self.current = access;
        self.attempts = 1;
        return .{
            .invalidate_account_connections = account_changed or generation_changed,
            .clear_incremental_references = account_changed,
            .rebuild_from_native_context = account_changed,
        };
    }

    pub fn handoff(self: *Binding, client_credential: []const u8, request_id: []const u8, rejection: Rejection, alternate: ScopedAccess, now: i64) !RouteChange {
        try authenticateClient(self.expected_client_credential, client_credential);
        try self.checkRequest(request_id);
        if (self.state != .issued or self.attempts != 1) return error.UnsafeReplay;
        if (!safePreacceptance(rejection)) return error.UnprovenHandoff;
        if (!self.native_context_reconstructable) return error.NativeContextOpaque;
        try validateAccess(alternate, now);
        const current = self.current orelse return error.InvalidTransition;
        if (!sameDemand(current.demand, alternate.demand)) return error.DemandMismatch;
        if (std.mem.eql(u8, current.lease_handle, alternate.lease_handle) or
            std.mem.eql(u8, current.account_handle, alternate.account_handle) or
            alternate.route_generation <= current.route_generation) return error.InvalidAlternate;
        self.current = alternate;
        self.attempts = 2;
        return .{};
    }

    pub fn accepted(self: *Binding, client_credential: []const u8, request_id: []const u8) !void {
        try authenticateClient(self.expected_client_credential, client_credential);
        try self.checkRequest(request_id);
        if (self.state != .issued and self.state != .accepted) return error.InvalidTransition;
        self.state = .accepted;
    }

    pub fn responseStarted(self: *Binding, client_credential: []const u8, request_id: []const u8) !void {
        try self.accepted(client_credential, request_id);
    }

    pub fn toolStarted(self: *Binding, client_credential: []const u8, request_id: []const u8) !void {
        try self.accepted(client_credential, request_id);
    }

    pub fn rejectFinally(self: *Binding, client_credential: []const u8, request_id: []const u8) !void {
        try authenticateClient(self.expected_client_credential, client_credential);
        try self.checkRequest(request_id);
        if (self.state != .issued) return error.InvalidTransition;
        self.state = .rejected;
    }

    pub fn complete(self: *Binding, client_credential: []const u8, request_id: []const u8) !void {
        try authenticateClient(self.expected_client_credential, client_credential);
        try self.checkRequest(request_id);
        if (self.state != .accepted) return error.InvalidTransition;
        self.state = .completed;
    }

    pub fn abandon(self: *Binding, client_credential: []const u8, request_id: []const u8) !void {
        try authenticateClient(self.expected_client_credential, client_credential);
        try self.checkRequest(request_id);
        if (self.state != .issued and self.state != .accepted and self.state != .unknown) return error.InvalidTransition;
        self.state = .abandoned;
    }

    pub fn transportUnknown(self: *Binding, client_credential: []const u8, request_id: []const u8) !void {
        try authenticateClient(self.expected_client_credential, client_credential);
        try self.checkRequest(request_id);
        if (self.state != .issued and self.state != .accepted) return error.InvalidTransition;
        self.state = .unknown;
    }

    fn checkRequest(self: *const Binding, request_id: []const u8) !void {
        try validateRequestId(request_id);
        const current = self.request_id orelse return error.RequestMismatch;
        if (!std.mem.eql(u8, current, request_id)) return error.RequestMismatch;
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
const fixture_scopes = [_][]const u8{"model:request"};
const fixture_demand: Demand = .{
    .provider = "anthropic",
    .audience = "https://api.anthropic.com",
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

fn fixtureBinding() Binding {
    return .{
        .native = fixture_native,
        .expected_client_credential = "synthetic-local-client-credential",
        .native_context_reconstructable = true,
    };
}

test "installed mod shape is not a native authorization hook and renewal retirement is mandatory" {
    const installed_mod: NativeCapabilities = .{ .protocol_version = protocol_version, .ordinary_launch = true };
    try std.testing.expectEqual(Support.native_unsupported, support(installed_mod));
    try std.testing.expectEqual(Support.native_unsupported, support(null));
    var without_retirement = fixture_native;
    without_retirement.native_renewal_retired = false;
    try std.testing.expectEqual(Support.native_unsupported, support(without_retirement));
    var binding = fixtureBinding();
    binding.native.native_renewal_retired = false;
    try std.testing.expectError(error.NativeUnsupported, binding.begin("synthetic-local-client-credential", "request", fixtureAccess("lease", "account", 1), 0));
}

test "local authentication and scoped valid access precede request mutation" {
    var binding = fixtureBinding();
    try std.testing.expectError(error.ClientAuthenticationFailed, binding.begin("wrong", "request", fixtureAccess("lease", "account", 1), 0));
    try std.testing.expectEqual(State.ready, binding.state);
    var expired = fixtureAccess("lease", "account", 1);
    expired.expires_at = 0;
    try std.testing.expectError(error.LeaseExpired, binding.begin("synthetic-local-client-credential", "request", expired, 0));
    var malformed = fixtureAccess("lease", "account", 1);
    malformed.access_authorization = "contains\r\nheader-injection";
    try std.testing.expectError(error.InvalidCredential, binding.begin("synthetic-local-client-credential", "request", malformed, 0));
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess("lease", "account", 1), 0);
    try std.testing.expectEqual(State.issued, binding.state);
    try std.testing.expectError(error.RequestInProgress, binding.begin("synthetic-local-client-credential", "next", fixtureAccess("other", "other-account", 2), 0));
}

test "one authenticated preacceptance alternate preserves demand and excludes rejected account" {
    var binding = fixtureBinding();
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess("first", "account-a", 1), 0);
    try std.testing.expectError(error.ClientAuthenticationFailed, binding.handoff("wrong", "request", fixture_rejection, fixtureAccess("second", "account-b", 2), 0));
    try std.testing.expectEqual(@as(u2, 1), binding.attempts);
    try std.testing.expectError(error.InvalidAlternate, binding.handoff("synthetic-local-client-credential", "request", fixture_rejection, fixtureAccess("second", "account-a", 2), 0));
    var changed_demand = fixtureAccess("second", "account-b", 2);
    changed_demand.demand.audience = "https://other.invalid";
    try std.testing.expectError(error.DemandMismatch, binding.handoff("synthetic-local-client-credential", "request", fixture_rejection, changed_demand, 0));
    const change = try binding.handoff("synthetic-local-client-credential", "request", fixture_rejection, fixtureAccess("second", "account-b", 2), 0);
    try std.testing.expect(change.invalidate_account_connections and change.clear_incremental_references and change.rebuild_from_native_context);
    try std.testing.expect(!change.replay_accepted_stream and !change.repeat_tool_execution);
    try std.testing.expectError(error.UnsafeReplay, binding.handoff("synthetic-local-client-credential", "request", fixture_rejection, fixtureAccess("third", "account-c", 3), 0));
}

test "accepted response and tool execution permanently close substitution" {
    for ([_]bool{ false, true }) |tool| {
        var binding = fixtureBinding();
        _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess("first", "account-a", 1), 0);
        if (tool) {
            try binding.toolStarted("synthetic-local-client-credential", "request");
        } else {
            try binding.responseStarted("synthetic-local-client-credential", "request");
        }
        try std.testing.expectError(error.UnsafeReplay, binding.handoff("synthetic-local-client-credential", "request", fixture_rejection, fixtureAccess("second", "account-b", 2), 0));
        try binding.complete("synthetic-local-client-credential", "request");
        try std.testing.expectError(error.DuplicateRequest, binding.begin("synthetic-local-client-credential", "request", fixtureAccess("third", "account-c", 3), 0));
    }
}

test "unknown transport and ambiguous rejection never reopen the fence" {
    var binding = fixtureBinding();
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess("first", "account-a", 1), 0);
    var unknown = fixture_rejection;
    unknown.acceptance = .unknown;
    try std.testing.expectError(error.UnprovenHandoff, binding.handoff("synthetic-local-client-credential", "request", unknown, fixtureAccess("second", "account-b", 2), 0));
    try binding.transportUnknown("synthetic-local-client-credential", "request");
    try std.testing.expectError(error.UnsafeReplay, binding.handoff("synthetic-local-client-credential", "request", fixture_rejection, fixtureAccess("second", "account-b", 2), 0));
    try std.testing.expectError(error.RequestAuthorityUnknown, binding.begin("synthetic-local-client-credential", "next", fixtureAccess("third", "account-c", 3), 0));
    try binding.abandon("synthetic-local-client-credential", "request");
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
        var binding = fixtureBinding();
        _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess("first", "account-a", 1), 0);
        try std.testing.expectError(error.UnprovenHandoff, binding.handoff("synthetic-local-client-credential", "request", rejection, fixtureAccess("second", "account-b", 2), 0));
        try std.testing.expectEqual(@as(u2, 1), binding.attempts);
    }
}

test "opaque native context blocks adoption and cross-account substitution" {
    var initial = fixtureBinding();
    initial.native_context_reconstructable = false;
    try std.testing.expectError(error.NativeContextOpaque, initial.begin("synthetic-local-client-credential", "request", fixtureAccess("first", "account-a", 1), 0));
    var binding = fixtureBinding();
    _ = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess("first", "account-a", 1), 0);
    binding.native_context_reconstructable = false;
    try std.testing.expectError(error.NativeContextOpaque, binding.handoff("synthetic-local-client-credential", "request", fixture_rejection, fixtureAccess("second", "account-b", 2), 0));
    try std.testing.expectEqual(@as(u2, 1), binding.attempts);
}

test "new requests preserve native context and invalidate changed account transport" {
    var binding = fixtureBinding();
    const initial = try binding.begin("synthetic-local-client-credential", "request", fixtureAccess("first", "account-a", 1), 0);
    try std.testing.expect(initial.invalidate_account_connections and initial.clear_incremental_references and initial.rebuild_from_native_context);
    try binding.responseStarted("synthetic-local-client-credential", "request");
    try binding.complete("synthetic-local-client-credential", "request");
    var renewed = fixtureAccess("renewed", "account-a", 2);
    renewed.grant_generation = 2;
    const same_account = try binding.begin("synthetic-local-client-credential", "next", renewed, 0);
    try std.testing.expect(same_account.invalidate_account_connections);
    try std.testing.expect(!same_account.clear_incremental_references and !same_account.rebuild_from_native_context);
    try binding.rejectFinally("synthetic-local-client-credential", "next");
    try std.testing.expectError(error.StaleCredentialGeneration, binding.begin("synthetic-local-client-credential", "stale", fixtureAccess("stale", "account-a", 1), 0));
    const alternate = try binding.begin("synthetic-local-client-credential", "third", fixtureAccess("alternate", "account-b", 3), 0);
    try std.testing.expect(alternate.invalidate_account_connections and alternate.clear_incremental_references and alternate.rebuild_from_native_context);
}
