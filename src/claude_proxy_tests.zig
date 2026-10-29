const std = @import("std");
const proxy = @import("claude_proxy.zig");
const control = @import("control.zig");

const Fixture = struct {
    allocator: std.mem.Allocator,
    statuses: [2]u16 = .{ 200, 200 },
    bodies: [2][]const u8 = .{ "primary", "alternate" },
    upstream_count: usize = 0,
    acquire_count: usize = 0,
    downstream_count: usize = 0,
    downstream_status: u16 = 0,
    downstream_body: []u8 = &.{},
    fail_report: ?[]const u8 = null,
    fail_materialize: bool = false,
    credential_kind: []const u8 = "api_key",
    fail_upstream: bool = false,
    events: [32][]const u8 = undefined,
    event_count: usize = 0,
    accounts: [2][]const u8 = .{ "synthetic-account-a", "synthetic-account-b" },
    seen_bodies: [2][]const u8 = undefined,

    fn deinit(self: *Fixture) void {
        if (self.downstream_body.len != 0) {
            std.crypto.secureZero(u8, self.downstream_body);
            self.allocator.free(self.downstream_body);
        }
    }

    fn event(self: *Fixture, name: []const u8) void {
        self.events[self.event_count] = name;
        self.event_count += 1;
    }

    fn dispatcher(self: *Fixture) proxy.Dispatcher {
        return .{ .context = self, .call = dispatch };
    }

    fn upstream(self: *Fixture) proxy.Upstream {
        return .{ .context = self, .send = send };
    }

    fn downstream(self: *Fixture) proxy.Downstream {
        return .{ .context = self, .write = write };
    }

    fn dispatch(context: *anyopaque, allocator: std.mem.Allocator, payload: []const u8, until: std.Io.Clock.Timestamp) ![]u8 {
        _ = until;
        const self: *Fixture = @ptrCast(@alignCast(context));
        var parsed = try std.json.parseFromSlice(std.json.Value, allocator, payload, .{ .allocate = .alloc_always });
        defer parsed.deinit();
        const method = try control.string(parsed.value, "method");
        const params = control.get(parsed.value, "params").?;
        if (std.mem.eql(u8, method, "adapter.acquire")) {
            self.event("acquire");
            const index = self.acquire_count;
            if (index == 2) return error.FixtureAttemptBudget;
            self.acquire_count += 1;
            const demand = control.get(params, "demand").?;
            try std.testing.expectEqualStrings("claude", try control.string(demand, "provider"));
            try std.testing.expectEqualStrings("https://api.anthropic.com", try control.string(demand, "audience"));
            const resource = control.get(demand, "resource").?;
            try std.testing.expectEqualStrings("fixture-model", try control.string(resource, "target"));
            return std.fmt.allocPrint(allocator, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"lease_handle\":\"synthetic-lease-{d}\",\"account_id\":\"{s}\",\"grant_id\":\"synthetic-grant-{d}\",\"generation\":1,\"route_generation\":{d},\"expires_at\":9999999999}}}}", .{ index, self.accounts[index], index, index + 1 });
        }
        if (std.mem.eql(u8, method, "adapter.materialize")) {
            self.event("materialize");
            if (self.fail_materialize) return allocator.dupe(u8, "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"fixture refusal\"}}");
            const handle = try control.string(params, "lease_handle");
            const index: usize = if (std.mem.eql(u8, handle, "synthetic-lease-0")) 0 else 1;
            return std.fmt.allocPrint(allocator, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"access_token\":\"synthetic-access-{d}\",\"credential_kind\":\"{s}\",\"provider_account_id\":null,\"expires_at\":9999999999,\"route_generation\":{d}}}}}", .{ index, self.credential_kind, index + 1 });
        }
        if (std.mem.eql(u8, method, "adapter.report")) {
            const name = try control.string(params, "event");
            if (std.mem.eql(u8, name, "accepted")) self.event("accepted") else if (std.mem.eql(u8, name, "rejected")) self.event("rejected") else if (std.mem.eql(u8, name, "abandoned")) self.event("abandoned") else if (std.mem.eql(u8, name, "completed")) self.event("completed") else return error.FixtureEvent;
            if (self.fail_report) |failure| if (std.mem.eql(u8, failure, name)) {
                return allocator.dupe(u8, "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"fixture refusal\"}}");
            };
            return allocator.dupe(u8, "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"recorded\":true}}");
        }
        return error.FixtureMethod;
    }

    fn send(context: *anyopaque, allocator: std.mem.Allocator, attempt: proxy.Attempt, until: std.Io.Clock.Timestamp) !proxy.Response {
        _ = until;
        const self: *Fixture = @ptrCast(@alignCast(context));
        self.event("upstream");
        const index = self.upstream_count;
        if (index == 2) return error.FixtureAttemptBudget;
        self.upstream_count += 1;
        self.seen_bodies[index] = attempt.body;
        try std.testing.expectEqualStrings(self.accounts[index], attempt.account_id);
        if (self.fail_upstream) return error.FixtureTransport;
        return .{
            .status = self.statuses[index],
            .content_type = "application/json",
            .body = try allocator.dupe(u8, self.bodies[index]),
        };
    }

    fn write(context: *anyopaque, response: proxy.Response) !void {
        const self: *Fixture = @ptrCast(@alignCast(context));
        self.event("downstream");
        self.downstream_count += 1;
        self.downstream_status = response.status;
        if (self.downstream_body.len != 0) {
            std.crypto.secureZero(u8, self.downstream_body);
            self.allocator.free(self.downstream_body);
        }
        self.downstream_body = try self.allocator.dupe(u8, response.body);
    }

    fn run(self: *Fixture, body: []const u8) !void {
        const capability: [64]u8 = @splat('a');
        const session: [64]u8 = @splat('b');
        const request_id: [64]u8 = @splat('c');
        try proxy.execute(self.allocator, self.dispatcher(), self.upstream(), self.downstream(), &capability, .{
            .body = body,
            .anthropic_version = "2023-06-01",
            .session_id = &session,
            .request_id = &request_id,
        }, .fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(10) }));
    }

    fn expectOrder(self: *const Fixture, expected: []const []const u8) !void {
        try std.testing.expectEqual(expected.len, self.event_count);
        for (expected, self.events[0..self.event_count]) |want, actual| try std.testing.expectEqualStrings(want, actual);
    }
};

const request_body = "{ \"model\" : \"fixture-model\", \"max_tokens\" : 32, \"stream\" : true, \"messages\" : [] }";

test "one explicit rejection permits one different-account alternate with identical body bytes" {
    var fixture: Fixture = .{ .allocator = std.testing.allocator, .statuses = .{ 429, 200 }, .bodies = .{ "rate limited", "event: fixture\n\n" } };
    defer fixture.deinit();
    try fixture.run(request_body);
    try fixture.expectOrder(&.{ "acquire", "materialize", "upstream", "rejected", "acquire", "materialize", "upstream", "accepted", "downstream", "completed" });
    try std.testing.expectEqual(@as(usize, 2), fixture.upstream_count);
    try std.testing.expectEqual(@as(usize, 2), fixture.acquire_count);
    try std.testing.expectEqualStrings(request_body, fixture.seen_bodies[0]);
    try std.testing.expectEqualStrings(request_body, fixture.seen_bodies[1]);
    try std.testing.expectEqual(@as(u16, 200), fixture.downstream_status);
    try std.testing.expectEqualStrings("event: fixture\n\n", fixture.downstream_body);
}

test "accepted report failure withholds upstream bytes and never retries" {
    var fixture: Fixture = .{ .allocator = std.testing.allocator, .fail_report = "accepted" };
    defer fixture.deinit();
    try fixture.run(request_body);
    try fixture.expectOrder(&.{ "acquire", "materialize", "upstream", "accepted", "downstream" });
    try std.testing.expectEqual(@as(usize, 1), fixture.upstream_count);
    try std.testing.expectEqual(@as(usize, 1), fixture.acquire_count);
    try std.testing.expectEqual(@as(u16, 502), fixture.downstream_status);
    try std.testing.expect(std.mem.indexOf(u8, fixture.downstream_body, "withheld") != null);
    try std.testing.expect(!std.mem.eql(u8, fixture.downstream_body, "primary"));
}

test "rejection report failure closes without another acquisition" {
    var fixture: Fixture = .{ .allocator = std.testing.allocator, .statuses = .{ 401, 200 }, .fail_report = "rejected" };
    defer fixture.deinit();
    try fixture.run(request_body);
    try fixture.expectOrder(&.{ "acquire", "materialize", "upstream", "rejected", "downstream" });
    try std.testing.expectEqual(@as(usize, 1), fixture.upstream_count);
    try std.testing.expectEqual(@as(usize, 1), fixture.acquire_count);
    try std.testing.expectEqual(@as(u16, 502), fixture.downstream_status);
}

test "alternate rejection is delivered after acceptance and never opens a third attempt" {
    var fixture: Fixture = .{ .allocator = std.testing.allocator, .statuses = .{ 401, 403 }, .bodies = .{ "first", "second" } };
    defer fixture.deinit();
    try fixture.run(request_body);
    try fixture.expectOrder(&.{ "acquire", "materialize", "upstream", "rejected", "acquire", "materialize", "upstream", "accepted", "downstream", "completed" });
    try std.testing.expectEqual(@as(usize, 2), fixture.upstream_count);
    try std.testing.expectEqual(@as(u16, 403), fixture.downstream_status);
    try std.testing.expectEqualStrings("second", fixture.downstream_body);
}

test "ambiguous transport outcome is abandoned without retry or provider bytes" {
    var fixture: Fixture = .{ .allocator = std.testing.allocator, .fail_upstream = true };
    defer fixture.deinit();
    try fixture.run(request_body);
    try fixture.expectOrder(&.{ "acquire", "materialize", "upstream", "abandoned", "downstream" });
    try std.testing.expectEqual(@as(usize, 1), fixture.upstream_count);
    try std.testing.expectEqual(@as(usize, 1), fixture.acquire_count);
    try std.testing.expectEqual(@as(u16, 502), fixture.downstream_status);
    try std.testing.expect(std.mem.indexOf(u8, fixture.downstream_body, "not retried") != null);
}

test "provider server failure passes through only after accepted report" {
    var fixture: Fixture = .{ .allocator = std.testing.allocator, .statuses = .{ 500, 200 }, .bodies = .{ "provider failure", "unused" } };
    defer fixture.deinit();
    try fixture.run(request_body);
    try fixture.expectOrder(&.{ "acquire", "materialize", "upstream", "accepted", "downstream", "completed" });
    try std.testing.expectEqual(@as(usize, 1), fixture.upstream_count);
    try std.testing.expectEqual(@as(u16, 500), fixture.downstream_status);
    try std.testing.expectEqualStrings("provider failure", fixture.downstream_body);
}

test "materialization refusal performs no upstream call and no account retry" {
    var fixture: Fixture = .{ .allocator = std.testing.allocator, .fail_materialize = true };
    defer fixture.deinit();
    try fixture.run(request_body);
    try fixture.expectOrder(&.{ "acquire", "materialize", "abandoned", "downstream" });
    try std.testing.expectEqual(@as(usize, 0), fixture.upstream_count);
    try std.testing.expectEqual(@as(usize, 1), fixture.acquire_count);
    try std.testing.expectEqual(@as(u16, 503), fixture.downstream_status);
}

test "same-account alternate is abandoned before a second upstream attempt" {
    var fixture: Fixture = .{ .allocator = std.testing.allocator, .statuses = .{ 429, 200 }, .accounts = .{ "synthetic-account-a", "synthetic-account-a" } };
    defer fixture.deinit();
    try fixture.run(request_body);
    try fixture.expectOrder(&.{ "acquire", "materialize", "upstream", "rejected", "acquire", "abandoned", "downstream" });
    try std.testing.expectEqual(@as(usize, 1), fixture.upstream_count);
    try std.testing.expectEqual(@as(usize, 2), fixture.acquire_count);
    try std.testing.expectEqual(@as(u16, 502), fixture.downstream_status);
}

test "OAuth subscription credential kinds fail closed before upstream I/O" {
    var fixture: Fixture = .{ .allocator = std.testing.allocator, .credential_kind = "oauth_access" };
    defer fixture.deinit();
    try fixture.run(request_body);
    try fixture.expectOrder(&.{ "acquire", "materialize", "abandoned", "downstream" });
    try std.testing.expectEqual(@as(usize, 0), fixture.upstream_count);
    try std.testing.expectEqual(@as(usize, 1), fixture.acquire_count);
    try std.testing.expectEqual(@as(u16, 503), fixture.downstream_status);
}
