//! Synthetic-only authenticated Claude Messages loopback. Upstream responses
//! are bounded and buffered so acceptance is durable before downstream bytes.
//! This is not existing-process attachment, client retry deduplication, OAuth
//! subscription support, or live continuity evidence.
const std = @import("std");
const builtin = @import("builtin");
const c = @import("c");
const control = @import("control.zig");
const transport = @import("transport.zig");

const anthropic_audience = "https://api.anthropic.com";

extern "c" fn socketpair(domain: c_int, kind: c_int, protocol: c_int, pair: *[2]c_int) c_int;
extern "c" fn getpeereid(fd: c_int, uid: *c.uid_t, gid: *c.gid_t) c_int;

pub const Limits = struct {
    pub const header_bytes = 16 * 1024;
    pub const body_bytes = 1024 * 1024;
    pub const response_bytes = transport.Limits.response_bytes;
    pub const connections = 8;
    pub const workers = 4;
    pub const request_ms = 120_000;
};

pub const Response = struct {
    status: u16,
    content_type: []const u8,
    body: []u8,

    pub fn deinit(self: *Response, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.body);
        allocator.free(self.body);
        self.* = undefined;
    }
};

pub const Request = struct {
    body: []const u8,
    anthropic_version: []const u8,
    session_id: []const u8,
    request_id: []const u8,
};

pub const Dispatcher = struct {
    context: *anyopaque,
    call: *const fn (*anyopaque, std.mem.Allocator, []const u8, std.Io.Clock.Timestamp) anyerror![]u8,

    fn dispatch(self: Dispatcher, allocator: std.mem.Allocator, payload: []const u8, until: std.Io.Clock.Timestamp) ![]u8 {
        return self.call(self.context, allocator, payload, until);
    }
};

pub const Attempt = struct {
    account_id: []const u8,
    grant_id: []const u8,
    access_token: []const u8,
    body: []const u8,
    anthropic_version: []const u8,
    stream: bool,
};

pub const Upstream = struct {
    context: *anyopaque,
    send: *const fn (*anyopaque, std.mem.Allocator, Attempt, std.Io.Clock.Timestamp) anyerror!Response,
};

pub const Downstream = struct {
    context: *anyopaque,
    write: *const fn (*anyopaque, Response) anyerror!void,
};

fn localResponse(allocator: std.mem.Allocator, status: u16, message: []const u8) !Response {
    return .{
        .status = status,
        .content_type = "application/json",
        .body = try std.fmt.allocPrint(allocator, "{{\"type\":\"error\",\"error\":{{\"type\":\"omux_loopback_error\",\"message\":\"{s}\"}}}}", .{message}),
    };
}

fn writeLocal(downstream: Downstream, allocator: std.mem.Allocator, status: u16, message: []const u8) void {
    var response = localResponse(allocator, status, message) catch return;
    defer response.deinit(allocator);
    downstream.write(downstream.context, response) catch {};
}

const Lease = struct {
    handle: []u8,
    account_id: []u8,
    grant_id: []u8,
    route_generation: i64,
    expires_at: i64,

    fn deinit(self: *Lease, allocator: std.mem.Allocator) void {
        allocator.free(self.handle);
        allocator.free(self.account_id);
        allocator.free(self.grant_id);
        self.* = undefined;
    }
};

const Credential = struct {
    bytes: []u8,

    fn deinit(self: *Credential, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.bytes);
        allocator.free(self.bytes);
        self.* = undefined;
    }
};

const Demand = struct {
    model: []const u8,
    max_tokens: i64,
    stream: bool,
};

fn rejectAccountBoundReferences(value: std.json.Value) !void {
    switch (value) {
        .object => |object| {
            var iterator = object.iterator();
            while (iterator.next()) |entry| {
                const key = entry.key_ptr.*;
                if (std.mem.eql(u8, key, "cache_control") or
                    std.mem.eql(u8, key, "file_id") or
                    std.mem.eql(u8, key, "file_ids") or
                    std.mem.eql(u8, key, "container") or
                    std.mem.eql(u8, key, "container_id") or
                    std.mem.startsWith(u8, key, "prompt_cache")) return error.AccountBoundReference;
                try rejectAccountBoundReferences(entry.value_ptr.*);
            }
        },
        .array => |array| for (array.items) |item| try rejectAccountBoundReferences(item),
        else => {},
    }
}

fn parseDemand(allocator: std.mem.Allocator, body: []const u8) !struct { std.json.Parsed(std.json.Value), Demand } {
    if (body.len == 0 or body.len > Limits.body_bytes) return error.RequestTooLarge;
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, body, .{
        .allocate = .alloc_always,
        .duplicate_field_behavior = .@"error",
    });
    errdefer parsed.deinit();
    if (parsed.value != .object) return error.InvalidRequest;
    try rejectAccountBoundReferences(parsed.value);
    const model_value = parsed.value.object.get("model") orelse return error.InvalidRequest;
    const tokens_value = parsed.value.object.get("max_tokens") orelse return error.InvalidRequest;
    if (model_value != .string or model_value.string.len == 0 or model_value.string.len > 256 or tokens_value != .integer or tokens_value.integer <= 0 or tokens_value.integer > 1_000_000) return error.InvalidRequest;
    for (model_value.string) |byte| if (byte < 0x20 or byte == 0x7f) return error.InvalidRequest;
    var stream = false;
    if (parsed.value.object.get("stream")) |value| {
        if (value != .bool) return error.InvalidRequest;
        stream = value.bool;
    }
    return .{ parsed, .{ .model = model_value.string, .max_tokens = tokens_value.integer, .stream = stream } };
}

fn rpc(dispatcher: Dispatcher, allocator: std.mem.Allocator, method: []const u8, params: anytype, until: std.Io.Clock.Timestamp) ![]u8 {
    const payload = try std.json.Stringify.valueAlloc(allocator, .{ .jsonrpc = "2.0", .id = 1, .method = method, .params = params }, .{});
    defer {
        std.crypto.secureZero(u8, payload);
        allocator.free(payload);
    }
    const reply = try dispatcher.dispatch(allocator, payload, until);
    errdefer {
        std.crypto.secureZero(u8, reply);
        allocator.free(reply);
    }
    if (reply.len > control.max_message) return error.AdapterRefused;
    return reply;
}

fn acquire(dispatcher: Dispatcher, allocator: std.mem.Allocator, capability: []const u8, request: Request, demand: Demand, until: std.Io.Clock.Timestamp) !Lease {
    const reply = try rpc(dispatcher, allocator, "adapter.acquire", .{
        .application = "claude",
        .capability = capability,
        .session_id = request.session_id,
        .request_id = request.request_id,
        .demand = .{
            .provider = "claude",
            .audience = anthropic_audience,
            .purpose = "request",
            .resource = .{ .kind = "model", .target = demand.model, .unit = "tokens" },
            .required = @as(f64, @floatFromInt(demand.max_tokens)),
        },
    }, until);
    defer {
        std.crypto.secureZero(u8, reply);
        allocator.free(reply);
    }
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, reply, .{ .allocate = .alloc_always });
    defer parsed.deinit();
    const result = control.get(parsed.value, "result") orelse return error.AdapterRefused;
    const handle = try control.string(result, "lease_handle");
    const account_id = try control.string(result, "account_id");
    const grant_id = try control.string(result, "grant_id");
    const generation = control.get(result, "route_generation") orelse return error.AdapterRefused;
    const expiry = control.get(result, "expires_at") orelse return error.AdapterRefused;
    if (generation != .integer or expiry != .integer) return error.AdapterRefused;
    const owned_handle = try allocator.dupe(u8, handle);
    errdefer allocator.free(owned_handle);
    const owned_account = try allocator.dupe(u8, account_id);
    errdefer allocator.free(owned_account);
    const owned_grant = try allocator.dupe(u8, grant_id);
    errdefer allocator.free(owned_grant);
    return .{
        .handle = owned_handle,
        .account_id = owned_account,
        .grant_id = owned_grant,
        .route_generation = generation.integer,
        .expires_at = expiry.integer,
    };
}

fn materialize(dispatcher: Dispatcher, allocator: std.mem.Allocator, capability: []const u8, lease: Lease, until: std.Io.Clock.Timestamp) !Credential {
    const reply = try rpc(dispatcher, allocator, "adapter.materialize", .{
        .application = "claude",
        .capability = capability,
        .lease_handle = lease.handle,
    }, until);
    defer {
        std.crypto.secureZero(u8, reply);
        allocator.free(reply);
    }
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, reply, .{ .allocate = .alloc_always });
    defer {
        control.wipeJson(parsed.value);
        parsed.deinit();
    }
    const result = control.get(parsed.value, "result") orelse return error.AdapterRefused;
    if (!std.mem.eql(u8, try control.string(result, "credential_kind"), "api_key")) return error.UnsupportedCredentialKind;
    const token = try control.string(result, "access_token");
    const generation = control.get(result, "route_generation") orelse return error.AdapterRefused;
    const expiry = control.get(result, "expires_at") orelse return error.AdapterRefused;
    if (generation != .integer or expiry != .integer or generation.integer != lease.route_generation or expiry.integer != lease.expires_at) return error.AdapterRefused;
    return .{ .bytes = try allocator.dupe(u8, token) };
}

fn report(dispatcher: Dispatcher, allocator: std.mem.Allocator, capability: []const u8, lease: Lease, event: []const u8, status: u16, until: std.Io.Clock.Timestamp) !void {
    const rejected = std.mem.eql(u8, event, "rejected");
    const reply = try rpc(dispatcher, allocator, "adapter.report", .{
        .application = "claude",
        .capability = capability,
        .lease_handle = lease.handle,
        .event = event,
        .pre_acceptance = rejected,
        .response_started = !rejected and !std.mem.eql(u8, event, "abandoned"),
        .status = status,
    }, until);
    defer {
        std.crypto.secureZero(u8, reply);
        allocator.free(reply);
    }
    var parsed = try std.json.parseFromSlice(std.json.Value, allocator, reply, .{ .allocate = .alloc_always });
    defer parsed.deinit();
    const result = control.get(parsed.value, "result") orelse return error.AdapterRefused;
    if (!try control.boolean(result, "recorded", false)) return error.AdapterRefused;
}

fn abandon(dispatcher: Dispatcher, allocator: std.mem.Allocator, capability: []const u8, lease: Lease, until: std.Io.Clock.Timestamp) void {
    report(dispatcher, allocator, capability, lease, "abandoned", 0, until) catch {};
}

fn retryable(status: u16) bool {
    return status == 401 or status == 403 or status == 429;
}

pub fn execute(
    allocator: std.mem.Allocator,
    dispatcher: Dispatcher,
    upstream: Upstream,
    downstream: Downstream,
    capability: []const u8,
    request: Request,
    until: std.Io.Clock.Timestamp,
) !void {
    if (capability.len != 64 or request.session_id.len != 64 or request.request_id.len != 64 or request.anthropic_version.len == 0 or request.anthropic_version.len > 128) {
        writeLocal(downstream, allocator, 400, "Invalid loopback request authority.");
        return;
    }
    for (request.anthropic_version) |byte| if (!std.ascii.isAlphanumeric(byte) and std.mem.indexOfScalar(u8, ".-_", byte) == null) {
        writeLocal(downstream, allocator, 400, "Invalid Anthropic version header.");
        return;
    };
    const parsed = parseDemand(allocator, request.body) catch {
        writeLocal(downstream, allocator, 400, "Request is invalid or contains account-bound references.");
        return;
    };
    defer {
        control.wipeJson(parsed[0].value);
        parsed[0].deinit();
    }
    const demand = parsed[1];
    var lease = acquire(dispatcher, allocator, capability, request, demand, until) catch {
        writeLocal(downstream, allocator, 503, "No compatible Claude grant is currently available.");
        return;
    };
    defer lease.deinit(allocator);
    var alternate_used = false;
    while (true) {
        var credential = materialize(dispatcher, allocator, capability, lease, until) catch {
            abandon(dispatcher, allocator, capability, lease, until);
            writeLocal(downstream, allocator, 503, "Claude grant materialization failed.");
            return;
        };
        defer credential.deinit(allocator);
        var response = upstream.send(upstream.context, allocator, .{
            .account_id = lease.account_id,
            .grant_id = lease.grant_id,
            .access_token = credential.bytes,
            .body = request.body,
            .anthropic_version = request.anthropic_version,
            .stream = demand.stream,
        }, until) catch {
            abandon(dispatcher, allocator, capability, lease, until);
            writeLocal(downstream, allocator, 502, "Claude upstream outcome is uncertain; request was not retried.");
            return;
        };
        defer response.deinit(allocator);
        if (!alternate_used and retryable(response.status)) {
            report(dispatcher, allocator, capability, lease, "rejected", response.status, until) catch {
                writeLocal(downstream, allocator, 502, "Rejection reporting failed; request was not retried.");
                return;
            };
            var alternate = acquire(dispatcher, allocator, capability, request, demand, until) catch {
                writeLocal(downstream, allocator, 503, "No different Claude account is available.");
                return;
            };
            if (std.mem.eql(u8, alternate.account_id, lease.account_id)) {
                abandon(dispatcher, allocator, capability, alternate, until);
                alternate.deinit(allocator);
                writeLocal(downstream, allocator, 502, "Alternate account fence failed; request was not retried.");
                return;
            }
            lease.deinit(allocator);
            lease = alternate;
            alternate_used = true;
            continue;
        }
        report(dispatcher, allocator, capability, lease, "accepted", 0, until) catch {
            writeLocal(downstream, allocator, 502, "Acceptance reporting failed; upstream response was withheld.");
            return;
        };
        response.content_type = if (demand.stream and response.status >= 200 and response.status < 300) "text/event-stream" else "application/json";
        downstream.write(downstream.context, response) catch {
            abandon(dispatcher, allocator, capability, lease, until);
            return;
        };
        report(dispatcher, allocator, capability, lease, "completed", 0, until) catch {};
        return;
    }
}

const TransportUpstream = struct {
    io: std.Io,
    client: *transport.Client,
    mutex: *std.Io.Mutex,
    fixture_port: u16 = 0,

    fn send(context: *anyopaque, allocator: std.mem.Allocator, attempt: Attempt, until: std.Io.Clock.Timestamp) !Response {
        const self: *TransportUpstream = @ptrCast(@alignCast(context));
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const deadline: transport.AbsoluteDeadline = .{ .io = self.io, .until = until };
        var body: std.ArrayList(u8) = .empty;
        try body.ensureTotalCapacity(allocator, Limits.response_bytes);
        errdefer {
            std.crypto.secureZero(u8, body.items);
            body.deinit(allocator);
        }
        const id = try self.client.startClaude(.{
            .account_id = attempt.account_id,
            .grant_id = attempt.grant_id,
            .access_token = attempt.access_token,
            .anthropic_version = attempt.anthropic_version,
            .body = attempt.body,
            .timeout_ms = try deadline.remaining(),
            .absolute_deadline = deadline,
            .max_response_bytes = Limits.response_bytes,
            .fixture_port = self.fixture_port,
        });
        var completed: ?transport.ClaudeCompletion = null;
        var canceled = false;
        while (completed == null) {
            while (self.client.pollClaudeChunk()) |item| {
                var chunk = item;
                defer chunk.clear();
                if (chunk.id != id) return error.TransportSequence;
                if (chunk.len > Limits.response_bytes - body.items.len) return error.ResponseTooLarge;
                try body.appendSlice(allocator, chunk.slice());
            }
            if (self.client.pollClaude()) |item| {
                if (item.id != id) {
                    var foreign = item;
                    foreign.deinit(allocator);
                    return error.TransportSequence;
                }
                completed = item;
                break;
            }
            if (!canceled and until.durationFromNow(self.io).raw.toMilliseconds() <= 0) {
                try self.client.cancel(id);
                self.client.discardClaudeChunks(id);
                canceled = true;
            }
            try self.io.sleep(.fromMilliseconds(2), .awake);
        }
        while (self.client.pollClaudeChunk()) |item| {
            var chunk = item;
            defer chunk.clear();
            if (chunk.id != id) return error.TransportSequence;
            if (chunk.len > Limits.response_bytes - body.items.len) return error.ResponseTooLarge;
            try body.appendSlice(allocator, chunk.slice());
        }
        var result = completed.?;
        defer result.deinit(allocator);
        return switch (result.result) {
            .failure => error.UpstreamFailed,
            .response => |response| .{
                .status = response.status,
                .content_type = "application/json",
                .body = try body.toOwnedSlice(allocator),
            },
        };
    }
};

fn waitReady(io: std.Io, fd: c_int, events: i16, until: std.Io.Clock.Timestamp) !void {
    var fds = [_]c.struct_pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
    while (true) {
        try io.checkCancel();
        const remaining = until.durationFromNow(io).raw.toMilliseconds();
        if (remaining <= 0) return error.Timeout;
        const rc = c.poll(&fds, 1, @intCast(@min(remaining, 200)));
        if (rc < 0) {
            if (std.c.errno(rc) == .INTR) continue;
            return error.SocketFailed;
        }
        if (rc == 0) continue;
        if (fds[0].revents & events != 0) return;
        if (fds[0].revents & (c.POLLERR | c.POLLHUP | c.POLLNVAL) != 0) return error.ConnectionClosed;
    }
}

fn writeBytes(io: std.Io, fd: c_int, bytes: []const u8, until: std.Io.Clock.Timestamp) !void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        try waitReady(io, fd, c.POLLOUT, until);
        const count = c.send(fd, bytes[offset..].ptr, bytes.len - offset, if (@hasDecl(c, "MSG_NOSIGNAL")) c.MSG_NOSIGNAL else 0);
        if (count < 0) {
            if (std.c.errno(count) == .INTR or std.c.errno(count) == .AGAIN) continue;
            return error.SocketFailed;
        }
        if (count == 0) return error.ConnectionClosed;
        offset += @intCast(count);
    }
}

const SocketDownstream = struct {
    io: std.Io,
    fd: c_int,
    until: std.Io.Clock.Timestamp,

    fn write(context: *anyopaque, response: Response) !void {
        const self: *SocketDownstream = @ptrCast(@alignCast(context));
        var header: [512]u8 = undefined;
        const bytes = try std.fmt.bufPrint(&header, "HTTP/1.1 {d} OMUX\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n", .{ response.status, response.content_type, response.body.len });
        try writeBytes(self.io, self.fd, bytes, self.until);
        try writeBytes(self.io, self.fd, response.body, self.until);
    }
};

fn authenticateClient(expected: []const u8, presented: []const u8) !void {
    if (expected.len != 64 or presented.len != expected.len) return error.ClientAuthenticationFailed;
    var difference: u8 = 0;
    for (expected, presented) |left, right| difference |= left ^ right;
    if (difference != 0) return error.ClientAuthenticationFailed;
}

fn authenticateIngress(expected: []const u8, authorization: ?[]const u8, api_key: ?[]const u8) !void {
    if ((authorization == null) == (api_key == null)) return error.ClientAuthenticationFailed;
    if (authorization) |value| {
        if (!std.mem.startsWith(u8, value, "Bearer ")) return error.ClientAuthenticationFailed;
        return authenticateClient(expected, value["Bearer ".len..]);
    }
    return authenticateClient(expected, api_key.?);
}

fn readRequest(allocator: std.mem.Allocator, io: std.Io, fd: c_int, until: std.Io.Clock.Timestamp, expected_credential: []const u8, session_id: []const u8, request_id: []const u8) !Request {
    var received: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, received.items);
        received.deinit(allocator);
    }
    var buffer: [8192]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var header_end: ?usize = null;
    while (header_end == null) {
        try waitReady(io, fd, c.POLLIN, until);
        const count = c.recv(fd, &buffer, buffer.len, 0);
        if (count < 0) {
            if (std.c.errno(count) == .INTR or std.c.errno(count) == .AGAIN) continue;
            return error.SocketFailed;
        }
        if (count == 0) return error.IncompleteRequest;
        if (received.items.len + @as(usize, @intCast(count)) > Limits.header_bytes + Limits.body_bytes) return error.RequestTooLarge;
        try received.appendSlice(allocator, buffer[0..@intCast(count)]);
        if (std.mem.indexOf(u8, received.items, "\r\n\r\n")) |end| header_end = end + 4;
        if (header_end == null and received.items.len > Limits.header_bytes) return error.HeaderTooLarge;
    }
    const end = header_end.?;
    if (end > Limits.header_bytes) return error.HeaderTooLarge;
    const headers = received.items[0 .. end - 4];
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    const request_line = lines.next() orelse return error.InvalidRequest;
    if (!std.mem.eql(u8, request_line, "POST /v1/messages HTTP/1.1")) return error.InvalidRequest;
    var authorization: ?[]const u8 = null;
    var api_key: ?[]const u8 = null;
    var version: ?[]const u8 = null;
    var content_type: ?[]const u8 = null;
    var length_text: ?[]const u8 = null;
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == ' ' or line[0] == '\t') return error.InvalidRequest;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.InvalidRequest;
        const name = line[0..colon];
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (value.len == 0) return error.InvalidRequest;
        for (value) |byte| if (byte < 0x20 or byte == 0x7f) return error.InvalidRequest;
        if (std.ascii.eqlIgnoreCase(name, "transfer-encoding") or std.ascii.eqlIgnoreCase(name, "expect") or std.ascii.eqlIgnoreCase(name, "upgrade")) return error.InvalidRequest;
        const destination = if (std.ascii.eqlIgnoreCase(name, "authorization"))
            &authorization
        else if (std.ascii.eqlIgnoreCase(name, "x-api-key"))
            &api_key
        else if (std.ascii.eqlIgnoreCase(name, "anthropic-version"))
            &version
        else if (std.ascii.eqlIgnoreCase(name, "content-type"))
            &content_type
        else if (std.ascii.eqlIgnoreCase(name, "content-length"))
            &length_text
        else
            continue;
        if (destination.* != null) return error.InvalidRequest;
        destination.* = value;
    }
    try authenticateIngress(expected_credential, authorization, api_key);
    if (content_type == null or !std.ascii.eqlIgnoreCase(content_type.?, "application/json") or version == null) return error.InvalidRequest;
    const body_length = try std.fmt.parseInt(usize, length_text orelse return error.InvalidRequest, 10);
    if (body_length == 0 or body_length > Limits.body_bytes) return error.RequestTooLarge;
    const request_end = std.math.add(usize, end, body_length) catch return error.RequestTooLarge;
    const owned_version = try allocator.dupe(u8, version.?);
    errdefer allocator.free(owned_version);
    while (received.items.len < request_end) {
        try waitReady(io, fd, c.POLLIN, until);
        const count = c.recv(fd, &buffer, buffer.len, 0);
        if (count < 0) {
            if (std.c.errno(count) == .INTR or std.c.errno(count) == .AGAIN) continue;
            return error.SocketFailed;
        }
        if (count == 0) return error.IncompleteRequest;
        try received.appendSlice(allocator, buffer[0..@intCast(count)]);
        if (received.items.len > request_end) return error.TrailingRequest;
    }
    if (received.items.len != request_end) return error.TrailingRequest;
    while (true) {
        const flags = if (@hasDecl(c, "MSG_DONTWAIT")) c.MSG_DONTWAIT else 0;
        const extra = c.recv(fd, &buffer, 1, flags);
        if (extra > 0) return error.TrailingRequest;
        if (extra == 0) break;
        if (std.c.errno(extra) == .INTR) continue;
        if (std.c.errno(extra) == .AGAIN) break;
        return error.SocketFailed;
    }
    const body = try allocator.dupe(u8, received.items[end..request_end]);
    errdefer {
        std.crypto.secureZero(u8, body);
        allocator.free(body);
    }
    return .{ .body = body, .anthropic_version = owned_version, .session_id = session_id, .request_id = request_id };
}

fn freeRequest(allocator: std.mem.Allocator, request: Request) void {
    std.crypto.secureZero(u8, @constCast(request.body));
    allocator.free(request.body);
    allocator.free(request.anthropic_version);
}

fn verifyPeerUidAs(fd: c_int, expected_uid: c.uid_t) !void {
    switch (builtin.os.tag) {
        .linux => {
            const sol_socket = 1;
            const so_peercred = 17;
            const Credentials = extern struct { pid: c.pid_t, uid: c.uid_t, gid: c.gid_t };
            var peer: Credentials = undefined;
            var len: c.socklen_t = @sizeOf(Credentials);
            if (c.getsockopt(fd, sol_socket, so_peercred, &peer, &len) != 0 or len != @sizeOf(Credentials) or peer.uid != expected_uid) return error.PeerRejected;
        },
        .macos => {
            var peer_uid: c.uid_t = undefined;
            var peer_gid: c.gid_t = undefined;
            if (getpeereid(fd, &peer_uid, &peer_gid) != 0 or peer_uid != expected_uid) return error.PeerRejected;
        },
        else => return error.PeerRejected,
    }
}

fn verifyPeerUid(fd: c_int) !void {
    return verifyPeerUidAs(fd, c.getuid());
}

fn handleConnection(server: *Server, fd: c_int) void {
    defer _ = c.close(fd);
    verifyPeerUid(fd) catch return;
    const until: std.Io.Clock.Timestamp = .fromNow(server.io, .{ .clock = .awake, .raw = .fromMilliseconds(Limits.request_ms) });
    var random: [64]u8 = undefined;
    server.io.randomSecure(&random) catch return;
    defer std.crypto.secureZero(u8, &random);
    const session_id = std.fmt.bytesToHex(random[0..32].*, .lower);
    const request_id = std.fmt.bytesToHex(random[32..64].*, .lower);
    const request = readRequest(server.allocator, server.io, fd, until, &server.capability, &session_id, &request_id) catch |err| {
        const status: u16 = switch (err) {
            error.ClientAuthenticationFailed => 401,
            error.RequestTooLarge, error.HeaderTooLarge => 413,
            else => 400,
        };
        var socket: SocketDownstream = .{ .io = server.io, .fd = fd, .until = until };
        writeLocal(.{ .context = &socket, .write = SocketDownstream.write }, server.allocator, status, "Loopback request was not admitted.");
        return;
    };
    defer freeRequest(server.allocator, request);
    var socket: SocketDownstream = .{ .io = server.io, .fd = fd, .until = until };
    var upstream: TransportUpstream = .{ .io = server.io, .client = server.network, .mutex = &server.network_mutex, .fixture_port = server.fixture_port };
    execute(server.allocator, server.dispatcher, .{ .context = &upstream, .send = TransportUpstream.send }, .{ .context = &socket, .write = SocketDownstream.write }, &server.capability, request, until) catch {
        writeLocal(.{ .context = &socket, .write = SocketDownstream.write }, server.allocator, 500, "Loopback request failed closed.");
    };
}

fn nonblocking(fd: c_int) !void {
    const flags = c.fcntl(fd, c.F_GETFL);
    if (flags < 0 or c.fcntl(fd, c.F_SETFL, flags | c.O_NONBLOCK) != 0) return error.SocketFailed;
    if (c.fcntl(fd, c.F_SETFD, c.FD_CLOEXEC) != 0) return error.SocketFailed;
    if (@hasDecl(c, "SO_NOSIGPIPE")) {
        const enabled: c_int = 1;
        if (c.setsockopt(fd, c.SOL_SOCKET, c.SO_NOSIGPIPE, &enabled, @sizeOf(c_int)) != 0) return error.SocketFailed;
    }
}

fn listenLoopback(port: u16) !c_int {
    const fd = c.socket(c.AF_INET, c.SOCK_STREAM, 0);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = c.close(fd);
    try nonblocking(fd);
    var address = std.mem.zeroes(c.struct_sockaddr_in);
    address.sin_family = c.AF_INET;
    address.sin_addr.s_addr = c.htonl(0x7f000001);
    address.sin_port = c.htons(port);
    if (@hasField(c.struct_sockaddr_in, "sin_len")) address.sin_len = @sizeOf(c.struct_sockaddr_in);
    if (c.bind(fd, @ptrCast(&address), @sizeOf(c.struct_sockaddr_in)) != 0) return error.SocketFailed;
    if (c.listen(fd, Limits.connections) != 0) return error.SocketFailed;
    return fd;
}

pub const Server = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    dispatcher: Dispatcher,
    network: *transport.Client,
    capability: [64]u8,
    listener: c_int,
    fixture_port: u16 = 0,
    network_mutex: std.Io.Mutex = .init,
    mutex: std.Io.Mutex = .init,
    condition: std.Io.Condition = .init,
    jobs: [Limits.connections]c_int = @splat(-1),
    queue_len: usize = 0,
    stopping: bool = false,
    workers: [Limits.workers]?std.Thread = @splat(null),
    accept_thread: ?std.Thread = null,

    pub fn deinit(self: *Server) void {
        self.mutex.lockUncancelable(self.io);
        self.stopping = true;
        self.condition.broadcast(self.io);
        self.mutex.unlock(self.io);
        if (self.accept_thread) |thread| thread.join();
        _ = c.close(self.listener);
        for (&self.workers) |*slot| if (slot.*) |thread| {
            thread.join();
            slot.* = null;
        };
        for (self.jobs[0..self.queue_len]) |fd| _ = c.close(fd);
        self.network.deinit();
        std.crypto.secureZero(u8, &self.capability);
        self.allocator.destroy(self);
    }

    fn worker(self: *Server) void {
        while (true) {
            self.mutex.lockUncancelable(self.io);
            while (self.queue_len == 0 and !self.stopping) self.condition.waitUncancelable(self.io, &self.mutex);
            if (self.stopping) {
                self.mutex.unlock(self.io);
                return;
            }
            const fd = self.jobs[0];
            for (0..self.queue_len - 1) |index| self.jobs[index] = self.jobs[index + 1];
            self.queue_len -= 1;
            self.jobs[self.queue_len] = -1;
            self.mutex.unlock(self.io);
            handleConnection(self, fd);
        }
    }

    fn accept(self: *Server) void {
        while (true) {
            self.mutex.lockUncancelable(self.io);
            const stopping = self.stopping;
            self.mutex.unlock(self.io);
            if (stopping) return;
            var fds = [_]c.struct_pollfd{.{ .fd = self.listener, .events = c.POLLIN, .revents = 0 }};
            const ready = c.poll(&fds, 1, 200);
            if (ready < 0) {
                if (std.c.errno(ready) == .INTR) continue;
                return;
            }
            if (ready == 0 or fds[0].revents & c.POLLIN == 0) continue;
            const fd = c.accept(self.listener, null, null);
            if (fd < 0) continue;
            verifyPeerUid(fd) catch {
                _ = c.close(fd);
                continue;
            };
            nonblocking(fd) catch {
                _ = c.close(fd);
                continue;
            };
            self.mutex.lockUncancelable(self.io);
            if (self.stopping or self.queue_len == Limits.connections) {
                self.mutex.unlock(self.io);
                _ = c.close(fd);
                continue;
            }
            self.jobs[self.queue_len] = fd;
            self.queue_len += 1;
            self.condition.signal(self.io);
            self.mutex.unlock(self.io);
        }
    }
};

pub fn start(io: std.Io, allocator: std.mem.Allocator, dispatcher: Dispatcher, capability: [64]u8, port: u16) !*Server {
    const self = try allocator.create(Server);
    errdefer allocator.destroy(self);
    const listener = try listenLoopback(port);
    errdefer _ = c.close(listener);
    const network = try transport.Client.init(allocator);
    errdefer network.deinit();
    self.* = .{ .allocator = allocator, .io = io, .dispatcher = dispatcher, .network = network, .capability = capability, .listener = listener };
    var started: usize = 0;
    errdefer {
        self.mutex.lockUncancelable(io);
        self.stopping = true;
        self.condition.broadcast(io);
        self.mutex.unlock(io);
        for (self.workers[0..started]) |thread| thread.?.join();
    }
    while (started < Limits.workers) : (started += 1) self.workers[started] = try std.Thread.spawn(.{}, Server.worker, .{self});
    self.accept_thread = try std.Thread.spawn(.{}, Server.accept, .{self});
    return self;
}

test "loopback authentication requires exactly one matching credential carrier" {
    const expected: [64]u8 = @splat('a');
    const wrong: [64]u8 = @splat('b');
    var bearer: [71]u8 = undefined;
    @memcpy(bearer[0..7], "Bearer ");
    @memset(bearer[7..], 'a');
    var wrong_bearer: [71]u8 = undefined;
    @memcpy(wrong_bearer[0..7], "Bearer ");
    @memset(wrong_bearer[7..], 'b');
    try authenticateIngress(&expected, &bearer, null);
    try authenticateIngress(&expected, null, &expected);
    try std.testing.expectError(error.ClientAuthenticationFailed, authenticateIngress(&expected, null, null));
    try std.testing.expectError(error.ClientAuthenticationFailed, authenticateIngress(&expected, &bearer, &expected));
    try std.testing.expectError(error.ClientAuthenticationFailed, authenticateIngress(&expected, &wrong_bearer, null));
    try std.testing.expectError(error.ClientAuthenticationFailed, authenticateIngress(&expected, null, &wrong));
}

test "account-bound prompt cache and file references fail before demand admission" {
    for ([_][]const u8{
        "{\"model\":\"fixture\",\"max_tokens\":1,\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"x\",\"cache_control\":{\"type\":\"ephemeral\"}}]}]}",
        "{\"model\":\"fixture\",\"max_tokens\":1,\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"document\",\"source\":{\"type\":\"file\",\"file_id\":\"synthetic-file\"}}]}]}",
        "{\"model\":\"fixture\",\"max_tokens\":1,\"prompt_cache_key\":\"synthetic-key\"}",
    }) |body| {
        try std.testing.expectError(error.AccountBoundReference, parseDemand(std.testing.allocator, body));
    }
}

const SocketFixture = struct {
    pair: [2]c_int,

    fn init() !SocketFixture {
        var pair: [2]c_int = undefined;
        if (socketpair(c.AF_UNIX, c.SOCK_STREAM, 0, &pair) != 0) return error.SocketFailed;
        errdefer {
            _ = c.close(pair[0]);
            _ = c.close(pair[1]);
        }
        try nonblocking(pair[0]);
        try nonblocking(pair[1]);
        return .{ .pair = pair };
    }

    fn deinit(self: *SocketFixture) void {
        for (self.pair) |fd| {
            if (fd >= 0) _ = c.close(fd);
        }
    }
};

const FragmentWriter = struct {
    fd: c_int,
    fragments: []const []const u8,
    failure: ?anyerror = null,

    fn run(self: *FragmentWriter) void {
        for (self.fragments, 0..) |fragment, index| {
            const until: std.Io.Clock.Timestamp = .fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) });
            writeBytes(std.testing.io, self.fd, fragment, until) catch |err| {
                self.failure = err;
                return;
            };
            if (index + 1 != self.fragments.len) std.testing.io.sleep(.fromMilliseconds(10), .awake) catch |err| {
                self.failure = err;
                return;
            };
        }
    }
};

fn readSocketRequest(fragments: []const []const u8, expected: []const u8, session_id: []const u8, request_id: []const u8) !Request {
    var fixture = try SocketFixture.init();
    defer fixture.deinit();
    var writer: FragmentWriter = .{ .fd = fixture.pair[0], .fragments = fragments };
    const thread = try std.Thread.spawn(.{}, FragmentWriter.run, .{&writer});
    const result = readRequest(std.testing.allocator, std.testing.io, fixture.pair[1], .fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(3) }), expected, session_id, request_id);
    thread.join();
    if (writer.failure) |failure| return failure;
    return result;
}

fn testHeader(allocator: std.mem.Allocator, credential: []const u8, body_length: usize) ![]u8 {
    return std.fmt.allocPrint(allocator, "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {s}\r\nanthropic-version: 2023-06-01\r\nContent-Type: application/json\r\nContent-Length: {d}\r\n\r\n", .{ credential, body_length });
}

test "socket ingress reads fragmented bodies larger than scratch without changing bytes" {
    const allocator = std.testing.allocator;
    const expected: [64]u8 = @splat('a');
    const session: [64]u8 = @splat('b');
    const request_id: [64]u8 = @splat('c');
    const body = try allocator.alloc(u8, 16 * 1024 + 137);
    defer allocator.free(body);
    @memset(body, 'x');
    const header = try testHeader(allocator, &expected, body.len);
    defer allocator.free(header);
    const fragments = [_][]const u8{ header, body[0..1024], body[1024..8192], body[8192..] };
    const request = try readSocketRequest(&fragments, &expected, &session, &request_id);
    defer freeRequest(allocator, request);
    try std.testing.expectEqualSlices(u8, body, request.body);
    try std.testing.expectEqualStrings("2023-06-01", request.anthropic_version);
}

test "socket ingress accepts a coalesced header and complete body" {
    const allocator = std.testing.allocator;
    const expected: [64]u8 = @splat('a');
    const session: [64]u8 = @splat('b');
    const request_id: [64]u8 = @splat('c');
    const body = "{\"model\":\"fixture\"}";
    const header = try testHeader(allocator, &expected, body.len);
    defer allocator.free(header);
    const combined = try std.mem.concat(allocator, u8, &.{ header, body });
    defer allocator.free(combined);
    const fragments = [_][]const u8{combined};
    const request = try readSocketRequest(&fragments, &expected, &session, &request_id);
    defer freeRequest(allocator, request);
    try std.testing.expectEqualStrings(body, request.body);
}

test "socket ingress rejects coalesced pipelined bytes and declared overflow" {
    const allocator = std.testing.allocator;
    const expected: [64]u8 = @splat('a');
    const session: [64]u8 = @splat('b');
    const request_id: [64]u8 = @splat('c');
    const header = try testHeader(allocator, &expected, 2);
    defer allocator.free(header);
    const pipelined = try std.mem.concat(allocator, u8, &.{ header, "{}POST /v1/messages HTTP/1.1\r\n\r\n" });
    defer allocator.free(pipelined);
    const fragments = [_][]const u8{pipelined};
    try std.testing.expectError(error.TrailingRequest, readSocketRequest(&fragments, &expected, &session, &request_id));
    const oversized = try testHeader(allocator, &expected, Limits.body_bytes + 1);
    defer allocator.free(oversized);
    const overflow = [_][]const u8{oversized};
    try std.testing.expectError(error.RequestTooLarge, readSocketRequest(&overflow, &expected, &session, &request_id));
}

const DispatchProbe = struct {
    calls: usize = 0,

    fn dispatch(context: *anyopaque, allocator: std.mem.Allocator, payload: []const u8, until: std.Io.Clock.Timestamp) ![]u8 {
        _ = allocator;
        _ = payload;
        _ = until;
        const self: *DispatchProbe = @ptrCast(@alignCast(context));
        self.calls += 1;
        return error.UnexpectedDispatch;
    }
};

test "loopback kernel peer credentials require the exact local user" {
    var fixture = try SocketFixture.init();
    defer fixture.deinit();
    try verifyPeerUid(fixture.pair[0]);
    try verifyPeerUid(fixture.pair[1]);
    try std.testing.expectError(error.PeerRejected, verifyPeerUidAs(fixture.pair[0], c.getuid() + 1));
    try std.testing.expectError(error.PeerRejected, verifyPeerUidAs(fixture.pair[1], c.getuid() + 1));
}

test "bad socket authentication returns local 401 with zero adapter or upstream dispatch" {
    const allocator = std.testing.allocator;
    var fixture = try SocketFixture.init();
    defer fixture.deinit();
    const expected: [64]u8 = @splat('a');
    const wrong: [64]u8 = @splat('b');
    const header = try testHeader(allocator, &wrong, 2);
    defer allocator.free(header);
    const wire = try std.mem.concat(allocator, u8, &.{ header, "{}" });
    defer allocator.free(wire);
    try writeBytes(std.testing.io, fixture.pair[0], wire, .fromNow(std.testing.io, .{ .clock = .awake, .raw = .fromSeconds(2) }));
    var probe: DispatchProbe = .{};
    var server: Server = .{
        .allocator = allocator,
        .io = std.testing.io,
        .dispatcher = .{ .context = &probe, .call = DispatchProbe.dispatch },
        .network = undefined,
        .capability = expected,
        .listener = fixture.pair[1],
    };
    handleConnection(&server, fixture.pair[1]);
    fixture.pair[1] = -1;
    try std.testing.expectEqual(@as(usize, 0), probe.calls);
    var response: [2048]u8 = undefined;
    const count = c.recv(fixture.pair[0], &response, response.len, 0);
    try std.testing.expect(count > 0);
    try std.testing.expect(std.mem.startsWith(u8, response[0..@intCast(count)], "HTTP/1.1 401 "));
}

test "loopback server shutdown epochs stop accept and worker ownership without requests" {
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{ .concurrent_limit = .limited(8) });
    defer threaded.deinit();
    var probe: DispatchProbe = .{};
    const capability: [64]u8 = @splat('a');
    for (0..2) |_| {
        const server = try start(threaded.io(), std.testing.allocator, .{ .context = &probe, .call = DispatchProbe.dispatch }, capability, 0);
        server.deinit();
    }
    try std.testing.expectEqual(@as(usize, 0), probe.calls);
}
