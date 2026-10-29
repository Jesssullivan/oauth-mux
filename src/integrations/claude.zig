//! Reversible native Claude settings integration, not a process wrapper.
//! Endpoint configuration does not prove live proxy continuity, native support,
//! or transfer of the native credential writer. Those remain independent gates.
const std = @import("std");

pub const Activation = struct {
    authenticated_proxy_available: bool = false,
    scoped_credentials_available: bool = false,
    native_renewal_retired: bool = false,
    safe_preacceptance_handoff: bool = false,
    pub fn ready(self: Activation) bool {
        return self.authenticated_proxy_available and self.scoped_credentials_available and self.native_renewal_retired and self.safe_preacceptance_handoff;
    }
};
pub const Backup = struct {
    prior_endpoint: ?[]u8,
    installed_endpoint: []u8,
    prior_loopback_credential: ?[]u8 = null,
    installed_loopback_credential: ?[]u8 = null,
    env_existed: bool,
    pub fn deinit(self: Backup, allocator: std.mem.Allocator) void {
        if (self.prior_endpoint) |value| allocator.free(value);
        allocator.free(self.installed_endpoint);
        if (self.prior_loopback_credential) |value| {
            std.crypto.secureZero(u8, value);
            allocator.free(value);
        }
        if (self.installed_loopback_credential) |value| {
            std.crypto.secureZero(u8, value);
            allocator.free(value);
        }
    }
};
pub const Edit = struct {
    content: []u8,
    backup: Backup,
    pub fn deinit(self: Edit, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.content);
        allocator.free(self.content);
        self.backup.deinit(allocator);
    }
};

pub fn validateEndpoint(endpoint: []const u8) !void {
    const prefix = "http://127.0.0.1:";
    if (!std.mem.startsWith(u8, endpoint, prefix)) return error.NonLocalEndpoint;
    const suffix = endpoint[prefix.len..];
    const port_text = if (suffix.len > 0 and suffix[suffix.len - 1] == '/') suffix[0 .. suffix.len - 1] else suffix;
    if (port_text.len == 0) return error.InvalidEndpoint;
    const port = std.fmt.parseInt(u16, port_text, 10) catch return error.InvalidEndpoint;
    if (port == 0) return error.InvalidEndpoint;
    for (port_text) |c| if (!std.ascii.isDigit(c)) return error.InvalidEndpoint;
}

fn validateLoopbackCredential(value: []const u8) !void {
    if (value.len != 64) return error.InvalidLoopbackCredential;
    for (value) |byte| if (!std.ascii.isHex(byte)) return error.InvalidLoopbackCredential;
}

fn parseSettings(allocator: std.mem.Allocator, original: []const u8) !std.json.Parsed(std.json.Value) {
    if (original.len > 1024 * 1024) return error.SettingsTooLarge;
    const parsed = try std.json.parseFromSlice(std.json.Value, allocator, if (original.len == 0) "{}" else original, .{ .allocate = .alloc_always });
    errdefer parsed.deinit();
    if (parsed.value != .object) return error.InvalidSettings;
    return parsed;
}

fn priorString(allocator: std.mem.Allocator, env: std.json.ObjectMap, name: []const u8) !?[]u8 {
    const value = env.get(name) orelse return null;
    if (value != .string) return error.InvalidSettings;
    return try allocator.dupe(u8, value.string);
}

fn installFields(allocator: std.mem.Allocator, original: []const u8, endpoint: []const u8, loopback_credential: ?[]const u8, activation: Activation) !Edit {
    if (!activation.ready()) return error.ActivationUnproven;
    try validateEndpoint(endpoint);
    if (loopback_credential) |credential| try validateLoopbackCredential(credential);
    var parsed = try parseSettings(allocator, original);
    defer parsed.deinit();
    const env_existed = parsed.value.object.contains("env");
    if (!env_existed) try parsed.value.object.put(parsed.arena.allocator(), "env", .{ .object = .empty });
    const env = parsed.value.object.getPtr("env").?;
    if (env.* != .object) return error.InvalidSettings;
    const prior = try priorString(allocator, env.object, "ANTHROPIC_BASE_URL");
    errdefer if (prior) |value| allocator.free(value);
    const prior_credential = if (loopback_credential != null) try priorString(allocator, env.object, "ANTHROPIC_AUTH_TOKEN") else null;
    errdefer if (prior_credential) |value| {
        std.crypto.secureZero(u8, value);
        allocator.free(value);
    };
    const installed_endpoint = try allocator.dupe(u8, endpoint);
    errdefer allocator.free(installed_endpoint);
    const installed_credential = if (loopback_credential) |credential| try allocator.dupe(u8, credential) else null;
    errdefer if (installed_credential) |value| {
        std.crypto.secureZero(u8, value);
        allocator.free(value);
    };
    try env.object.put(parsed.arena.allocator(), "ANTHROPIC_BASE_URL", .{ .string = endpoint });
    if (loopback_credential) |credential| try env.object.put(parsed.arena.allocator(), "ANTHROPIC_AUTH_TOKEN", .{ .string = credential });
    return .{
        .content = try std.json.Stringify.valueAlloc(allocator, parsed.value, .{ .whitespace = .indent_2 }),
        .backup = .{ .prior_endpoint = prior, .installed_endpoint = installed_endpoint, .prior_loopback_credential = prior_credential, .installed_loopback_credential = installed_credential, .env_existed = env_existed },
    };
}

/// Writes only native loopback settings. Provider credentials, native history,
/// and HOME are never copied or changed.
pub fn install(allocator: std.mem.Allocator, original: []const u8, endpoint: []const u8, activation: Activation) !Edit {
    return installFields(allocator, original, endpoint, null, activation);
}

pub fn installLoopback(allocator: std.mem.Allocator, original: []const u8, endpoint: []const u8, loopback_credential: []const u8, activation: Activation) !Edit {
    return installFields(allocator, original, endpoint, loopback_credential, activation);
}

fn restoreField(parsed: *std.json.Parsed(std.json.Value), env: *std.json.Value, name: []const u8, prior: ?[]const u8) !void {
    if (prior) |value| {
        try env.object.put(parsed.arena.allocator(), name, .{ .string = value });
    } else {
        _ = env.object.swapRemove(name);
    }
}

pub fn remove(allocator: std.mem.Allocator, current: []const u8, backup: Backup) ![]u8 {
    var parsed = try parseSettings(allocator, current);
    defer parsed.deinit();
    const env = parsed.value.object.getPtr("env") orelse return error.IntegrationModified;
    if (env.* != .object) return error.IntegrationModified;
    const endpoint = env.object.get("ANTHROPIC_BASE_URL") orelse return error.IntegrationModified;
    if (endpoint != .string or !std.mem.eql(u8, endpoint.string, backup.installed_endpoint)) return error.IntegrationModified;
    if (backup.installed_loopback_credential) |installed| {
        const credential = env.object.get("ANTHROPIC_AUTH_TOKEN") orelse return error.IntegrationModified;
        if (credential != .string or credential.string.len != 64 or !std.crypto.timing_safe.eql([64]u8, installed[0..64].*, credential.string[0..64].*)) return error.IntegrationModified;
    }
    try restoreField(&parsed, env, "ANTHROPIC_BASE_URL", backup.prior_endpoint);
    if (backup.installed_loopback_credential != null) try restoreField(&parsed, env, "ANTHROPIC_AUTH_TOKEN", backup.prior_loopback_credential);
    if (!backup.env_existed and env.object.count() == 0) _ = parsed.value.object.swapRemove("env");
    return std.json.Stringify.valueAlloc(allocator, parsed.value, .{ .whitespace = .indent_2 });
}

pub fn removeConfig(allocator: std.mem.Allocator, current: []const u8, installed: []const u8, original: []const u8) ![]u8 {
    var installed_parsed = try parseSettings(allocator, installed);
    defer installed_parsed.deinit();
    var original_parsed = try parseSettings(allocator, original);
    defer original_parsed.deinit();
    const installed_env = installed_parsed.value.object.get("env") orelse return error.InvalidSettings;
    if (installed_env != .object) return error.InvalidSettings;
    const endpoint_value = installed_env.object.get("ANTHROPIC_BASE_URL") orelse return error.InvalidSettings;
    if (endpoint_value != .string) return error.InvalidSettings;
    const endpoint = try allocator.dupe(u8, endpoint_value.string);
    errdefer allocator.free(endpoint);
    const credential = if (installed_env.object.get("ANTHROPIC_AUTH_TOKEN")) |value| blk: {
        if (value != .string) return error.InvalidSettings;
        break :blk try allocator.dupe(u8, value.string);
    } else null;
    errdefer if (credential) |value| allocator.free(value);
    var backup: Backup = .{ .prior_endpoint = null, .installed_endpoint = endpoint, .installed_loopback_credential = credential, .env_existed = original_parsed.value.object.contains("env") };
    defer backup.deinit(allocator);
    if (original_parsed.value.object.get("env")) |original_env| {
        if (original_env != .object) return error.InvalidSettings;
        backup.prior_endpoint = try priorString(allocator, original_env.object, "ANTHROPIC_BASE_URL");
        if (credential != null) backup.prior_loopback_credential = try priorString(allocator, original_env.object, "ANTHROPIC_AUTH_TOKEN");
    }
    return remove(allocator, current, backup);
}

const fixture_activation: Activation = .{ .authenticated_proxy_available = true, .scoped_credentials_available = true, .native_renewal_retired = true, .safe_preacceptance_handoff = true };

test "Claude activation fails closed until proxy and exclusive grant writer are proved" {
    try std.testing.expectError(error.ActivationUnproven, install(std.testing.allocator, "{}", "http://127.0.0.1:7413", .{}));
    try std.testing.expectError(error.NonLocalEndpoint, validateEndpoint("http://provider.example:7413"));
    try std.testing.expectError(error.InvalidEndpoint, validateEndpoint("http://127.0.0.1:7413/anything"));
    try validateEndpoint("http://127.0.0.1:7413/");
}

test "Claude changes endpoint while preserving native settings and credentials" {
    const allocator = std.testing.allocator;
    const original = "{\"theme\":\"dark\",\"env\":{\"ANTHROPIC_BASE_URL\":\"https://old.example\",\"KEEP\":\"yes\"}}";
    const edit = try install(allocator, original, "http://127.0.0.1:7413", fixture_activation);
    defer edit.deinit(allocator);
    const restored = try remove(allocator, edit.content, edit.backup);
    defer allocator.free(restored);
    const parsed = try parseSettings(allocator, restored);
    defer parsed.deinit();
    try std.testing.expectEqualStrings("dark", parsed.value.object.get("theme").?.string);
    const env = parsed.value.object.get("env").?.object;
    try std.testing.expectEqualStrings("https://old.example", env.get("ANTHROPIC_BASE_URL").?.string);
    try std.testing.expectEqualStrings("yes", env.get("KEEP").?.string);
    try std.testing.expect(!env.contains("ANTHROPIC_AUTH_TOKEN"));
    try std.testing.expectError(error.IntegrationModified, remove(allocator, "{\"env\":{\"ANTHROPIC_BASE_URL\":\"http://127.0.0.1:9000\"}}", edit.backup));
}

test "Claude uninstall removes only the installed field and keeps later user changes" {
    const allocator = std.testing.allocator;
    const edit = try install(allocator, "{}", "http://127.0.0.1:7413", fixture_activation);
    defer edit.deinit(allocator);
    const current = "{\"theme\":\"light\",\"env\":{\"ANTHROPIC_BASE_URL\":\"http://127.0.0.1:7413\",\"USER_ADDED\":\"kept\"}}";
    const removed = try remove(allocator, current, edit.backup);
    defer allocator.free(removed);
    const parsed = try parseSettings(allocator, removed);
    defer parsed.deinit();
    try std.testing.expect(!parsed.value.object.get("env").?.object.contains("ANTHROPIC_BASE_URL"));
    try std.testing.expectEqualStrings("kept", parsed.value.object.get("env").?.object.get("USER_ADDED").?.string);
}

test "Claude loopback credential is separate from provider credentials and reversible" {
    const allocator = std.testing.allocator;
    const prior: [64]u8 = @splat('a');
    const installed: [64]u8 = @splat('b');
    const original = try std.fmt.allocPrint(allocator, "{{\"env\":{{\"ANTHROPIC_BASE_URL\":\"https://old.example\",\"ANTHROPIC_AUTH_TOKEN\":\"{s}\",\"KEEP\":\"yes\"}}}}", .{prior});
    defer allocator.free(original);
    const edit = try installLoopback(allocator, original, "http://127.0.0.1:7413", &installed, fixture_activation);
    defer edit.deinit(allocator);
    var parsed = try parseSettings(allocator, edit.content);
    defer parsed.deinit();
    const env = parsed.value.object.get("env").?.object;
    try std.testing.expectEqualStrings(&installed, env.get("ANTHROPIC_AUTH_TOKEN").?.string);
    try std.testing.expectEqualStrings("yes", env.get("KEEP").?.string);
    const restored = try removeConfig(allocator, edit.content, edit.content, original);
    defer {
        std.crypto.secureZero(u8, restored);
        allocator.free(restored);
    }
    var restored_parsed = try parseSettings(allocator, restored);
    defer restored_parsed.deinit();
    const restored_env = restored_parsed.value.object.get("env").?.object;
    try std.testing.expectEqualStrings(&prior, restored_env.get("ANTHROPIC_AUTH_TOKEN").?.string);
    try std.testing.expectEqualStrings("https://old.example", restored_env.get("ANTHROPIC_BASE_URL").?.string);
}
