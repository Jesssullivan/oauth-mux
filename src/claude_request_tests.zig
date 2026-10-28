const std = @import("std");
const claude = @import("integrations/claude.zig");
const request = @import("claude_request.zig");

test "Claude configuration success does not activate native support" {
    const edit = try claude.install(std.testing.allocator, "{}", "http://127.0.0.1:7413", .{
        .authenticated_proxy_available = true,
        .scoped_credentials_available = true,
        .native_renewal_retired = true,
        .safe_preacceptance_handoff = true,
    });
    defer edit.deinit(std.testing.allocator);
    try std.testing.expectEqual(request.Support.native_unsupported, request.support(.{
        .protocol_version = request.protocol_version,
        .ordinary_launch = true,
    }));
}

test {
    _ = claude;
    _ = request;
}
