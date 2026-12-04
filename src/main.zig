const std = @import("std");
const zfuscator = @import("zfuscator");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    const original = "simple text or password";
    var obf = try zfuscator.Obfuscator.init(allocator, "randompassphrase", .{});
    defer obf.deinit();

    const obfuscated = try obf.obfuscate(allocator, io, original);
    defer allocator.free(obfuscated);
    std.debug.print("Obfuscated text: {s}\n", .{obfuscated});

    const unobfuscated = try obf.unobfuscate(allocator, io, obfuscated);
    defer allocator.free(unobfuscated);
    std.debug.print("Unobfuscated text: {s}\n", .{unobfuscated});
}
