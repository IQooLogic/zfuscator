const std = @import("std");
const zfuscator = @import("zfuscator");

pub fn main() !void {
    const allocator = std.heap.smp_allocator;

    const original = "simple text or password";
    const o = zfuscator.Obfuscator.init("randompassphrase")
        .withSaltLength(6)
        .withSeparator(zfuscator.DEFAULT_SEPARATOR);

    const obfuscated = try o.obfuscate(allocator, original);
    defer allocator.free(obfuscated);
    std.debug.print("Obfuscated text: {s}\n", .{obfuscated});

    const unobfuscated = try o.unobfuscate(allocator, obfuscated);
    defer allocator.free(unobfuscated);
    std.debug.print("Unobfuscated text: {s}\n", .{unobfuscated});
}
