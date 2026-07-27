const std = @import("std");
const zfuscator = @import("zfuscator");

pub fn main() !void {
    const allocator = std.heap.smp_allocator;

    const original = "simple text or password";
    const obf = zfuscator.Obfuscator.init("randompassphrase")
        .withSaltLength(6)
        .withSeparator(zfuscator.DEFAULT_SEPARATOR);

    const obfuscated = try obf.obfuscate(allocator, original);
    defer allocator.free(obfuscated);
    std.debug.print("Obfuscated text: {s}\n", .{obfuscated});

    const unobfuscated = try obf.unobfuscate(allocator, obfuscated);
    defer allocator.free(unobfuscated);
    std.debug.print("Unobfuscated text: {s}\n", .{unobfuscated});
}
