const std = @import("std");
const builtin = @import("builtin");

const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const pbkdf2 = std.crypto.pwhash.pbkdf2;
const base64_encoder = std.base64.standard.Encoder;
const base64_decoder = std.base64.standard.Decoder;

pub const DEFAULT_SALT_LENGTH: u8 = 8;
pub const DEFAULT_SEPARATOR: []const u8 = "$";
pub const VERSION: []const u8 = "o1";

pub const InvalidObfuscatedString = error.InvalidObfuscatedString;
pub const UnsupportedVersion = error.UnsupportedVersion;

pub const Obfuscator = struct {
    passphrase: []const u8,
    salt_length: u8 = DEFAULT_SALT_LENGTH,
    separator: []const u8 = DEFAULT_SEPARATOR,

    const Self = @This();

    pub fn init(passphrase: []const u8) Self {
        if (passphrase.len == 0) @panic("passphrase must not be empty");
        return .{ .passphrase = passphrase };
    }

    pub fn withSaltLength(self: Self, length: u8) Self {
        if (length == 0) @panic("salt length must not be 0");
        return .{
            .passphrase = self.passphrase,
            .salt_length = length,
            .separator = self.separator,
        };
    }

    pub fn withSeparator(self: Self, separator: []const u8) Self {
        return .{
            .passphrase = self.passphrase,
            .salt_length = self.salt_length,
            .separator = separator,
        };
    }

    pub fn obfuscate(self: Self, allocator: std.mem.Allocator, text: []const u8) ![]u8 {
        const salt = try allocator.alloc(u8, self.salt_length);
        defer allocator.free(salt);
        randomBytes(salt);

        var key: [Aes256Gcm.key_length]u8 = undefined;
        try pbkdf2(&key, self.passphrase, salt, 1000, HmacSha256);

        var nonce: [Aes256Gcm.nonce_length]u8 = undefined;
        randomBytes(&nonce);

        const ct_buf = try allocator.alloc(u8, text.len);
        defer allocator.free(ct_buf);
        var tag: [Aes256Gcm.tag_length]u8 = undefined;
        Aes256Gcm.encrypt(ct_buf, &tag, text, "", nonce, key);

        const ct_with_tag = try allocator.alloc(u8, text.len + Aes256Gcm.tag_length);
        defer allocator.free(ct_with_tag);
        @memcpy(ct_with_tag[0..text.len], ct_buf);
        @memcpy(ct_with_tag[text.len..], &tag);

        const b64_salt = try encodeBase64(allocator, salt);
        defer allocator.free(b64_salt);
        const b64_nonce = try encodeBase64(allocator, &nonce);
        defer allocator.free(b64_nonce);
        const b64_ct = try encodeBase64(allocator, ct_with_tag);
        defer allocator.free(b64_ct);

        return std.fmt.allocPrint(allocator, "{s}{s}{s}{s}{s}{s}{s}{s}", .{
            self.separator, VERSION,
            self.separator, b64_salt,
            self.separator, b64_nonce,
            self.separator, b64_ct,
        });
    }

    pub fn unobfuscate(self: Self, allocator: std.mem.Allocator, obfuscated_text: []const u8) ![]u8 {
        if (obfuscated_text.len == 0) return InvalidObfuscatedString;
        const sep = self.separator;

        var parts = std.mem.splitSequence(u8, obfuscated_text, sep);
        var n_parts: usize = 0;
        while (parts.next()) |_| {
            n_parts += 1;
        }
        if (n_parts != 5) return InvalidObfuscatedString;

        const rest = if (std.mem.startsWith(u8, obfuscated_text, sep))
            obfuscated_text[sep.len..]
        else if (std.mem.indexOf(u8, obfuscated_text, sep)) |idx|
            obfuscated_text[idx + sep.len ..]
        else
            return InvalidObfuscatedString;

        const version_end = std.mem.indexOf(u8, rest, sep) orelse return InvalidObfuscatedString;
        const version = rest[0..version_end];
        if (!std.mem.eql(u8, version, "o1")) return UnsupportedVersion;

        var pos: usize = version_end + sep.len;
        const salt_end = std.mem.indexOfPos(u8, rest, pos, sep) orelse return InvalidObfuscatedString;
        const salt_b64 = rest[pos..salt_end];

        pos = salt_end + sep.len;
        const nonce_end = std.mem.indexOfPos(u8, rest, pos, sep) orelse return InvalidObfuscatedString;
        const nonce_b64 = rest[pos..nonce_end];

        const ct_b64 = rest[nonce_end + sep.len ..];

        const salt = try decodeBase64(allocator, salt_b64);
        defer allocator.free(salt);
        const nonce_arr = try decodeBase64(allocator, nonce_b64);
        defer allocator.free(nonce_arr);
        const ct_with_tag = try decodeBase64(allocator, ct_b64);
        defer allocator.free(ct_with_tag);

        if (nonce_arr.len != Aes256Gcm.nonce_length) return InvalidObfuscatedString;
        if (ct_with_tag.len < Aes256Gcm.tag_length) return InvalidObfuscatedString;

        var nonce: [Aes256Gcm.nonce_length]u8 = undefined;
        @memcpy(&nonce, nonce_arr);

        var key: [Aes256Gcm.key_length]u8 = undefined;
        try pbkdf2(&key, self.passphrase, salt, 1000, HmacSha256);

        const ct_len = ct_with_tag.len - Aes256Gcm.tag_length;
        const ct = ct_with_tag[0..ct_len];
        const tag_slice = ct_with_tag[ct_len..];

        var tag_buf: [Aes256Gcm.tag_length]u8 = undefined;
        @memcpy(&tag_buf, tag_slice);

        const pt = try allocator.alloc(u8, ct_len);
        errdefer allocator.free(pt);

        Aes256Gcm.decrypt(pt, ct, tag_buf, "", nonce, key) catch |e| switch (e) {
            error.AuthenticationFailed => return InvalidObfuscatedString,
        };

        return pt;
    }
};

fn randomBytes(buf: []u8) void {
    switch (builtin.os.tag) {
        .linux => {
            const n = std.os.linux.getrandom(buf.ptr, buf.len, 0);
            if (n != buf.len) @panic("getrandom: short read");
        },
        else => @compileError("unsupported OS: " ++ @tagName(builtin.os.tag)),
    }
}

fn encodeBase64(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    const size = base64_encoder.calcSize(data.len);
    const dest = try allocator.alloc(u8, size);
    _ = base64_encoder.encode(dest, data);
    return dest;
}

fn decodeBase64(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    const size = base64_decoder.calcSizeForSlice(data) catch return InvalidObfuscatedString;
    const dest = try allocator.alloc(u8, size);
    base64_decoder.decode(dest, data) catch |e| {
        allocator.free(dest);
        switch (e) {
            error.InvalidCharacter, error.InvalidPadding, error.NoSpaceLeft => return InvalidObfuscatedString,
        }
    };
    return dest;
}

test "basic obfuscation cycle" {
    const obf = Obfuscator.init("testPassphrase123");
    const original = "Hello, World!";

    const obfuscated = try obf.obfuscate(std.testing.allocator, original);
    defer std.testing.allocator.free(obfuscated);

    try std.testing.expect(!std.mem.eql(u8, obfuscated, original));

    const unobfuscated = try obf.unobfuscate(std.testing.allocator, obfuscated);
    defer std.testing.allocator.free(unobfuscated);

    try std.testing.expectEqualStrings(original, unobfuscated);
}

test "various inputs" {
    const testCases = [_]struct { name: []const u8, input: []const u8 }{
        .{ .name = "empty string", .input = "" },
        .{ .name = "simple text", .input = "Simple text" },
        .{ .name = "special chars", .input = "Special chars: !@#$%^&*()" },
        .{ .name = "unicode", .input = "Unicode: 你好，世界！" },
        .{ .name = "long text", .input = "Very long text that is more than just a few words and contains multiple sentences. " ++
            "It also has some numbers 12345 and special characters !@#$%." },
    };

    const obf = Obfuscator.init("testPassphrase123");

    for (testCases) |tc| {
        const obfuscated = try obf.obfuscate(std.testing.allocator, tc.input);
        defer std.testing.allocator.free(obfuscated);

        const unobfuscated = try obf.unobfuscate(std.testing.allocator, obfuscated);
        defer std.testing.allocator.free(unobfuscated);

        try std.testing.expectEqualStrings(tc.input, unobfuscated);
    }
}

test "randomization" {
    const obf = Obfuscator.init("testPassphrase123");
    const input = "Same input text";

    const first = try obf.obfuscate(std.testing.allocator, input);
    defer std.testing.allocator.free(first);
    const second = try obf.obfuscate(std.testing.allocator, input);
    defer std.testing.allocator.free(second);

    try std.testing.expect(!std.mem.eql(u8, first, second));
}

test "custom salt length" {
    const obf = Obfuscator.init("testPassphrase123").withSaltLength(16);

    const obfuscated = try obf.obfuscate(std.testing.allocator, "Test text");
    defer std.testing.allocator.free(obfuscated);

    const sep = DEFAULT_SEPARATOR;

    const rest = obfuscated[sep.len..];
    var pos: usize = 0;

    const ver_end = std.mem.indexOfPos(u8, rest, pos, sep).?;
    const version = rest[pos..ver_end];
    try std.testing.expectEqualStrings(VERSION, version);

    pos = ver_end + sep.len;
    const salt_end = std.mem.indexOfPos(u8, rest, pos, sep).?;
    const salt_b64 = rest[pos..salt_end];

    const salt = try decodeBase64(std.testing.allocator, salt_b64);
    defer std.testing.allocator.free(salt);
    try std.testing.expectEqual(@as(usize, 16), salt.len);

    const unobfuscated = try obf.unobfuscate(std.testing.allocator, obfuscated);
    defer std.testing.allocator.free(unobfuscated);
    try std.testing.expectEqualStrings("Test text", unobfuscated);
}

test "custom separator" {
    const obf = Obfuscator.init("testPassphrase123").withSeparator("#");
    const input = "Test text";

    const obfuscated = try obf.obfuscate(std.testing.allocator, input);
    defer std.testing.allocator.free(obfuscated);

    try std.testing.expect(std.mem.startsWith(u8, obfuscated, "#"));

    const separator_count = std.mem.count(u8, obfuscated, "#");
    try std.testing.expectEqual(@as(usize, 4), separator_count);

    const unobfuscated = try obf.unobfuscate(std.testing.allocator, obfuscated);
    defer std.testing.allocator.free(unobfuscated);
    try std.testing.expectEqualStrings(input, unobfuscated);
}

test "wrong passphrase" {
    const correct = Obfuscator.init("correctPassphrase");
    const wrong = Obfuscator.init("wrongPassphrase");

    const obfuscated = try correct.obfuscate(std.testing.allocator, "Secret message");
    defer std.testing.allocator.free(obfuscated);

    const result = wrong.unobfuscate(std.testing.allocator, obfuscated);
    try std.testing.expectError(error.InvalidObfuscatedString, result);
}

test "invalid obfuscated text" {
    const obf = Obfuscator.init("testPassphrase123");

    const invalidInputs = [_][]const u8{
        "invalid$format$string",
        "$invalid$format",
        "$o1$not$enough$parts",
        "",
        "$o1$not-valid-base64$validiv$validcipher",
    };

    for (invalidInputs) |input| {
        const result = obf.unobfuscate(std.testing.allocator, input);
        try std.testing.expectError(error.InvalidObfuscatedString, result);
    }
}

test "unsupported version" {
    const obf = Obfuscator.init("testPassphrase123");
    const result = obf.unobfuscate(std.testing.allocator, "$o2$salt$iv$ciphertext");
    try std.testing.expectError(error.UnsupportedVersion, result);
}

test "multiple options" {
    const obf = Obfuscator.init("testPassphrase123").withSaltLength(16).withSeparator("#");
    const input = "Test with multiple options";

    const obfuscated = try obf.obfuscate(std.testing.allocator, input);
    defer std.testing.allocator.free(obfuscated);

    try std.testing.expect(std.mem.indexOf(u8, obfuscated, "#") != null);

    const unobfuscated = try obf.unobfuscate(std.testing.allocator, obfuscated);
    defer std.testing.allocator.free(unobfuscated);
    try std.testing.expectEqualStrings(input, unobfuscated);
}
