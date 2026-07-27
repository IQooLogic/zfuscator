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
const PBKDF2_ITERATIONS: u32 = 1000;

pub const InvalidObfuscatedString = error.InvalidObfuscatedString;
pub const UnsupportedVersion = error.UnsupportedVersion;
pub const InvalidSeparator = error.InvalidSeparator;
pub const InvalidSaltLength = error.InvalidSaltLength;

pub const Obfuscator = struct {
    passphrase: []const u8,
    salt_length: u8 = DEFAULT_SALT_LENGTH,
    separator: []const u8 = DEFAULT_SEPARATOR,

    const Self = @This();

    pub fn init(passphrase: []const u8) Self {
        return .{ .passphrase = passphrase };
    }

    pub fn withSaltLength(self: Self, length: u8) Self {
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
        if (self.salt_length == 0) return error.InvalidSaltLength;
        if (!isValidSeparator(self.separator)) return error.InvalidSeparator;

        const salt = try allocator.alloc(u8, self.salt_length);
        defer allocator.free(salt);
        try randomBytes(salt);

        var key: [Aes256Gcm.key_length]u8 = undefined;
        try pbkdf2(&key, self.passphrase, salt, PBKDF2_ITERATIONS, HmacSha256);

        var nonce: [Aes256Gcm.nonce_length]u8 = undefined;
        try randomBytes(&nonce);

        var tag: [Aes256Gcm.tag_length]u8 = undefined;
        const ct_with_tag = try allocator.alloc(u8, text.len + Aes256Gcm.tag_length);
        defer allocator.free(ct_with_tag);
        Aes256Gcm.encrypt(ct_with_tag[0..text.len], &tag, text, "", nonce, key);
        @memcpy(ct_with_tag[text.len..], &tag);

        const b64_salt = try encodeBase64(allocator, salt);
        defer allocator.free(b64_salt);
        const b64_nonce = try encodeBase64(allocator, &nonce);
        defer allocator.free(b64_nonce);
        const b64_ct = try encodeBase64(allocator, ct_with_tag);
        defer allocator.free(b64_ct);

        return formatObfuscated(allocator, self.separator, b64_salt, b64_nonce, b64_ct);
    }

    pub fn unobfuscate(self: Self, allocator: std.mem.Allocator, obfuscated_text: []const u8) ![]u8 {
        if (!isValidSeparator(self.separator)) return error.InvalidSeparator;
        if (obfuscated_text.len == 0) return InvalidObfuscatedString;

        const parsed = try parseObfuscated(obfuscated_text, self.separator);

        const salt = try decodeBase64(allocator, parsed.salt_b64);
        defer allocator.free(salt);
        const nonce_arr = try decodeBase64(allocator, parsed.nonce_b64);
        defer allocator.free(nonce_arr);
        const ct_with_tag = try decodeBase64(allocator, parsed.ct_b64);
        defer allocator.free(ct_with_tag);

        if (nonce_arr.len != Aes256Gcm.nonce_length) return InvalidObfuscatedString;
        if (ct_with_tag.len < Aes256Gcm.tag_length) return InvalidObfuscatedString;

        var nonce: [Aes256Gcm.nonce_length]u8 = undefined;
        @memcpy(&nonce, nonce_arr);

        var key: [Aes256Gcm.key_length]u8 = undefined;
        try pbkdf2(&key, self.passphrase, salt, PBKDF2_ITERATIONS, HmacSha256);

        const ct_len = ct_with_tag.len - Aes256Gcm.tag_length;
        const ct = ct_with_tag[0..ct_len];
        const tag_slice = ct_with_tag[ct_len..];

        var tag: [Aes256Gcm.tag_length]u8 = undefined;
        @memcpy(&tag, tag_slice);

        const pt = try allocator.alloc(u8, ct_len);
        errdefer allocator.free(pt);

        Aes256Gcm.decrypt(pt, ct, tag, "", nonce, key) catch {
            return InvalidObfuscatedString;
        };

        return pt;
    }
};

fn formatObfuscated(allocator: std.mem.Allocator, sep: []const u8, salt_b64: []const u8, nonce_b64: []const u8, ct_b64: []const u8) ![]u8 {
    return std.fmt.allocPrint(allocator, "{s}{s}{s}{s}{s}{s}{s}{s}", .{
        sep, VERSION,
        sep, salt_b64,
        sep, nonce_b64,
        sep, ct_b64,
    });
}

const ParsedObfuscation = struct {
    salt_b64: []const u8,
    nonce_b64: []const u8,
    ct_b64: []const u8,
};

fn parseObfuscated(input: []const u8, sep: []const u8) !ParsedObfuscation {
    const rest = if (std.mem.indexOf(u8, input, sep)) |idx|
        input[idx + sep.len ..]
    else
        return InvalidObfuscatedString;

    if (std.mem.count(u8, rest, sep) < 3) return InvalidObfuscatedString;

    const version_end = std.mem.indexOf(u8, rest, sep) orelse return InvalidObfuscatedString;
    if (!std.mem.eql(u8, rest[0..version_end], VERSION)) return UnsupportedVersion;

    var pos: usize = version_end + sep.len;
    const salt_end = std.mem.indexOfPos(u8, rest, pos, sep) orelse return InvalidObfuscatedString;
    const salt_b64 = rest[pos..salt_end];

    pos = salt_end + sep.len;
    const nonce_end = std.mem.indexOfPos(u8, rest, pos, sep) orelse return InvalidObfuscatedString;
    const nonce_b64 = rest[pos..nonce_end];

    pos = nonce_end + sep.len;
    if (pos >= rest.len) return InvalidObfuscatedString;
    if (std.mem.indexOfPos(u8, rest, pos, sep) != null) return InvalidObfuscatedString;

    const ct_b64 = rest[pos..];

    return .{
        .salt_b64 = salt_b64,
        .nonce_b64 = nonce_b64,
        .ct_b64 = ct_b64,
    };
}

fn isValidSeparator(sep: []const u8) bool {
    if (sep.len == 0) return false;
    for (sep) |c| {
        switch (c) {
            'A'...'Z', 'a'...'z', '0'...'9', '+', '/', '=' => return false,
            else => {},
        }
    }
    return true;
}

fn randomBytes(buf: []u8) !void {
    if (builtin.os.tag == .windows) {
        @compileError("zfuscator does not support Windows");
    }
    const fd = std.posix.openat(std.posix.AT.FDCWD, "/dev/urandom", .{ .ACCMODE = .RDONLY }, 0) catch return error.EntropyUnavailable;
    defer _ = std.posix.system.close(fd);
    const n = std.posix.read(fd, buf) catch return error.EntropyUnavailable;
    if (n != buf.len) return error.EntropyUnavailable;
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
        return switch (e) {
            error.InvalidCharacter, error.InvalidPadding, error.NoSpaceLeft => InvalidObfuscatedString,
        };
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

    const parsed = try parseObfuscated(obfuscated, DEFAULT_SEPARATOR);
    const salt = try decodeBase64(std.testing.allocator, parsed.salt_b64);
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
    const salt = try encodeBase64(std.testing.allocator, "validsalt");
    defer std.testing.allocator.free(salt);

    const garbage_input = try std.fmt.allocPrint(std.testing.allocator, "invalid base64 iv{s}{s}{s}{s}not-valid-base64{s}{s}", .{
        DEFAULT_SEPARATOR, VERSION, DEFAULT_SEPARATOR, salt, DEFAULT_SEPARATOR, salt,
    });
    defer std.testing.allocator.free(garbage_input);

    const invalidInputs = [_][]const u8{
        "invalid$format$string",
        "$invalid$format",
        "$o1$not$enough$parts",
        "",
        "$o1$not-valid-base64$validiv$validcipher",
        garbage_input,
    };

    for (invalidInputs) |input| {
        const result = obf.unobfuscate(std.testing.allocator, input);
        try std.testing.expectError(error.InvalidObfuscatedString, result);
    }
}

test "corrupted ciphertext" {
    const obf = Obfuscator.init("testPassphrase123");

    const obfuscated = try obf.obfuscate(std.testing.allocator, "test");
    defer std.testing.allocator.free(obfuscated);

    const parsed = try parseObfuscated(obfuscated, DEFAULT_SEPARATOR);
    const corrupt = try std.fmt.allocPrint(std.testing.allocator, "{s}{s}{s}{s}{s}{s}{s}{s}", .{
        DEFAULT_SEPARATOR, VERSION,
        DEFAULT_SEPARATOR, parsed.salt_b64,
        DEFAULT_SEPARATOR, parsed.nonce_b64,
        DEFAULT_SEPARATOR, "corrupted-not-real-ciphertext==",
    });
    defer std.testing.allocator.free(corrupt);

    const result = obf.unobfuscate(std.testing.allocator, corrupt);
    try std.testing.expectError(error.InvalidObfuscatedString, result);
}

test "unsupported version" {
    const obf = Obfuscator.init("testPassphrase123");
    const result = obf.unobfuscate(std.testing.allocator, "$o2$salt$iv$ciphertext");
    try std.testing.expectError(error.UnsupportedVersion, result);
}

test "zero salt length rejected" {
    const obf = Obfuscator.init("test").withSaltLength(0);
    try std.testing.expectError(error.InvalidSaltLength, obf.obfuscate(std.testing.allocator, "test"));
}

test "multiple options" {
    const obf = Obfuscator.init("testPassphrase123").withSaltLength(16);
    const obf2 = obf.withSeparator("#");
    const input = "Test with multiple options";

    const obfuscated = try obf2.obfuscate(std.testing.allocator, input);
    defer std.testing.allocator.free(obfuscated);

    try std.testing.expect(std.mem.indexOf(u8, obfuscated, "#") != null);

    const parsed = try parseObfuscated(obfuscated, "#");
    const salt = try decodeBase64(std.testing.allocator, parsed.salt_b64);
    defer std.testing.allocator.free(salt);
    try std.testing.expectEqual(@as(usize, 16), salt.len);

    const unobfuscated = try obf2.unobfuscate(std.testing.allocator, obfuscated);
    defer std.testing.allocator.free(unobfuscated);
    try std.testing.expectEqualStrings(input, unobfuscated);
}

test "empty passphrase allowed" {
    const obf = Obfuscator.init("");
    const obfuscated = try obf.obfuscate(std.testing.allocator, "test");
    defer std.testing.allocator.free(obfuscated);
    const result = try obf.unobfuscate(std.testing.allocator, obfuscated);
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("test", result);
}

test "invalid separator" {
    const obf = Obfuscator.init("test").withSeparator("");
    try std.testing.expectError(error.InvalidSeparator, obf.obfuscate(std.testing.allocator, "test"));
    try std.testing.expectError(error.InvalidSeparator, obf.unobfuscate(std.testing.allocator, "$o1$salt$nonce$ct"));
}

test "separator collides with base64" {
    const obf = Obfuscator.init("test").withSeparator("+");
    try std.testing.expectError(error.InvalidSeparator, obf.obfuscate(std.testing.allocator, "test"));
}

test "unobfuscate strips leading garbage (Go compat)" {
    const obf = Obfuscator.init("testPassphrase123");
    const obfuscated = try obf.obfuscate(std.testing.allocator, "test");
    defer std.testing.allocator.free(obfuscated);

    const with_garbage = try std.fmt.allocPrint(std.testing.allocator, "garbage_prefiX{s}", .{obfuscated});
    defer std.testing.allocator.free(with_garbage);

    const result = try obf.unobfuscate(std.testing.allocator, with_garbage);
    defer std.testing.allocator.free(result);
    try std.testing.expectEqualStrings("test", result);
    try std.testing.expectError(error.InvalidObfuscatedString, obf.unobfuscate(std.testing.allocator, "no_separator_here"));
}
