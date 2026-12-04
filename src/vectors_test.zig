//! Runs the shared cross-language test vectors (testdata/vectors.json). A port
//! is compatible with the Go reference only when it passes every vector.
//!
//! This file is a test of the module, not part of it: tests.zig at the
//! repository root imports it, so @embedFile can reach testdata/.

const std = @import("std");
const obfuscator = @import("obfuscator.zig");
const kdf = @import("kdf.zig");

const testing = std.testing;
const Obfuscator = obfuscator.Obfuscator;

const vectors_json = @embedFile("../testdata/vectors.json");

const ValidVector = struct {
    name: []const u8,
    version: []const u8,
    secret_kind: []const u8,
    passphrase: []const u8 = "",
    key_hex: []const u8 = "",
    separator: []const u8,
    kdf: []const u8 = "",
    salt_hex: []const u8 = "",
    nonce_hex: []const u8 = "",
    plaintext: []const u8,
    obfuscated: []const u8,
    decrypt_only: bool,
};

const InvalidVector = struct {
    name: []const u8,
    secret_kind: []const u8,
    passphrase: []const u8 = "",
    key_hex: []const u8 = "",
    separator: []const u8,
    input: []const u8,
    @"error": []const u8,
};

const VectorFile = struct {
    valid: []const ValidVector,
    invalid: []const InvalidVector,
};

/// Maps the error categories of the vector file to the errors of this port.
fn categoryError(category: []const u8) ?anyerror {
    const map = [_]struct { []const u8, anyerror }{
        .{ "invalid_string", error.InvalidObfuscatedString },
        .{ "unsupported_version", error.UnsupportedVersion },
        .{ "unsupported_kdf", error.UnsupportedKdf },
        .{ "kdf_params_out_of_range", error.KdfParamsOutOfRange },
        .{ "secret_mismatch", error.SecretMismatch },
        .{ "decrypt_failed", error.DecryptFailed },
    };
    for (map) |entry| {
        if (std.mem.eql(u8, entry[0], category)) return entry[1];
    }
    return null;
}

fn loadVectors() !std.json.Parsed(VectorFile) {
    const parsed = try std.json.parseFromSlice(VectorFile, testing.allocator, vectors_json, .{ .ignore_unknown_fields = true });
    errdefer parsed.deinit();
    if (parsed.value.valid.len == 0 or parsed.value.invalid.len == 0) return error.NoVectors;
    return parsed;
}

fn decodeHex(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, hex.len / 2);
    errdefer allocator.free(out);
    _ = try std.fmt.hexToBytes(out, hex);
    return out;
}

/// Builds the Obfuscator a vector describes. kdf_field is empty for
/// decrypt-only vectors; salt_length is 0 when the vector has no salt.
fn vectorObfuscator(secret_kind: []const u8, passphrase: []const u8, key_hex: []const u8, separator: []const u8, kdf_field: []const u8, salt_length: usize) !Obfuscator {
    const salt_len: u8 = if (salt_length > 0) @intCast(salt_length) else obfuscator.DEFAULT_SALT_LENGTH;

    if (std.mem.eql(u8, secret_kind, "key")) {
        var key: [kdf.KEY_SIZE]u8 = undefined;
        const decoded = try std.fmt.hexToBytes(&key, key_hex);
        if (decoded.len != kdf.KEY_SIZE) return error.BadKeyHex;
        return Obfuscator.initWithKey(testing.allocator, &key, .{ .separator = separator, .salt_length = salt_len });
    }
    if (!std.mem.eql(u8, secret_kind, "passphrase")) return error.UnknownSecretKind;

    var options: obfuscator.Options = .{ .separator = separator, .salt_length = salt_len };
    if (kdf_field.len > 0) {
        options.kdf = switch (try kdf.parse(kdf_field)) {
            .argon2id => |params| .{ .argon2id = params },
            .pbkdf2_sha256 => |params| .{ .pbkdf2_sha256 = params },
            .hkdf_sha256 => return error.HkdfNeedsKey,
        };
    }
    return Obfuscator.init(testing.allocator, passphrase, options);
}

test "cross-language valid vectors" {
    const vectors = try loadVectors();
    defer vectors.deinit();

    for (vectors.value.valid) |v| {
        errdefer std.debug.print("vector: {s}\n", .{v.name});

        var salt: []u8 = &.{};
        defer testing.allocator.free(salt);
        var nonce: [12]u8 = undefined;
        if (!v.decrypt_only) {
            salt = try decodeHex(testing.allocator, v.salt_hex);
            if ((try std.fmt.hexToBytes(&nonce, v.nonce_hex)).len != nonce.len) return error.BadNonceHex;
        }

        var o = try vectorObfuscator(v.secret_kind, v.passphrase, v.key_hex, v.separator, v.kdf, salt.len);
        defer o.deinit();

        if (!v.decrypt_only) {
            const got = try obfuscator.seal(&o, testing.allocator, testing.io, v.plaintext, salt, &nonce);
            defer testing.allocator.free(got);
            try testing.expectEqualStrings(v.obfuscated, got);
        }

        const plaintext = try o.unobfuscate(testing.allocator, testing.io, v.obfuscated);
        defer testing.allocator.free(plaintext);
        try testing.expectEqualStrings(v.plaintext, plaintext);
    }
}

test "cross-language invalid vectors" {
    const vectors = try loadVectors();
    defer vectors.deinit();

    for (vectors.value.invalid) |v| {
        errdefer std.debug.print("vector: {s}\n", .{v.name});
        const want = categoryError(v.@"error") orelse {
            std.debug.print("unknown error category {s}\n", .{v.@"error"});
            return error.UnknownErrorCategory;
        };

        var o = try vectorObfuscator(v.secret_kind, v.passphrase, v.key_hex, v.separator, "", 0);
        defer o.deinit();

        if (o.unobfuscate(testing.allocator, testing.io, v.input)) |plaintext| {
            defer testing.allocator.free(plaintext);
            std.debug.print("expected error {s}, got plaintext\n", .{v.@"error"});
            return error.TestExpectedError;
        } else |err| {
            try testing.expectEqual(want, err);
        }
    }
}
