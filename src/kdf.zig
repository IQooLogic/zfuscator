//! The KDF field of format o2: its grammar, its bounds, and key derivation.
//!
//! Spec: docs/specs/20261204_obfuscated-string-format.md in the Go reference
//! github.com/IQooLogic/obfuscator/v2.

const std = @import("std");

const argon2 = std.crypto.pwhash.argon2;
const pbkdf2 = std.crypto.pwhash.pbkdf2;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

/// Size of the AES-256 key that every KDF produces, and of a raw key.
pub const KEY_SIZE = 32;

/// Argon2id defaults follow RFC 9106 (second recommended option).
pub const DEFAULT_ARGON2ID_MEMORY_KIB: u32 = 64 * 1024;
pub const DEFAULT_ARGON2ID_PASSES: u32 = 3;
pub const DEFAULT_ARGON2ID_THREADS: u8 = 4;

/// Follows the OWASP recommendation for PBKDF2-HMAC-SHA256.
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;

// Bounds apply to new strings and to strings that are read. The upper bounds
// stop crafted input from forcing huge memory or CPU use.
pub const MIN_ARGON2ID_MEMORY_KIB: u32 = 19 * 1024;
pub const MAX_ARGON2ID_MEMORY_KIB: u32 = 1024 * 1024;
pub const MIN_ARGON2ID_PASSES: u32 = 1;
pub const MAX_ARGON2ID_PASSES: u32 = 16;
pub const MIN_ARGON2ID_THREADS: u8 = 1;
pub const MAX_ARGON2ID_THREADS: u8 = 16;
pub const MIN_PBKDF2_ITERATIONS: u32 = 600_000;
pub const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;

const ID_ARGON2ID = "argon2id";
const ID_PBKDF2_SHA256 = "pbkdf2-sha256";
const ID_HKDF_SHA256 = "hkdf-sha256";

/// Fixed HKDF label. It MUST NOT change: it is part of the format.
const HKDF_INFO = "github.com/IQooLogic/obfuscator o2 hkdf-sha256";

/// Longest canonical KDF field: "argon2id,m=4294967295,t=4294967295,p=255" is 40 bytes.
pub const MAX_FIELD_LENGTH = 48;

pub const Argon2idParams = struct {
    memory_kib: u32 = DEFAULT_ARGON2ID_MEMORY_KIB,
    passes: u32 = DEFAULT_ARGON2ID_PASSES,
    threads: u8 = DEFAULT_ARGON2ID_THREADS,
};

pub const Pbkdf2Params = struct {
    iterations: u32 = DEFAULT_PBKDF2_ITERATIONS,
};

/// A KDF that takes a passphrase. Key mode always uses HKDF-SHA256, so it has no KDF option.
pub const PassphraseKdf = union(enum) {
    argon2id: Argon2idParams,
    pbkdf2_sha256: Pbkdf2Params,

    pub const default: PassphraseKdf = .{ .argon2id = .{} };

    pub fn toKdf(self: PassphraseKdf) Kdf {
        return switch (self) {
            .argon2id => |params| .{ .argon2id = params },
            .pbkdf2_sha256 => |params| .{ .pbkdf2_sha256 = params },
        };
    }
};

/// The secret that a KDF takes: a passphrase, or a raw key of KEY_SIZE bytes.
pub const Secret = union(enum) {
    passphrase: []const u8,
    key: *const [KEY_SIZE]u8,
};

/// One KDF and its cost parameters, as named by an o2 KDF field.
pub const Kdf = union(enum) {
    argon2id: Argon2idParams,
    pbkdf2_sha256: Pbkdf2Params,
    hkdf_sha256,

    /// Reports whether the KDF takes a passphrase (true) or a raw key (false).
    pub fn needsPassphrase(self: Kdf) bool {
        return self != .hkdf_sha256;
    }

    pub fn eql(a: Kdf, b: Kdf) bool {
        return switch (a) {
            .argon2id => |pa| switch (b) {
                .argon2id => |pb| pa.memory_kib == pb.memory_kib and pa.passes == pb.passes and pa.threads == pb.threads,
                else => false,
            },
            .pbkdf2_sha256 => |pa| switch (b) {
                .pbkdf2_sha256 => |pb| pa.iterations == pb.iterations,
                else => false,
            },
            .hkdf_sha256 => b == .hkdf_sha256,
        };
    }

    /// Writes the canonical KDF field, for example "argon2id,m=65536,t=3,p=4", into buf.
    pub fn encode(self: Kdf, buf: *[MAX_FIELD_LENGTH]u8) []const u8 {
        // MAX_FIELD_LENGTH holds the longest field that the parameter types allow.
        return switch (self) {
            .argon2id => |p| std.fmt.bufPrint(buf, ID_ARGON2ID ++ ",m={d},t={d},p={d}", .{
                p.memory_kib, p.passes, p.threads,
            }) catch unreachable,
            .pbkdf2_sha256 => |p| std.fmt.bufPrint(buf, ID_PBKDF2_SHA256 ++ ",i={d}", .{p.iterations}) catch unreachable,
            .hkdf_sha256 => ID_HKDF_SHA256,
        };
    }

    pub fn validate(self: Kdf) error{KdfParamsOutOfRange}!void {
        switch (self) {
            .argon2id => |p| {
                if (p.memory_kib < MIN_ARGON2ID_MEMORY_KIB or p.memory_kib > MAX_ARGON2ID_MEMORY_KIB) return error.KdfParamsOutOfRange;
                if (p.passes < MIN_ARGON2ID_PASSES or p.passes > MAX_ARGON2ID_PASSES) return error.KdfParamsOutOfRange;
                if (p.threads < MIN_ARGON2ID_THREADS or p.threads > MAX_ARGON2ID_THREADS) return error.KdfParamsOutOfRange;
            },
            .pbkdf2_sha256 => |p| {
                if (p.iterations < MIN_PBKDF2_ITERATIONS or p.iterations > MAX_PBKDF2_ITERATIONS) return error.KdfParamsOutOfRange;
            },
            .hkdf_sha256 => {},
        }
    }

    /// Derives the AES-256 key for one string. Fails with error.SecretMismatch
    /// when the KDF needs the other secret kind; this check comes before any KDF work.
    pub fn deriveKey(
        self: Kdf,
        allocator: std.mem.Allocator,
        io: std.Io,
        secret: Secret,
        salt: []const u8,
        out: *[KEY_SIZE]u8,
    ) !void {
        if (self.needsPassphrase() != (secret == .passphrase)) return error.SecretMismatch;

        switch (self) {
            .argon2id => |p| try argon2.kdf(allocator, out, secret.passphrase, salt, .{
                .t = p.passes,
                .m = p.memory_kib,
                .p = p.threads,
            }, .argon2id, io),
            .pbkdf2_sha256 => |p| try pbkdf2(out, secret.passphrase, salt, p.iterations, HmacSha256),
            .hkdf_sha256 => {
                var prk = HkdfSha256.extract(salt, secret.key);
                defer std.crypto.secureZero(u8, &prk);
                HkdfSha256.expand(out, HKDF_INFO, prk);
            },
        }
    }
};

pub const ParseError = error{ UnsupportedKdf, InvalidObfuscatedString, KdfParamsOutOfRange };

/// Parses and validates a KDF field read from untrusted input. Only the
/// canonical form that encode produces is accepted.
///
/// The checks run in the same order as the Go reference, so each input gets
/// the same error category: shape, then bounds, then canonical form.
pub fn parse(field: []const u8) ParseError!Kdf {
    var parts = std.mem.splitScalar(u8, field, ',');
    const id = parts.first();

    const kdf: Kdf = if (std.mem.eql(u8, id, ID_ARGON2ID)) blk: {
        const memory = try parseParam(u32, parts.next(), "m");
        const passes = try parseParam(u32, parts.next(), "t");
        const threads = try parseParam(u8, parts.next(), "p");
        if (parts.next() != null) return error.InvalidObfuscatedString;
        break :blk .{ .argon2id = .{ .memory_kib = memory, .passes = passes, .threads = threads } };
    } else if (std.mem.eql(u8, id, ID_PBKDF2_SHA256)) blk: {
        // u31 matches the Go reference, which keeps the value inside a 32-bit int.
        const iterations = try parseParam(u31, parts.next(), "i");
        if (parts.next() != null) return error.InvalidObfuscatedString;
        break :blk .{ .pbkdf2_sha256 = .{ .iterations = iterations } };
    } else if (std.mem.eql(u8, id, ID_HKDF_SHA256)) blk: {
        if (parts.next() != null) return error.InvalidObfuscatedString;
        break :blk .hkdf_sha256;
    } else return error.UnsupportedKdf;

    try kdf.validate();

    var buf: [MAX_FIELD_LENGTH]u8 = undefined;
    if (!std.mem.eql(u8, kdf.encode(&buf), field)) return error.InvalidObfuscatedString;
    return kdf;
}

/// Parses one "name=value" pair. The value must be ASCII digits only and fit T.
fn parseParam(comptime T: type, pair: ?[]const u8, comptime name: []const u8) error{InvalidObfuscatedString}!T {
    const text = pair orelse return error.InvalidObfuscatedString;
    if (!std.mem.startsWith(u8, text, name ++ "=")) return error.InvalidObfuscatedString;
    const value = text[name.len + 1 ..];
    // std.fmt.parseUnsigned also accepts '_' between digits; the format does not.
    if (value.len == 0) return error.InvalidObfuscatedString;
    for (value) |c| {
        if (!std.ascii.isDigit(c)) return error.InvalidObfuscatedString;
    }
    return std.fmt.parseUnsigned(T, value, 10) catch error.InvalidObfuscatedString;
}

test "parse KDF field" {
    const Case = struct { name: []const u8, field: []const u8, want: ParseError!Kdf };
    const cases = [_]Case{
        .{ .name = "argon2id default", .field = "argon2id,m=65536,t=3,p=4", .want = Kdf{ .argon2id = .{} } },
        .{ .name = "argon2id minimum", .field = "argon2id,m=19456,t=1,p=1", .want = Kdf{ .argon2id = .{ .memory_kib = 19456, .passes = 1, .threads = 1 } } },
        .{ .name = "pbkdf2", .field = "pbkdf2-sha256,i=600000", .want = Kdf{ .pbkdf2_sha256 = .{ .iterations = 600000 } } },
        .{ .name = "hkdf", .field = "hkdf-sha256", .want = Kdf.hkdf_sha256 },

        .{ .name = "empty", .field = "", .want = error.UnsupportedKdf },
        .{ .name = "unknown kdf", .field = "scrypt,n=32768", .want = error.UnsupportedKdf },
        .{ .name = "wrong case", .field = "Argon2id,m=65536,t=3,p=4", .want = error.UnsupportedKdf },
        .{ .name = "argon2id missing param", .field = "argon2id,m=65536,t=3", .want = error.InvalidObfuscatedString },
        .{ .name = "argon2id extra param", .field = "argon2id,m=65536,t=3,p=4,x=1", .want = error.InvalidObfuscatedString },
        .{ .name = "argon2id params out of order", .field = "argon2id,t=3,m=65536,p=4", .want = error.InvalidObfuscatedString },
        .{ .name = "argon2id leading zero", .field = "argon2id,m=065536,t=3,p=4", .want = error.InvalidObfuscatedString },
        .{ .name = "argon2id plus sign", .field = "argon2id,m=+65536,t=3,p=4", .want = error.InvalidObfuscatedString },
        .{ .name = "argon2id negative", .field = "argon2id,m=-1,t=3,p=4", .want = error.InvalidObfuscatedString },
        .{ .name = "argon2id underscore", .field = "argon2id,m=65_536,t=3,p=4", .want = error.InvalidObfuscatedString },
        .{ .name = "argon2id threads overflow u8", .field = "argon2id,m=65536,t=3,p=256", .want = error.InvalidObfuscatedString },
        .{ .name = "argon2id memory overflow u32", .field = "argon2id,m=4294967296,t=3,p=4", .want = error.InvalidObfuscatedString },
        .{ .name = "argon2id memory above max", .field = "argon2id,m=1048577,t=3,p=4", .want = error.KdfParamsOutOfRange },
        .{ .name = "argon2id passes above max", .field = "argon2id,m=65536,t=17,p=4", .want = error.KdfParamsOutOfRange },
        .{ .name = "argon2id leading zero below min", .field = "argon2id,m=01,t=3,p=4", .want = error.KdfParamsOutOfRange },
        .{ .name = "pbkdf2 below min", .field = "pbkdf2-sha256,i=599999", .want = error.KdfParamsOutOfRange },
        .{ .name = "pbkdf2 above max", .field = "pbkdf2-sha256,i=10000001", .want = error.KdfParamsOutOfRange },
        .{ .name = "pbkdf2 overflow 31 bits", .field = "pbkdf2-sha256,i=2147483648", .want = error.InvalidObfuscatedString },
        .{ .name = "pbkdf2 missing value", .field = "pbkdf2-sha256,i=", .want = error.InvalidObfuscatedString },
        .{ .name = "pbkdf2 wrong name", .field = "pbkdf2-sha256,n=600000", .want = error.InvalidObfuscatedString },
        .{ .name = "hkdf with params", .field = "hkdf-sha256,x=1", .want = error.InvalidObfuscatedString },
    };

    for (cases) |case| {
        errdefer std.debug.print("case: {s}\n", .{case.name});
        const want = case.want catch |want_err| {
            try std.testing.expectError(want_err, parse(case.field));
            continue;
        };
        const got = try parse(case.field);
        try std.testing.expect(got.eql(want));
        var buf: [MAX_FIELD_LENGTH]u8 = undefined;
        try std.testing.expectEqualStrings(case.field, got.encode(&buf));
    }
}

test "longest KDF field fits the encode buffer" {
    const longest: Kdf = .{ .argon2id = .{
        .memory_kib = std.math.maxInt(u32),
        .passes = std.math.maxInt(u32),
        .threads = std.math.maxInt(u8),
    } };
    var buf: [MAX_FIELD_LENGTH]u8 = undefined;
    try std.testing.expectEqualStrings("argon2id,m=4294967295,t=4294967295,p=255", longest.encode(&buf));
}

test "deriveKey rejects the other secret kind before any KDF work" {
    const key: [KEY_SIZE]u8 = @splat(0xAB);
    var out: [KEY_SIZE]u8 = undefined;
    const salt: [16]u8 = @splat(1);
    const argon: Kdf = .{ .argon2id = .{} };
    try std.testing.expectError(error.SecretMismatch, argon.deriveKey(
        std.testing.failing_allocator,
        std.testing.io,
        .{ .key = &key },
        &salt,
        &out,
    ));
    const hkdf: Kdf = .hkdf_sha256;
    try std.testing.expectError(error.SecretMismatch, hkdf.deriveKey(
        std.testing.failing_allocator,
        std.testing.io,
        .{ .passphrase = "pass" },
        &salt,
        &out,
    ));
}
