//! Encrypts short secrets, such as passwords and API keys, into
//! self-describing strings that are safe to store in configuration files.
//!
//! New strings use format o2: AES-256-GCM with a key from Argon2id (default),
//! PBKDF2-SHA256 (FIPS deployments) or HKDF-SHA256 (raw 32-byte keys). The
//! string names its KDF and parameters, so the defaults can change without
//! breaking stored strings. Strings in the legacy format o1 still decrypt.
//!
//! Wire format: docs/specs/20261204_obfuscated-string-format.md in the Go
//! reference github.com/IQooLogic/obfuscator/v2.

const std = @import("std");
const kdf_mod = @import("kdf.zig");

const Kdf = kdf_mod.Kdf;
const Secret = kdf_mod.Secret;
const PassphraseKdf = kdf_mod.PassphraseKdf;
const Allocator = std.mem.Allocator;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const base64_encoder = std.base64.standard.Encoder;
const base64_decoder = std.base64.standard.Decoder;

pub const KEY_SIZE = kdf_mod.KEY_SIZE;
/// Default salt length in bytes.
pub const DEFAULT_SALT_LENGTH: u8 = 16;
/// Smallest salt length allowed for new strings.
pub const MIN_SALT_LENGTH: u8 = 16;
pub const DEFAULT_SEPARATOR = "$";
pub const VERSION_V1 = "o1";
pub const VERSION_V2 = "o2";
/// The format that obfuscate writes.
pub const VERSION = VERSION_V2;

const NONCE_SIZE = Aes256Gcm.nonce_length;
const TAG_SIZE = Aes256Gcm.tag_length;
const MAX_SALT_LENGTH = 255;
const LEGACY_PBKDF2_ITERATIONS = 1000;
const FIELD_COUNT_V1 = 4; // version, salt, nonce, ciphertext
const FIELD_COUNT_V2 = 5; // version, kdf, salt, nonce, ciphertext
/// Characters that can occur in encoded fields. A separator must not contain any of them.
const SEPARATOR_FORBIDDEN_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=,-";
/// "o2" 0x00 kdf-field 0x00 salt
const MAX_AAD_LENGTH = VERSION_V2.len + 1 + kdf_mod.MAX_FIELD_LENGTH + 1 + MAX_SALT_LENGTH;

/// Construction errors. All of them are the spec category `invalid_config`.
pub const ConfigError = error{
    EmptyPassphrase,
    InvalidSeparator,
    InvalidSaltLength,
    KdfParamsOutOfRange,
};

/// Read errors. Each one is the spec category with the same name in snake case.
pub const FormatError = error{
    InvalidObfuscatedString,
    UnsupportedVersion,
    UnsupportedKdf,
    KdfParamsOutOfRange,
    SecretMismatch,
    DecryptFailed,
};

pub const Options = struct {
    salt_length: u8 = DEFAULT_SALT_LENGTH,
    separator: []const u8 = DEFAULT_SEPARATOR,
    kdf: PassphraseKdf = .default,
};

/// Options for key mode. Key mode always uses HKDF-SHA256, so there is no KDF option.
pub const KeyOptions = struct {
    salt_length: u8 = DEFAULT_SALT_LENGTH,
    separator: []const u8 = DEFAULT_SEPARATOR,
};

const OwnedSecret = union(enum) {
    passphrase: []u8,
    key: [KEY_SIZE]u8,
};

/// Configuration is fixed after init, so one Obfuscator is safe for concurrent
/// use. It owns copies of the secret and the separator: call deinit to zero
/// and free them, and do not copy the struct by value.
pub const Obfuscator = struct {
    allocator: Allocator,
    secret: OwnedSecret,
    separator: []u8,
    salt_length: u8,
    kdf: Kdf,

    /// Passphrase mode. Keys come from Argon2id unless options.kdf selects
    /// another KDF. The passphrase is copied and used as raw bytes.
    pub fn init(allocator: Allocator, passphrase: []const u8, options: Options) (ConfigError || Allocator.Error)!Obfuscator {
        if (passphrase.len == 0) return error.EmptyPassphrase;
        const kdf = options.kdf.toKdf();
        try validateConfig(options.separator, options.salt_length, kdf);

        const passphrase_copy = try allocator.dupe(u8, passphrase);
        errdefer freeSecret(allocator, passphrase_copy);
        const separator_copy = try allocator.dupe(u8, options.separator);

        return .{
            .allocator = allocator,
            .secret = .{ .passphrase = passphrase_copy },
            .separator = separator_copy,
            .salt_length = options.salt_length,
            .kdf = kdf,
        };
    }

    /// Key mode, for a random key from a KMS or a secret store. Each string
    /// gets its own key from HKDF-SHA256(key, salt). The key is copied.
    pub fn initWithKey(allocator: Allocator, key: *const [KEY_SIZE]u8, options: KeyOptions) (ConfigError || Allocator.Error)!Obfuscator {
        const kdf: Kdf = .hkdf_sha256;
        try validateConfig(options.separator, options.salt_length, kdf);

        return .{
            .allocator = allocator,
            .secret = .{ .key = key.* },
            .separator = try allocator.dupe(u8, options.separator),
            .salt_length = options.salt_length,
            .kdf = kdf,
        };
    }

    /// Zeroes the secret copy and frees the owned buffers.
    pub fn deinit(self: *Obfuscator) void {
        switch (self.secret) {
            .passphrase => |passphrase| freeSecret(self.allocator, passphrase),
            .key => |*key| std.crypto.secureZero(u8, key),
        }
        self.allocator.free(self.separator);
        self.* = undefined;
    }

    /// Encrypts text into a string in format o2. The output differs on every
    /// call because the salt and nonce are random. The caller owns the result.
    pub fn obfuscate(self: *const Obfuscator, allocator: Allocator, io: std.Io, text: []const u8) ![]u8 {
        var salt_buf: [MAX_SALT_LENGTH]u8 = undefined;
        const salt = salt_buf[0..self.salt_length];
        try io.randomSecure(salt);
        var nonce: [NONCE_SIZE]u8 = undefined;
        try io.randomSecure(&nonce);
        return seal(self, allocator, io, text, salt, &nonce);
    }

    /// Decrypts a string in format o1 or o2. The caller owns the result.
    pub fn unobfuscate(self: *const Obfuscator, allocator: Allocator, io: std.Io, obfuscated_text: []const u8) ![]u8 {
        const fields = try self.splitFields(obfuscated_text);
        const version = fields.items[0];
        if (std.mem.eql(u8, version, VERSION_V1)) return self.decryptV1(allocator, fields);
        if (std.mem.eql(u8, version, VERSION_V2)) return self.decryptV2(allocator, io, fields);
        return error.UnsupportedVersion;
    }

    /// Reports whether obfuscated_text was made with an older format, another
    /// KDF or KDF cost, or a shorter salt than this Obfuscator uses now.
    /// Re-obfuscate such strings to migrate them. It parses the header only:
    /// it never derives a key, never decrypts, and does not check the secret kind.
    pub fn needsUpgrade(self: *const Obfuscator, allocator: Allocator, obfuscated_text: []const u8) !bool {
        const fields = try self.splitFields(obfuscated_text);
        const version = fields.items[0];
        if (std.mem.eql(u8, version, VERSION_V1)) {
            if (fields.count != FIELD_COUNT_V1) return error.InvalidObfuscatedString;
            return true;
        }
        if (std.mem.eql(u8, version, VERSION_V2)) {
            if (fields.count != FIELD_COUNT_V2) return error.InvalidObfuscatedString;
            const params = try kdf_mod.parse(fields.items[1]);
            const salt = try decodeField(allocator, fields.items[2]);
            defer allocator.free(salt);
            return !params.eql(self.kdf) or salt.len < self.salt_length;
        }
        return error.UnsupportedVersion;
    }

    fn secretView(self: *const Obfuscator) Secret {
        return switch (self.secret) {
            .passphrase => |passphrase| .{ .passphrase = passphrase },
            .key => |*key| .{ .key = key },
        };
    }

    /// Checks the leading separator and splits the rest. The field count is
    /// checked per version by the caller; `count` is the full count.
    fn splitFields(self: *const Obfuscator, obfuscated_text: []const u8) error{InvalidObfuscatedString}!Fields {
        if (!std.mem.startsWith(u8, obfuscated_text, self.separator)) return error.InvalidObfuscatedString;
        var fields: Fields = .{};
        var it = std.mem.splitSequence(u8, obfuscated_text[self.separator.len..], self.separator);
        while (it.next()) |field| : (fields.count += 1) {
            if (fields.count < fields.items.len) fields.items[fields.count] = field;
        }
        return fields;
    }

    /// Legacy format: PBKDF2-SHA256 with 1,000 iterations, no additional data.
    fn decryptV1(self: *const Obfuscator, allocator: Allocator, fields: Fields) ![]u8 {
        if (fields.count != FIELD_COUNT_V1) return error.InvalidObfuscatedString;
        const passphrase = switch (self.secret) {
            .passphrase => |passphrase| passphrase,
            .key => return error.SecretMismatch,
        };

        var decoded = try DecodedFields.init(allocator, fields.items[1], fields.items[2], fields.items[3]);
        defer decoded.deinit(allocator);
        if (decoded.salt.len == 0 or decoded.salt.len > MAX_SALT_LENGTH) return error.InvalidObfuscatedString;

        var key: [KEY_SIZE]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        try std.crypto.pwhash.pbkdf2(&key, passphrase, decoded.salt, LEGACY_PBKDF2_ITERATIONS, HmacSha256);
        return open(allocator, &key, decoded.nonce, decoded.sealed, "");
    }

    fn decryptV2(self: *const Obfuscator, allocator: Allocator, io: std.Io, fields: Fields) ![]u8 {
        if (fields.count != FIELD_COUNT_V2) return error.InvalidObfuscatedString;
        const kdf_field = fields.items[1];
        const params = try kdf_mod.parse(kdf_field);

        var decoded = try DecodedFields.init(allocator, fields.items[2], fields.items[3], fields.items[4]);
        defer decoded.deinit(allocator);
        if (decoded.salt.len < MIN_SALT_LENGTH or decoded.salt.len > MAX_SALT_LENGTH) return error.InvalidObfuscatedString;

        var key: [KEY_SIZE]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        try params.deriveKey(allocator, io, self.secretView(), decoded.salt, &key);

        var aad_buf: [MAX_AAD_LENGTH]u8 = undefined;
        return open(allocator, &key, decoded.nonce, decoded.sealed, additionalDataV2(&aad_buf, kdf_field, decoded.salt));
    }
};

/// Builds an o2 string from a caller-supplied salt and nonce. obfuscate passes
/// random values; the cross-language test vectors pass fixed ones. root.zig
/// does not export it, so it is not part of the public API.
pub fn seal(
    self: *const Obfuscator,
    allocator: Allocator,
    io: std.Io,
    text: []const u8,
    salt: []const u8,
    nonce: *const [NONCE_SIZE]u8,
) ![]u8 {
    var field_buf: [kdf_mod.MAX_FIELD_LENGTH]u8 = undefined;
    const kdf_field = self.kdf.encode(&field_buf);

    var key: [KEY_SIZE]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    try self.kdf.deriveKey(allocator, io, self.secretView(), salt, &key);

    var aad_buf: [MAX_AAD_LENGTH]u8 = undefined;
    const aad = additionalDataV2(&aad_buf, kdf_field, salt);

    const sealed = try allocator.alloc(u8, text.len + TAG_SIZE);
    defer allocator.free(sealed);
    Aes256Gcm.encrypt(sealed[0..text.len], sealed[text.len..][0..TAG_SIZE], text, aad, nonce.*, key);

    return joinFields(allocator, self.separator, &.{
        .{ .text = VERSION_V2 },
        .{ .text = kdf_field },
        .{ .base64 = salt },
        .{ .base64 = nonce },
        .{ .base64 = sealed },
    });
}

fn validateConfig(separator: []const u8, salt_length: u8, kdf: Kdf) ConfigError!void {
    if (separator.len == 0) return error.InvalidSeparator;
    if (std.mem.indexOfAny(u8, separator, SEPARATOR_FORBIDDEN_CHARS) != null) return error.InvalidSeparator;
    if (salt_length < MIN_SALT_LENGTH) return error.InvalidSaltLength;
    try kdf.validate();
}

fn freeSecret(allocator: Allocator, secret: []u8) void {
    std.crypto.secureZero(u8, secret);
    allocator.free(secret);
}

const Fields = struct {
    items: [FIELD_COUNT_V2][]const u8 = undefined,
    count: usize = 0,
};

/// The decoded binary fields of a string, with the nonce and ciphertext lengths checked.
const DecodedFields = struct {
    salt: []u8,
    nonce: *const [NONCE_SIZE]u8,
    /// Ciphertext followed by the GCM tag.
    sealed: []u8,
    nonce_buf: []u8,

    fn init(allocator: Allocator, salt_field: []const u8, nonce_field: []const u8, sealed_field: []const u8) !DecodedFields {
        const salt = try decodeField(allocator, salt_field);
        errdefer allocator.free(salt);
        const nonce = try decodeField(allocator, nonce_field);
        errdefer allocator.free(nonce);
        if (nonce.len != NONCE_SIZE) return error.InvalidObfuscatedString;
        const sealed = try decodeField(allocator, sealed_field);
        errdefer allocator.free(sealed);
        if (sealed.len < TAG_SIZE) return error.InvalidObfuscatedString;
        return .{ .salt = salt, .nonce = nonce[0..NONCE_SIZE], .sealed = sealed, .nonce_buf = nonce };
    }

    fn deinit(self: *DecodedFields, allocator: Allocator) void {
        allocator.free(self.salt);
        allocator.free(self.nonce_buf);
        allocator.free(self.sealed);
    }
};

fn open(allocator: Allocator, key: *const [KEY_SIZE]u8, nonce: *const [NONCE_SIZE]u8, sealed: []const u8, aad: []const u8) ![]u8 {
    const ciphertext_len = sealed.len - TAG_SIZE;
    const plaintext = try allocator.alloc(u8, ciphertext_len);
    errdefer allocator.free(plaintext);
    Aes256Gcm.decrypt(
        plaintext,
        sealed[0..ciphertext_len],
        sealed[ciphertext_len..][0..TAG_SIZE].*,
        aad,
        nonce.*,
        key.*,
    ) catch return error.DecryptFailed;
    return plaintext;
}

/// Binds the version, KDF field and salt to the ciphertext. It does not depend on the separator.
fn additionalDataV2(buf: *[MAX_AAD_LENGTH]u8, kdf_field: []const u8, salt: []const u8) []const u8 {
    var writer: std.Io.Writer = .fixed(buf);
    // kdf_field is canonical (at most MAX_FIELD_LENGTH bytes) and salt is at most MAX_SALT_LENGTH bytes.
    writer.writeAll(VERSION_V2 ++ "\x00") catch unreachable;
    writer.writeAll(kdf_field) catch unreachable;
    writer.writeByte(0) catch unreachable;
    writer.writeAll(salt) catch unreachable;
    return writer.buffered();
}

const Field = union(enum) {
    text: []const u8,
    base64: []const u8,

    fn encodedLen(self: Field) usize {
        return switch (self) {
            .text => |text| text.len,
            .base64 => |data| base64_encoder.calcSize(data.len),
        };
    }
};

/// Returns separator + join(separator, fields) in one allocation.
fn joinFields(allocator: Allocator, separator: []const u8, fields: []const Field) Allocator.Error![]u8 {
    var total: usize = 0;
    for (fields) |field| total += separator.len + field.encodedLen();

    const out = try allocator.alloc(u8, total);
    var pos: usize = 0;
    for (fields) |field| {
        @memcpy(out[pos..][0..separator.len], separator);
        pos += separator.len;
        const len = field.encodedLen();
        switch (field) {
            .text => |text| @memcpy(out[pos..][0..len], text),
            .base64 => |data| _ = base64_encoder.encode(out[pos..][0..len], data),
        }
        pos += len;
    }
    std.debug.assert(pos == total);
    return out;
}

fn decodeField(allocator: Allocator, field: []const u8) (error{InvalidObfuscatedString} || Allocator.Error)![]u8 {
    const size = base64_decoder.calcSizeForSlice(field) catch return error.InvalidObfuscatedString;
    const out = try allocator.alloc(u8, size);
    errdefer allocator.free(out);
    base64_decoder.decode(out, field) catch return error.InvalidObfuscatedString;
    return out;
}

// ---------------------------------------------------------------------------
// Tests

const testing = std.testing;

const test_passphrase = "testPassphrase123";
/// The lowest Argon2id cost the bounds allow, to keep tests fast.
const fast_argon2id: PassphraseKdf = .{ .argon2id = .{
    .memory_kib = kdf_mod.MIN_ARGON2ID_MEMORY_KIB,
    .passes = kdf_mod.MIN_ARGON2ID_PASSES,
    .threads = kdf_mod.MIN_ARGON2ID_THREADS,
} };
const legacy_passphrase = "legacy-passphrase";
const legacy_vector_default = "$o1$QM7BwygmeJE=$2C79+MF2XygMnYVY$Qb4OSdAa/Sur43/roabSECWD4fPaMD+96E5e5O8f8p17+7M=";

fn testObfuscator(options: Options) !Obfuscator {
    var with_fast_kdf = options;
    if (std.meta.eql(options.kdf, PassphraseKdf.default)) with_fast_kdf.kdf = fast_argon2id;
    return Obfuscator.init(testing.allocator, test_passphrase, with_fast_kdf);
}

fn testKeyObfuscator(key_byte: u8) !Obfuscator {
    const key: [KEY_SIZE]u8 = @splat(key_byte);
    return Obfuscator.initWithKey(testing.allocator, &key, .{});
}

/// Returns field `index` of an obfuscated string, counted after the leading separator.
fn fieldAt(obfuscated: []const u8, separator: []const u8, index: usize) []const u8 {
    var it = std.mem.splitSequence(u8, obfuscated[separator.len..], separator);
    var i: usize = 0;
    while (it.next()) |field| : (i += 1) {
        if (i == index) return field;
    }
    unreachable;
}

fn expectRoundTrip(o: *const Obfuscator, text: []const u8) !void {
    const obfuscated = try o.obfuscate(testing.allocator, testing.io, text);
    defer testing.allocator.free(obfuscated);
    const plaintext = try o.unobfuscate(testing.allocator, testing.io, obfuscated);
    defer testing.allocator.free(plaintext);
    try testing.expectEqualStrings(text, plaintext);
}

test "default options write o2 with argon2id default cost" {
    var o = try Obfuscator.init(testing.allocator, test_passphrase, .{});
    defer o.deinit();

    const obfuscated = try o.obfuscate(testing.allocator, testing.io, "Hello, World!");
    defer testing.allocator.free(obfuscated);
    try testing.expect(std.mem.startsWith(u8, obfuscated, "$o2$argon2id,m=65536,t=3,p=4$"));
    try testing.expectEqual(@as(usize, FIELD_COUNT_V2), std.mem.count(u8, obfuscated, "$"));

    const plaintext = try o.unobfuscate(testing.allocator, testing.io, obfuscated);
    defer testing.allocator.free(plaintext);
    try testing.expectEqualStrings("Hello, World!", plaintext);
}

test "various inputs" {
    var o = try testObfuscator(.{});
    defer o.deinit();
    const inputs = [_][]const u8{
        "",
        "Simple text",
        "Special chars: !@#$%^&*()",
        "Unicode: 你好，世界！",
        "Very long text that is more than just a few words and contains multiple sentences. " ++
            "It also has some numbers 12345 and special characters !@#$%.",
    };
    for (inputs) |input| try expectRoundTrip(&o, input);
}

test "randomization" {
    var o = try testObfuscator(.{});
    defer o.deinit();
    const first = try o.obfuscate(testing.allocator, testing.io, "Same input text");
    defer testing.allocator.free(first);
    const second = try o.obfuscate(testing.allocator, testing.io, "Same input text");
    defer testing.allocator.free(second);
    try testing.expect(!std.mem.eql(u8, first, second));
}

test "custom salt length and separator" {
    var o = try testObfuscator(.{ .salt_length = 32, .separator = "#" });
    defer o.deinit();

    const obfuscated = try o.obfuscate(testing.allocator, testing.io, "Test text");
    defer testing.allocator.free(obfuscated);
    try testing.expect(std.mem.startsWith(u8, obfuscated, "#o2#"));
    try testing.expectEqual(@as(usize, FIELD_COUNT_V2), std.mem.count(u8, obfuscated, "#"));

    const salt = try decodeField(testing.allocator, fieldAt(obfuscated, "#", 2));
    defer testing.allocator.free(salt);
    try testing.expectEqual(@as(usize, 32), salt.len);

    try expectRoundTrip(&o, "Test text");
}

test "multi-byte separator" {
    var o = try testObfuscator(.{ .separator = "::" });
    defer o.deinit();
    try expectRoundTrip(&o, "value with :: inside");
}

test "wrong passphrase fails with DecryptFailed" {
    var correct = try testObfuscator(.{});
    defer correct.deinit();
    var wrong = try Obfuscator.init(testing.allocator, "wrongPassphrase", .{ .kdf = fast_argon2id });
    defer wrong.deinit();

    const obfuscated = try correct.obfuscate(testing.allocator, testing.io, "Secret message");
    defer testing.allocator.free(obfuscated);
    try testing.expectError(error.DecryptFailed, wrong.unobfuscate(testing.allocator, testing.io, obfuscated));
}

test "invalid obfuscated text" {
    var o = try testObfuscator(.{});
    defer o.deinit();
    const cases = [_]struct { input: []const u8, want: anyerror }{
        .{ .input = "", .want = error.InvalidObfuscatedString },
        .{ .input = "invalid$format$string", .want = error.InvalidObfuscatedString },
        .{ .input = "$invalid$format", .want = error.UnsupportedVersion },
        .{ .input = "$o1$not$enough", .want = error.InvalidObfuscatedString },
        .{ .input = "$o1$not-valid-base64$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA==", .want = error.InvalidObfuscatedString },
        .{ .input = "$o2$argon2id,m=19456,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA==$", .want = error.InvalidObfuscatedString },
        // The old implementation skipped text before the first separator; the spec forbids it.
        .{ .input = "garbage" ++ legacy_vector_default, .want = error.InvalidObfuscatedString },
    };
    for (cases) |case| {
        errdefer std.debug.print("input: {s}\n", .{case.input});
        try testing.expectError(case.want, o.unobfuscate(testing.allocator, testing.io, case.input));
    }
}

test "init rejects invalid config" {
    const Case = struct { name: []const u8, passphrase: []const u8 = test_passphrase, options: Options = .{}, want: ConfigError };
    const cases = [_]Case{
        .{ .name = "empty passphrase", .passphrase = "", .want = error.EmptyPassphrase },
        .{ .name = "empty separator", .options = .{ .separator = "" }, .want = error.InvalidSeparator },
        .{ .name = "letter separator", .options = .{ .separator = "a" }, .want = error.InvalidSeparator },
        .{ .name = "digit separator", .options = .{ .separator = "1" }, .want = error.InvalidSeparator },
        .{ .name = "plus separator", .options = .{ .separator = "+" }, .want = error.InvalidSeparator },
        .{ .name = "slash separator", .options = .{ .separator = "/" }, .want = error.InvalidSeparator },
        .{ .name = "equals separator", .options = .{ .separator = "=" }, .want = error.InvalidSeparator },
        .{ .name = "comma separator", .options = .{ .separator = "," }, .want = error.InvalidSeparator },
        .{ .name = "hyphen separator", .options = .{ .separator = "-" }, .want = error.InvalidSeparator },
        .{ .name = "multi-byte separator with letter", .options = .{ .separator = "#a" }, .want = error.InvalidSeparator },
        .{ .name = "zero salt length", .options = .{ .salt_length = 0 }, .want = error.InvalidSaltLength },
        .{ .name = "salt below minimum", .options = .{ .salt_length = 8 }, .want = error.InvalidSaltLength },
        .{ .name = "argon2id memory too low", .options = .{ .kdf = .{ .argon2id = .{ .memory_kib = kdf_mod.MIN_ARGON2ID_MEMORY_KIB - 1, .passes = 1, .threads = 1 } } }, .want = error.KdfParamsOutOfRange },
        .{ .name = "argon2id memory too high", .options = .{ .kdf = .{ .argon2id = .{ .memory_kib = kdf_mod.MAX_ARGON2ID_MEMORY_KIB + 1, .passes = 1, .threads = 1 } } }, .want = error.KdfParamsOutOfRange },
        .{ .name = "argon2id zero passes", .options = .{ .kdf = .{ .argon2id = .{ .memory_kib = kdf_mod.MIN_ARGON2ID_MEMORY_KIB, .passes = 0, .threads = 1 } } }, .want = error.KdfParamsOutOfRange },
        .{ .name = "argon2id zero threads", .options = .{ .kdf = .{ .argon2id = .{ .memory_kib = kdf_mod.MIN_ARGON2ID_MEMORY_KIB, .passes = 1, .threads = 0 } } }, .want = error.KdfParamsOutOfRange },
        .{ .name = "argon2id too many threads", .options = .{ .kdf = .{ .argon2id = .{ .memory_kib = kdf_mod.MIN_ARGON2ID_MEMORY_KIB, .passes = 1, .threads = kdf_mod.MAX_ARGON2ID_THREADS + 1 } } }, .want = error.KdfParamsOutOfRange },
        .{ .name = "pbkdf2 too few iterations", .options = .{ .kdf = .{ .pbkdf2_sha256 = .{ .iterations = kdf_mod.MIN_PBKDF2_ITERATIONS - 1 } } }, .want = error.KdfParamsOutOfRange },
        .{ .name = "pbkdf2 too many iterations", .options = .{ .kdf = .{ .pbkdf2_sha256 = .{ .iterations = kdf_mod.MAX_PBKDF2_ITERATIONS + 1 } } }, .want = error.KdfParamsOutOfRange },
    };
    for (cases) |case| {
        errdefer std.debug.print("case: {s}\n", .{case.name});
        try testing.expectError(case.want, Obfuscator.init(testing.allocator, case.passphrase, case.options));
    }
}

test "initWithKey rejects invalid config" {
    const key: [KEY_SIZE]u8 = @splat(0);
    try testing.expectError(error.InvalidSeparator, Obfuscator.initWithKey(testing.allocator, &key, .{ .separator = "=" }));
    try testing.expectError(error.InvalidSaltLength, Obfuscator.initWithKey(testing.allocator, &key, .{ .salt_length = 4 }));
}

test "passphrase and separator are copied" {
    var passphrase = test_passphrase.*;
    var separator = "#".*;
    var o = try Obfuscator.init(testing.allocator, &passphrase, .{ .kdf = fast_argon2id, .separator = &separator });
    defer o.deinit();
    const obfuscated = try o.obfuscate(testing.allocator, testing.io, "value");
    defer testing.allocator.free(obfuscated);

    @memset(&passphrase, 'x');
    separator[0] = '!';

    const plaintext = try o.unobfuscate(testing.allocator, testing.io, obfuscated);
    defer testing.allocator.free(plaintext);
    try testing.expectEqualStrings("value", plaintext);
}

test "pbkdf2 option" {
    var o = try testObfuscator(.{ .kdf = .{ .pbkdf2_sha256 = .{} } });
    defer o.deinit();
    const obfuscated = try o.obfuscate(testing.allocator, testing.io, "fips value");
    defer testing.allocator.free(obfuscated);
    try testing.expectEqualStrings("pbkdf2-sha256,i=600000", fieldAt(obfuscated, DEFAULT_SEPARATOR, 1));

    const plaintext = try o.unobfuscate(testing.allocator, testing.io, obfuscated);
    defer testing.allocator.free(plaintext);
    try testing.expectEqualStrings("fips value", plaintext);
}

test "reader uses the KDF from the string" {
    var writer = try Obfuscator.init(testing.allocator, test_passphrase, .{ .kdf = .{ .argon2id = .{ .memory_kib = kdf_mod.MIN_ARGON2ID_MEMORY_KIB, .passes = 2, .threads = 2 } } });
    defer writer.deinit();
    var reader = try testObfuscator(.{});
    defer reader.deinit();

    const obfuscated = try writer.obfuscate(testing.allocator, testing.io, "value");
    defer testing.allocator.free(obfuscated);
    const plaintext = try reader.unobfuscate(testing.allocator, testing.io, obfuscated);
    defer testing.allocator.free(plaintext);
    try testing.expectEqualStrings("value", plaintext);
}

test "header is authenticated" {
    var o = try testObfuscator(.{});
    defer o.deinit();
    const salt: [DEFAULT_SALT_LENGTH]u8 = @splat(1);
    const nonce: [NONCE_SIZE]u8 = @splat(2);

    // A ciphertext with the right key but no additional data must not decrypt.
    var key: [KEY_SIZE]u8 = undefined;
    try o.kdf.deriveKey(testing.allocator, testing.io, o.secretView(), &salt, &key);
    var sealed: ["value".len + TAG_SIZE]u8 = undefined;
    Aes256Gcm.encrypt(sealed[0.."value".len], sealed["value".len..][0..TAG_SIZE], "value", "", nonce, key);

    var field_buf: [kdf_mod.MAX_FIELD_LENGTH]u8 = undefined;
    const unbound = try joinFields(testing.allocator, o.separator, &.{
        .{ .text = VERSION_V2 },
        .{ .text = o.kdf.encode(&field_buf) },
        .{ .base64 = &salt },
        .{ .base64 = &nonce },
        .{ .base64 = &sealed },
    });
    defer testing.allocator.free(unbound);
    try testing.expectError(error.DecryptFailed, o.unobfuscate(testing.allocator, testing.io, unbound));

    // The same fields sealed with the header as additional data do decrypt.
    const bound = try seal(&o, testing.allocator, testing.io, "value", &salt, &nonce);
    defer testing.allocator.free(bound);
    const plaintext = try o.unobfuscate(testing.allocator, testing.io, bound);
    defer testing.allocator.free(plaintext);
    try testing.expectEqualStrings("value", plaintext);
}

test "changed header fails with DecryptFailed" {
    var o = try testObfuscator(.{});
    defer o.deinit();
    const obfuscated = try o.obfuscate(testing.allocator, testing.io, "test");
    defer testing.allocator.free(obfuscated);

    const other_cost = try std.mem.replaceOwned(u8, testing.allocator, obfuscated, "argon2id,m=19456,t=1,p=1", "argon2id,m=19456,t=2,p=1");
    defer testing.allocator.free(other_cost);
    try testing.expectError(error.DecryptFailed, o.unobfuscate(testing.allocator, testing.io, other_cost));
}

test "key mode" {
    var o = try testKeyObfuscator(0xAB);
    defer o.deinit();
    const obfuscated = try o.obfuscate(testing.allocator, testing.io, "kms value");
    defer testing.allocator.free(obfuscated);
    try testing.expectEqualStrings("hkdf-sha256", fieldAt(obfuscated, DEFAULT_SEPARATOR, 1));

    const plaintext = try o.unobfuscate(testing.allocator, testing.io, obfuscated);
    defer testing.allocator.free(plaintext);
    try testing.expectEqualStrings("kms value", plaintext);

    var other = try testKeyObfuscator(0xCD);
    defer other.deinit();
    try testing.expectError(error.DecryptFailed, other.unobfuscate(testing.allocator, testing.io, obfuscated));
}

test "key is copied" {
    var key: [KEY_SIZE]u8 = @splat(0x11);
    var o = try Obfuscator.initWithKey(testing.allocator, &key, .{});
    defer o.deinit();
    const obfuscated = try o.obfuscate(testing.allocator, testing.io, "value");
    defer testing.allocator.free(obfuscated);
    @memset(&key, 0);
    const plaintext = try o.unobfuscate(testing.allocator, testing.io, obfuscated);
    defer testing.allocator.free(plaintext);
    try testing.expectEqualStrings("value", plaintext);
}

test "secret mismatch" {
    var passphrase_mode = try testObfuscator(.{});
    defer passphrase_mode.deinit();
    var key_mode = try testKeyObfuscator(0xAB);
    defer key_mode.deinit();

    const argon_string = try passphrase_mode.obfuscate(testing.allocator, testing.io, "value");
    defer testing.allocator.free(argon_string);
    const hkdf_string = try key_mode.obfuscate(testing.allocator, testing.io, "value");
    defer testing.allocator.free(hkdf_string);

    try testing.expectError(error.SecretMismatch, key_mode.unobfuscate(testing.allocator, testing.io, argon_string));
    try testing.expectError(error.SecretMismatch, key_mode.unobfuscate(testing.allocator, testing.io, legacy_vector_default));
    try testing.expectError(error.SecretMismatch, passphrase_mode.unobfuscate(testing.allocator, testing.io, hkdf_string));
}

test "legacy o1 decrypts" {
    var o = try Obfuscator.init(testing.allocator, legacy_passphrase, .{ .kdf = fast_argon2id });
    defer o.deinit();
    const plaintext = try o.unobfuscate(testing.allocator, testing.io, legacy_vector_default);
    defer testing.allocator.free(plaintext);
    try testing.expectEqualStrings("legacy secret value", plaintext);
}

test "needsUpgrade" {
    var current = try testObfuscator(.{});
    defer current.deinit();
    const current_string = try current.obfuscate(testing.allocator, testing.io, "value");
    defer testing.allocator.free(current_string);

    var higher_cost = try Obfuscator.init(testing.allocator, test_passphrase, .{ .kdf = .{ .argon2id = .{ .memory_kib = kdf_mod.MIN_ARGON2ID_MEMORY_KIB, .passes = 2, .threads = 1 } } });
    defer higher_cost.deinit();
    var pbkdf2_now = try testObfuscator(.{ .kdf = .{ .pbkdf2_sha256 = .{} } });
    defer pbkdf2_now.deinit();
    var longer_salt = try testObfuscator(.{ .salt_length = 32 });
    defer longer_salt.deinit();
    var key_mode = try testKeyObfuscator(0xAB);
    defer key_mode.deinit();

    const Case = struct { name: []const u8, reader: *const Obfuscator, input: []const u8, want: anyerror!bool };
    const cases = [_]Case{
        .{ .name = "o1 string", .reader = &current, .input = legacy_vector_default, .want = true },
        .{ .name = "same settings", .reader = &current, .input = current_string, .want = false },
        .{ .name = "higher argon2id cost now", .reader = &higher_cost, .input = current_string, .want = true },
        .{ .name = "pbkdf2 now", .reader = &pbkdf2_now, .input = current_string, .want = true },
        .{ .name = "longer salt now", .reader = &longer_salt, .input = current_string, .want = true },
        .{ .name = "does not check the secret kind", .reader = &key_mode, .input = current_string, .want = true },
        .{ .name = "invalid string", .reader = &current, .input = "garbage", .want = error.InvalidObfuscatedString },
        .{ .name = "o1 wrong field count", .reader = &current, .input = "$o1$a$b", .want = error.InvalidObfuscatedString },
        .{ .name = "o2 out-of-range kdf", .reader = &current, .input = "$o2$pbkdf2-sha256,i=1$a$b$c", .want = error.KdfParamsOutOfRange },
        .{ .name = "o2 unknown kdf", .reader = &current, .input = "$o2$scrypt$a$b$c", .want = error.UnsupportedKdf },
        .{ .name = "o2 salt not base64", .reader = &current, .input = "$o2$hkdf-sha256$!$b$c", .want = error.InvalidObfuscatedString },
        .{ .name = "unsupported version", .reader = &current, .input = "$o9$a$b$c", .want = error.UnsupportedVersion },
    };
    for (cases) |case| {
        errdefer std.debug.print("case: {s}\n", .{case.name});
        const want = case.want catch |want_err| {
            try testing.expectError(want_err, case.reader.needsUpgrade(testing.allocator, case.input));
            continue;
        };
        try testing.expectEqual(want, try case.reader.needsUpgrade(testing.allocator, case.input));
    }
}

test "concurrent use of one Obfuscator" {
    var o = try testKeyObfuscator(0x42);
    defer o.deinit();

    const Worker = struct {
        fn run(obfuscator: *const Obfuscator, failed: *std.atomic.Value(bool)) void {
            for (0..50) |_| {
                expectRoundTrip(obfuscator, "concurrent value") catch failed.store(true, .seq_cst);
            }
        }
    };
    var failed: std.atomic.Value(bool) = .init(false);
    var threads: [8]std.Thread = undefined;
    for (&threads) |*thread| thread.* = try std.Thread.spawn(.{}, Worker.run, .{ &o, &failed });
    for (threads) |thread| thread.join();
    try testing.expect(!failed.load(.seq_cst));
}
