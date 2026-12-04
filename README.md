# zfuscator — Zig Library for Sensitive Data Obfuscation

## Introduction

`zfuscator` encrypts short secrets, such as passwords or API keys, into self-describing strings that are safe to store in configuration files. It uses only the Zig standard library.

It is a Zig port of the Go reference [`github.com/IQooLogic/obfuscator/v2`](https://github.com/IQooLogic/obfuscator). Both implement the same wire format: a string written by one library decrypts with the other. The shared test vectors in [`testdata/vectors.json`](./testdata/vectors.json) prove this (see [`testdata/README.md`](./testdata/README.md)).

New strings use format `o2`:

```
$o2$<kdf>$<salt>$<nonce>$<ciphertext>
```

* `o2` is the format version. Strings in the legacy format `o1` still decrypt.
* `<kdf>` names the key derivation function and its cost, for example `argon2id,m=65536,t=3,p=4`. The defaults can change in later releases without breaking stored strings, because every string records how its key was made.
* `<salt>`, `<nonce>` and `<ciphertext>` are standard base64. The ciphertext includes the 16-byte GCM tag.
* `$` is the default separator. You can set another one.

### Important Note on Output

`obfuscate` is non-deterministic. Each call makes a new random salt and nonce, so the same input gives a different string every time.

## Data Protected

* **AES-256-GCM** gives confidentiality and integrity. The version, the KDF field and the salt are additional authenticated data: if any part of the string changes, decryption fails.
* **Argon2id** (default, RFC 9106) derives the key from a passphrase. Default cost: 64 MiB, 3 passes, 4 lanes.
* **PBKDF2-HMAC-SHA256** (option, 600,000 iterations) is for deployments that need FIPS 140-3 approved algorithms.
* **HKDF-SHA256** derives a per-string key from a random 32-byte key, for example from a KMS (key mode).
* **Random salt (16 bytes) and nonce (12 bytes)** come from the operating system CSPRNG (`std.Io.randomSecure`). There is no fallback to weaker randomness.

Readers check the KDF cost against fixed bounds before they run the KDF, so a crafted string cannot force huge memory or CPU use.

## Installation

Add `zfuscator` to your `build.zig.zon`:

```sh
zig fetch --save https://github.com/IQooLogic/zfuscator/archive/refs/tags/v0.1.0.tar.gz
```

Then in your `build.zig`:

```zig
const zfuscator_dep = b.dependency("zfuscator", .{});
exe.root_module.addImport("zfuscator", zfuscator_dep.module("zfuscator"));
```

Requires Zig 0.17 or later.

## Example

```zig
const std = @import("std");
const zfuscator = @import("zfuscator");

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    var obf = try zfuscator.Obfuscator.init(allocator, "randompassphrase", .{});
    defer obf.deinit();

    const obfuscated = try obf.obfuscate(allocator, io, "simple text or password");
    defer allocator.free(obfuscated);
    std.debug.print("Obfuscated text: {s}\n", .{obfuscated});

    const unobfuscated = try obf.unobfuscate(allocator, io, obfuscated);
    defer allocator.free(unobfuscated);
    std.debug.print("Unobfuscated text: {s}\n", .{unobfuscated});
}
```

Run with:

```sh
zig build run
```

Other configurations:

```zig
// PBKDF2 for FIPS deployments, custom separator and salt length.
var fips = try zfuscator.Obfuscator.init(allocator, passphrase, .{
    .kdf = .{ .pbkdf2_sha256 = .{} },
    .separator = "#",
    .salt_length = 32,
});

// Higher Argon2id cost.
var strong = try zfuscator.Obfuscator.init(allocator, passphrase, .{
    .kdf = .{ .argon2id = .{ .memory_kib = 256 * 1024, .passes = 4, .threads = 4 } },
});

// Key mode: a random 32-byte key from a KMS or a secret store.
var kms = try zfuscator.Obfuscator.initWithKey(allocator, &key, .{});
```

## Migrating from o1

Strings in format `o1` (PBKDF2-SHA256 with 1,000 iterations) still decrypt. To upgrade them:

```zig
if (try obf.needsUpgrade(allocator, stored)) {
    const plain = try obf.unobfuscate(allocator, io, stored);
    defer allocator.free(plain);
    const upgraded = try obf.obfuscate(allocator, io, plain);
    // store `upgraded` in place of `stored`
}
```

`needsUpgrade` also returns true for `o2` strings made with another KDF, another KDF cost, or a shorter salt than the current configuration. It reads the header only: it does not decrypt.

**Rollout order:** older versions of this package cannot read `o2` strings. Upgrade every reader before any writer.

## API

```zig
pub const Obfuscator = struct {
    pub fn init(allocator: Allocator, passphrase: []const u8, options: Options) !Obfuscator;
    pub fn initWithKey(allocator: Allocator, key: *const [KEY_SIZE]u8, options: KeyOptions) !Obfuscator;
    pub fn deinit(self: *Obfuscator) void;

    pub fn obfuscate(self: *const Obfuscator, allocator: Allocator, io: std.Io, text: []const u8) ![]u8;
    pub fn unobfuscate(self: *const Obfuscator, allocator: Allocator, io: std.Io, obfuscated_text: []const u8) ![]u8;
    pub fn needsUpgrade(self: *const Obfuscator, allocator: Allocator, obfuscated_text: []const u8) !bool;
};

pub const Options = struct {
    salt_length: u8 = DEFAULT_SALT_LENGTH, // 16 to 255
    separator: []const u8 = DEFAULT_SEPARATOR,
    kdf: PassphraseKdf = .default,         // .{ .argon2id = .{} } or .{ .pbkdf2_sha256 = .{} }
};

pub const KeyOptions = struct {
    salt_length: u8 = DEFAULT_SALT_LENGTH,
    separator: []const u8 = DEFAULT_SEPARATOR,
};
```

* `init` and `initWithKey` copy the secret and the separator. `deinit` zeroes the secret and frees the copies. Do not copy an `Obfuscator` by value.
* The configuration is fixed after `init`, so one `Obfuscator` is safe for concurrent use.
* The passphrase is used as raw bytes, without Unicode normalization.
* The caller owns the slices that `obfuscate` and `unobfuscate` return.
* Argon2id allocates its memory cost (64 MiB by default) from `allocator` and runs its lanes on `io`.

| Constant | Value |
|---|---|
| `DEFAULT_SALT_LENGTH` | `16` |
| `MIN_SALT_LENGTH` | `16` |
| `DEFAULT_SEPARATOR` | `"$"` |
| `KEY_SIZE` | `32` |
| `VERSION` | `"o2"` |
| `DEFAULT_ARGON2ID_MEMORY_KIB`, `_PASSES`, `_THREADS` | `65536`, `3`, `4` |
| `DEFAULT_PBKDF2_ITERATIONS` | `600000` |

KDF bounds, for writing and for reading:

| Parameter | Min | Max |
|---|---|---|
| Argon2id memory (KiB) | 19,456 | 1,048,576 |
| Argon2id passes | 1 | 16 |
| Argon2id threads (lanes) | 1 | 16 |
| PBKDF2 iterations | 600,000 | 10,000,000 |

### Errors

Construction (`ConfigError`):

- `error.EmptyPassphrase` — the passphrase is empty
- `error.InvalidSeparator` — the separator is empty or contains one of `A-Z a-z 0-9 + / = , -`
- `error.InvalidSaltLength` — the salt length is below 16
- `error.KdfParamsOutOfRange` — the KDF cost is outside the bounds

Reading (`FormatError`):

- `error.InvalidObfuscatedString` — malformed input: no leading separator, wrong field count, bad base64, wrong lengths, non-canonical KDF field
- `error.UnsupportedVersion` — the version is not `o1` or `o2`
- `error.UnsupportedKdf` — unknown KDF name
- `error.KdfParamsOutOfRange` — the KDF cost in the string is outside the bounds
- `error.SecretMismatch` — the string needs the other secret kind (passphrase or raw key)
- `error.DecryptFailed` — wrong secret, or the string was changed

Writing can also fail with `error.EntropyUnavailable` when the system CSPRNG is not available. All operations can fail with `error.OutOfMemory`.

## Tests

```sh
zig build test                       # unit tests and the cross-language vectors
zig build test -Doptimize=ReleaseSafe  # faster: Argon2id is slow in Debug builds
```

## License

MIT. See [LICENSE](./LICENSE) for details.
