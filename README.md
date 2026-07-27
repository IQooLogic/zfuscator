# zfuscator — Zig Library for Sensitive Data Obfuscation

## Introduction

`zfuscator` provides functionality for Zig applications to securely encode and decode sensitive strings, such as passwords or API keys, making them safer to store in configuration files or transmit. It uses robust cryptographic methods powered entirely by the Zig standard library.

Internally, it employs:

- **AES-256-GCM:** For authenticated encryption, ensuring both confidentiality and integrity of the data.
- **PBKDF2:** With HMAC-SHA256 to derive a strong encryption key from a user-provided passphrase and a random salt.
- **Random Salt & Nonce:** Generates a unique salt and nonce (IV) for each obfuscation operation to enhance security.

The obfuscated output includes the version, salt, nonce, and ciphertext (with authentication tag), separated by a configurable separator (default is `$`), allowing for reliable unobfuscation later.

**Wire format compatibility** with the original [Go obfuscator](https://github.com/IQooLogic/obfuscator) is maintained: strings obfuscated by one library can be unobfuscated by the other.

### Important Note on Output

The `obfuscate` function is non-deterministic. Calling it multiple times with the exact same input text and passphrase will produce different output strings each time. This is intentional and enhances security, as it relies on generating a unique random salt and a unique random nonce for every encryption operation.

## Data Protected

The library combines several standard, well-regarded cryptographic techniques to protect the data:

1. **AES-GCM (Advanced Encryption Standard — Galois/Counter Mode):**
   - AES-256 with GCM provides **confidentiality** (strong encryption) and **authenticity & integrity** (tamper detection). If the ciphertext or nonce has been modified in any way, decryption will fail.

2. **PBKDF2 (Password-Based Key Derivation Function 2):**
   - Defined in RFC 2898. Derives a 256-bit AES key from a passphrase using HMAC-SHA256 with 1000 iterations and a unique random salt. This **slows down brute-force attacks** and the salt **prevents precomputed table attacks**.

3. **Random Salt and Nonce:**
   - A unique, cryptographically random salt and 12-byte nonce are generated for every obfuscation. The salt ensures unique derived keys even for identical passphrases. The nonce ensures identical plaintexts produce different ciphertexts.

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

## Example

```zig
const std = @import("std");
const zfuscator = @import("zfuscator");

pub fn main() !void {
    const allocator = std.heap.smp_allocator;

    const original = "simple text or password";
    const obf = zfuscator.Obfuscator.init("randompassphrase")
        .withSaltLength(6)
        .withSeparator(zfuscator.DEFAULT_SEPARATOR);

    // Obfuscate
    const obfuscated = try obf.obfuscate(allocator, original);
    defer allocator.free(obfuscated);
    std.debug.print("Obfuscated text: {s}\n", .{obfuscated});

    // Unobfuscate
    const unobfuscated = try obf.unobfuscate(allocator, obfuscated);
    defer allocator.free(unobfuscated);
    std.debug.print("Unobfuscated text: {s}\n", .{unobfuscated});
}
```

Run with:

```sh
zig build run
```

## API

### `Obfuscator`

```zig
pub const Obfuscator = struct {
    pub fn init(passphrase: []const u8) Obfuscator;
    pub fn withSaltLength(self: Obfuscator, length: u8) Obfuscator;
    pub fn withSeparator(self: Obfuscator, separator: []const u8) Obfuscator;

    pub fn obfuscate(self: Obfuscator, allocator: std.mem.Allocator, text: []const u8) ![]u8;
    pub fn unobfuscate(self: Obfuscator, allocator: std.mem.Allocator, obfuscated_text: []const u8) ![]u8;
};
```

| Constant | Value |
|---|---|
| `DEFAULT_SALT_LENGTH` | `8` |
| `DEFAULT_SEPARATOR` | `"$"` |
| `VERSION` | `"o1"` |

### Errors

- `error.InvalidObfuscatedString` — malformed or tampered input
- `error.UnsupportedVersion` — unknown format version
- `error.InvalidSeparator` — separator is empty or collides with base64 alphabet
- `error.InvalidSaltLength` — salt length must not be zero
- `error.EntropyUnavailable` — system random number generator unavailable

## License

MIT. See [LICENSE](./LICENSE) for details.
