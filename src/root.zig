//! zfuscator: Zig port of github.com/IQooLogic/obfuscator/v2 (format o2, reads o1).

const obfuscator = @import("obfuscator.zig");
const kdf = @import("kdf.zig");

pub const Obfuscator = obfuscator.Obfuscator;
pub const Options = obfuscator.Options;
pub const KeyOptions = obfuscator.KeyOptions;
pub const ConfigError = obfuscator.ConfigError;
pub const FormatError = obfuscator.FormatError;

pub const PassphraseKdf = kdf.PassphraseKdf;
pub const Argon2idParams = kdf.Argon2idParams;
pub const Pbkdf2Params = kdf.Pbkdf2Params;

pub const KEY_SIZE = obfuscator.KEY_SIZE;
pub const DEFAULT_SALT_LENGTH = obfuscator.DEFAULT_SALT_LENGTH;
pub const MIN_SALT_LENGTH = obfuscator.MIN_SALT_LENGTH;
pub const DEFAULT_SEPARATOR = obfuscator.DEFAULT_SEPARATOR;
pub const VERSION_V1 = obfuscator.VERSION_V1;
pub const VERSION_V2 = obfuscator.VERSION_V2;
pub const VERSION = obfuscator.VERSION;

pub const DEFAULT_ARGON2ID_MEMORY_KIB = kdf.DEFAULT_ARGON2ID_MEMORY_KIB;
pub const DEFAULT_ARGON2ID_PASSES = kdf.DEFAULT_ARGON2ID_PASSES;
pub const DEFAULT_ARGON2ID_THREADS = kdf.DEFAULT_ARGON2ID_THREADS;
pub const DEFAULT_PBKDF2_ITERATIONS = kdf.DEFAULT_PBKDF2_ITERATIONS;
pub const MIN_ARGON2ID_MEMORY_KIB = kdf.MIN_ARGON2ID_MEMORY_KIB;
pub const MAX_ARGON2ID_MEMORY_KIB = kdf.MAX_ARGON2ID_MEMORY_KIB;
pub const MIN_ARGON2ID_PASSES = kdf.MIN_ARGON2ID_PASSES;
pub const MAX_ARGON2ID_PASSES = kdf.MAX_ARGON2ID_PASSES;
pub const MIN_ARGON2ID_THREADS = kdf.MIN_ARGON2ID_THREADS;
pub const MAX_ARGON2ID_THREADS = kdf.MAX_ARGON2ID_THREADS;
pub const MIN_PBKDF2_ITERATIONS = kdf.MIN_PBKDF2_ITERATIONS;
pub const MAX_PBKDF2_ITERATIONS = kdf.MAX_PBKDF2_ITERATIONS;

test {
    _ = obfuscator;
    _ = kdf;
}
