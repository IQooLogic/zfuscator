pub const obfuscator = @import("obfuscator.zig");

pub const Obfuscator = obfuscator.Obfuscator;
pub const DEFAULT_SALT_LENGTH = obfuscator.DEFAULT_SALT_LENGTH;
pub const DEFAULT_SEPARATOR = obfuscator.DEFAULT_SEPARATOR;
pub const VERSION = obfuscator.VERSION;
pub const InvalidObfuscatedString = obfuscator.InvalidObfuscatedString;
pub const UnsupportedVersion = obfuscator.UnsupportedVersion;
pub const InvalidSeparator = obfuscator.InvalidSeparator;
pub const InvalidSaltLength = obfuscator.InvalidSaltLength;

test {
    _ = @import("obfuscator.zig");
}
