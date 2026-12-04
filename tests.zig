//! Test root. It lives at the repository root so that the test module can
//! embed testdata/vectors.json: @embedFile cannot leave the module's root
//! directory, and the library module's root directory is src/.

test {
    _ = @import("src/root.zig");
    _ = @import("src/vectors_test.zig");
}
