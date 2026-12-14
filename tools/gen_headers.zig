//! Usage: zig run tools/gen_headers.zig -- <output directory>

const std = @import("std");

const sets = [_]struct { []const u8, []const u8, u16, bool, []const u8, u32 }{
    .{ "faest128s", "FAEST-128s", 128, false, "NIST category 1, small signatures", 4066 },
    .{ "faest128f", "FAEST-128f", 128, false, "NIST category 1, fast", 5170 },
    .{ "faest192s", "FAEST-192s", 192, false, "NIST category 3, small signatures", 9410 },
    .{ "faest192f", "FAEST-192f", 192, false, "NIST category 3, fast", 11738 },
    .{ "faest256s", "FAEST-256s", 256, false, "NIST category 5, small signatures", 16626 },
    .{ "faest256f", "FAEST-256f", 256, false, "NIST category 5, fast", 20856 },
    .{ "faestem128s", "FAEST-EM-128s", 128, true, "NIST category 1, small signatures", 3466 },
    .{ "faestem128f", "FAEST-EM-128f", 128, true, "NIST category 1, fast", 4170 },
    .{ "faestem192s", "FAEST-EM-192s", 192, true, "NIST category 3, small signatures", 7874 },
    .{ "faestem192f", "FAEST-EM-192f", 192, true, "NIST category 3, fast", 9818 },
    .{ "faestem256s", "FAEST-EM-256s", 256, true, "NIST category 5, small signatures", 14554 },
    .{ "faestem256f", "FAEST-EM-256f", 256, true, "NIST category 5, fast", 18084 },
};

const template =
    \\#ifndef {[n]s}_H
    \\#define {[n]s}_H
    \\
    \\#include <stddef.h>
    \\#include <stdint.h>
    \\
    \\#ifndef CRYPTO_ALIGN_STATE
    \\#    if defined(__INTEL_COMPILER) || defined(_MSC_VER)
    \\#        define CRYPTO_ALIGN_STATE __declspec(align(16))
    \\#    else
    \\#        define CRYPTO_ALIGN_STATE __attribute__((aligned(16)))
    \\#    endif
    \\#endif
    \\
    \\#ifndef FAEST_WARN_UNUSED_RESULT
    \\#    if defined(__GNUC__) || defined(__clang__)
    \\#        define FAEST_WARN_UNUSED_RESULT __attribute__((warn_unused_result))
    \\#    else
    \\#        define FAEST_WARN_UNUSED_RESULT
    \\#    endif
    \\#endif
    \\
    \\/* {[label]s}: {[desc]s}. */
    \\
    \\#define {[n]s}_SECRETKEYBYTES {[sk]d}
    \\#define {[n]s}_PUBLICKEYBYTES {[pk]d}
    \\#define {[n]s}_SIGBYTES {[sig]d}
    \\#define {[n]s}_SEEDBYTES 32
    \\#define {[n]s}_NOISEBYTES {[noise]d}
    \\
    \\typedef struct {[n]s}_state {{
    \\    CRYPTO_ALIGN_STATE uint8_t opaque[512];
    \\}} {[n]s}_state;
    \\
    \\#ifdef __cplusplus
    \\extern "C" {{
    \\#endif
    \\
    \\size_t {[n]s}_secretkeybytes(void);
    \\
    \\size_t {[n]s}_publickeybytes(void);
    \\
    \\size_t {[n]s}_sigbytes(void);
    \\
    \\/* seed must be secret and uniformly random. */
    \\int {[n]s}_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    \\
    \\FAEST_WARN_UNUSED_RESULT
    \\int {[n]s}_sk_to_pk(uint8_t *pk, const uint8_t *sk);
    \\
    \\/* noise is random, or NULL for a deterministic signature. */
    \\FAEST_WARN_UNUSED_RESULT
    \\int {[n]s}_sign(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);
    \\
    \\/* Returns 0 if the signature is valid. */
    \\FAEST_WARN_UNUSED_RESULT
    \\int {[n]s}_verify(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);
    \\
    \\/* st keeps a copy of sk until {[n]s}_sign_final() erases it. */
    \\FAEST_WARN_UNUSED_RESULT
    \\int {[n]s}_sign_init({[n]s}_state *st, const uint8_t *sk);
    \\
    \\void {[n]s}_sign_update({[n]s}_state *st, const uint8_t *m, size_t mlen);
    \\
    \\/* Erases st, even on failure. noise is as in {[n]s}_sign(). */
    \\FAEST_WARN_UNUSED_RESULT
    \\int {[n]s}_sign_final({[n]s}_state *st, uint8_t *sig, const uint8_t *noise);
    \\
    \\void {[n]s}_verify_init({[n]s}_state *st, const uint8_t *pk);
    \\
    \\void {[n]s}_verify_update({[n]s}_state *st, const uint8_t *m, size_t mlen);
    \\
    \\/* Returns 0 if the signature is valid. */
    \\FAEST_WARN_UNUSED_RESULT
    \\int {[n]s}_verify_final({[n]s}_state *st, const uint8_t *sig);
    \\
    \\#ifdef __cplusplus
    \\}}
    \\#endif
    \\
    \\#endif
    \\
;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 2) std.process.fatal("usage: gen_headers <output directory>", .{});
    for (sets) |set| {
        const n, const label, const lambda, const em, const desc, const sig = set;
        const block: u32 = if (em) lambda / 8 else 16;
        const output: u32 = if (em) block else 16 * @divCeil(lambda, 128);
        try std.Io.Dir.cwd().writeFile(init.io, .{
            .sub_path = try std.fmt.allocPrint(arena, "{s}/{s}.h", .{ args[1], n }),
            .data = try std.fmt.allocPrint(arena, template, .{ .n = n, .label = label, .desc = desc, .sk = block + lambda / 8, .pk = block + output, .sig = sig, .noise = lambda / 8 }),
        });
    }
}
