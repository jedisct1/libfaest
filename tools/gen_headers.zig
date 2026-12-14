//! Usage: zig run tools/gen_headers.zig -- <output directory>

const std = @import("std");

const Set = struct { name: []const u8, label: []const u8, lambda: u16, em: bool, desc: []const u8, sig: u32 };

const sets = [_]Set{
    .{ .name = "faest128s", .label = "FAEST-128s", .lambda = 128, .em = false, .desc = "NIST category 1, small signatures", .sig = 4066 },
    .{ .name = "faest128f", .label = "FAEST-128f", .lambda = 128, .em = false, .desc = "NIST category 1, fast", .sig = 5170 },
    .{ .name = "faest192s", .label = "FAEST-192s", .lambda = 192, .em = false, .desc = "NIST category 3, small signatures", .sig = 9410 },
    .{ .name = "faest192f", .label = "FAEST-192f", .lambda = 192, .em = false, .desc = "NIST category 3, fast", .sig = 11738 },
    .{ .name = "faest256s", .label = "FAEST-256s", .lambda = 256, .em = false, .desc = "NIST category 5, small signatures", .sig = 16626 },
    .{ .name = "faest256f", .label = "FAEST-256f", .lambda = 256, .em = false, .desc = "NIST category 5, fast", .sig = 20856 },
    .{ .name = "faestem128s", .label = "FAEST-EM-128s", .lambda = 128, .em = true, .desc = "NIST category 1, small signatures", .sig = 3466 },
    .{ .name = "faestem128f", .label = "FAEST-EM-128f", .lambda = 128, .em = true, .desc = "NIST category 1, fast", .sig = 4170 },
    .{ .name = "faestem192s", .label = "FAEST-EM-192s", .lambda = 192, .em = true, .desc = "NIST category 3, small signatures", .sig = 7874 },
    .{ .name = "faestem192f", .label = "FAEST-EM-192f", .lambda = 192, .em = true, .desc = "NIST category 3, fast", .sig = 9818 },
    .{ .name = "faestem256s", .label = "FAEST-EM-256s", .lambda = 256, .em = true, .desc = "NIST category 5, small signatures", .sig = 14554 },
    .{ .name = "faestem256f", .label = "FAEST-EM-256f", .lambda = 256, .em = true, .desc = "NIST category 5, fast", .sig = 18084 },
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
    \\/* Like {[n]s}_sign(), but hashes the message with TurboSHAKE, which is faster for long messages. */
    \\FAEST_WARN_UNUSED_RESULT
    \\int {[n]s}_sign_turboshake(uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *sk, const uint8_t *noise);
    \\
    \\/* Like {[n]s}_verify(), for signatures made with {[n]s}_sign_turboshake(). */
    \\FAEST_WARN_UNUSED_RESULT
    \\int {[n]s}_verify_turboshake(const uint8_t *sig, const uint8_t *m, size_t mlen, const uint8_t *pk);
    \\
    \\/* Streaming version of {[n]s}_sign_turboshake(): continue with the usual {[n]s}_sign_update() and {[n]s}_sign_final(). */
    \\FAEST_WARN_UNUSED_RESULT
    \\int {[n]s}_sign_init_turboshake({[n]s}_state *st, const uint8_t *sk);
    \\
    \\/* Streaming version of {[n]s}_verify_turboshake(): continue with the usual {[n]s}_verify_update() and {[n]s}_verify_final(). */
    \\void {[n]s}_verify_init_turboshake({[n]s}_state *st, const uint8_t *pk);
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
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 2) std.process.fatal("usage: gen_headers <output directory>", .{});
    const dir = try std.Io.Dir.cwd().openDir(io, args[1], .{});
    defer dir.close(io);
    for (sets) |s| {
        const block: u32 = if (s.em) s.lambda / 8 else 16;
        const output: u32 = if (s.em) block else 16 * @divCeil(s.lambda, 128);
        try dir.writeFile(io, .{
            .sub_path = try arena.print("{s}.h", .{s.name}),
            .data = try arena.print(template, .{ .n = s.name, .label = s.label, .desc = s.desc, .sk = block + s.lambda / 8, .pk = block + output, .sig = s.sig, .noise = s.lambda / 8 }),
        });
    }
}
