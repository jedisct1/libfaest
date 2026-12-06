//! Usage: zig run tools/gen_qs_constants.zig -- src/faest/qs_constants.h

const std = @import("std");
const assert = std.debug.assert;
const Writer = std.Io.Writer;

const sbox = [9]u8{ 0x05, 0x09, 0xf9, 0x25, 0xf4, 0x01, 0xb5, 0x8f, 0x63 };
const names = [_][]const u8{ "omega", "delta", "delta2", "gamma1", "gamma2", "gamma4", "gamma8", "sbox0", "sbox1", "sbox2", "sbox3", "sbox4", "sbox5", "sbox6", "sbox7", "sbox8", "sqrtz" };

const Tower = struct { omega: u8, delta: u8, gamma: u8, rows: [8]u8 };

const Field = struct { consts: [names.len]u256, conj: [8][8]u256, pair_bits: [4][8]u256 };

fn mul(comptime T: type, a: T, b: T) T {
    const low: T = switch (T) {
        u8 => 0x1b,
        u256 => 0x425,
        else => 0x87,
    };
    var x = a;
    var y = b;
    var r: T = 0;
    while (y != 0) : (y >>= 1) {
        if (y & 1 != 0) r ^= x;
        const carry = x >> (@bitSizeOf(T) - 1) != 0;
        x <<= 1;
        if (carry) x ^= low;
    }
    return r;
}

fn frobenius(comptime T: type, x: T, k: usize) T {
    var r = x;
    for (0..k) |_| r = mul(T, r, r);
    return r;
}

fn combine(comptime T: type, bits: u8, v: [8]T) T {
    var r: T = 0;
    for (v, 0..) |x, i| {
        if ((bits >> @intCast(i)) & 1 != 0) r ^= x;
    }
    return r;
}

fn root(k: usize) u8 {
    var x: u8 = 0;
    while (x ^ frobenius(u8, x, k) != 1) x += 1;
    return x;
}

fn tower() !Tower {
    const omega = root(1);
    const delta = root(2);
    const gamma = root(4);
    var basis: [8]u8 = undefined;
    for (&basis, 0..) |*e, k| {
        e.* = 1;
        if (k & 1 != 0) e.* = mul(u8, e.*, omega);
        if (k & 2 != 0) e.* = mul(u8, e.*, delta);
        if (k & 4 != 0) e.* = mul(u8, e.*, gamma);
    }
    var rows: [8]u8 = @splat(0);
    for (0..8) |b| {
        const x_b = @as(u8, 1) << @intCast(b);
        const coords = for (0..256) |c| {
            if (combine(u8, @intCast(c), basis) == x_b) break c;
        } else return error.NotABasis;
        for (&rows, 0..) |*row, k| {
            if ((coords >> @intCast(k)) & 1 != 0) row.* |= x_b;
        }
    }
    return .{ .omega = omega, .delta = delta, .gamma = gamma, .rows = rows };
}

fn writeElem(w: *Writer, x: u256) !void {
    try w.writeAll("{");
    for (0..4) |i| {
        const word: u64 = @truncate(x >> @intCast(64 * i));
        try w.print("{s} 0x{x:0>16}ULL", .{ if (i > 0) "," else "", word });
    }
    try w.writeAll(" }");
}

fn writeRow(w: *Writer, row: [8]u256) !void {
    try w.writeAll("        {");
    for (row, 0..) |x, i| {
        try w.writeAll(if (i > 0) ", " else " ");
        try writeElem(w, x);
    }
    try w.writeAll(" },\n");
}

fn field(comptime lam: u16, t: Tower) !Field {
    const T = @Int(.unsigned, lam);
    // alpha, the image of x, from appendix A.1 of the spec
    var bytes: [lam / 8]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bytes, switch (lam) {
        128 => "0dce6055ace83fa11c9a97a955853d05",
        192 => "6397386fd5a3c8cceabd6e966cd765e662366b0e14c80b31",
        else => "e7fede0b42889796674e47a0388dd6be6ae1f1f8459822df3358c920cfa8c904",
    });
    const alpha = std.mem.readInt(T, &bytes, .little);
    var pows: [8]T = undefined;
    pows[0] = 1;
    for (1..8) |i| pows[i] = mul(T, pows[i - 1], alpha);
    assert(mul(T, pows[7], alpha) ^ pows[4] ^ pows[3] ^ pows[1] ^ 1 == 0);
    var embed: [256]T = undefined;
    for (&embed, 0..) |*e, byte| e.* = combine(T, @intCast(byte), pows);
    assert(mul(T, embed[0x57], embed[0x83]) == embed[0xc1]);

    const sqrt_z = frobenius(T, 2, lam - 1);
    assert(mul(T, sqrt_z, sqrt_z) == 2);
    var prng: std.Random.DefaultPrng = .init(lam);
    const random = prng.random();
    for (0..4) |_| {
        const x = random.int(T);
        var even: T = 0;
        var odd: T = 0;
        for (0..lam / 2) |i| {
            even |= ((x >> @intCast(2 * i)) & 1) << @intCast(i);
            odd |= ((x >> @intCast(2 * i + 1)) & 1) << @intCast(i);
        }
        const r = even ^ mul(T, sqrt_z, odd);
        assert(mul(T, r, r) == x);
    }

    var consts: [names.len]T = undefined;
    const embedded = [_]u8{ t.omega, t.delta, mul(u8, t.delta, t.delta), t.gamma, frobenius(u8, t.gamma, 1), frobenius(u8, t.gamma, 2), frobenius(u8, t.gamma, 3) } ++ sbox;
    for (embedded, 0..) |byte, i| consts[i] = embed[byte];
    consts[names.len - 1] = sqrt_z;
    var conj: [8][8]T = undefined;
    for (&conj, 0..) |*row, j| {
        for (row, 0..) |*c, b| c.* = embed[frobenius(u8, @as(u8, 1) << @intCast(b), j)];
    }
    var pair_bits: [4][8]T = undefined;
    for (&pair_bits, 0..) |*row, i| {
        for (row, 0..) |*p, b| p.* = mul(T, embed[sbox[2 * i]], conj[2 * i + 1][b]) ^ mul(T, embed[sbox[2 * i + 1]], conj[2 * i][b]);
    }

    // Check the tower formulas of qs_conj_all() against the conjugates.
    var tags: [8]T = undefined;
    for (&tags) |*x| x.* = random.int(T);
    var want: [8]T = @splat(0);
    for (&want, conj) |*v, row| {
        for (tags, row) |x, c| v.* ^= mul(T, x, c);
    }
    var u: [8]T = undefined;
    for (&u, t.rows) |*x, row| x.* = combine(T, row, tags);
    var a: [4]T = undefined;
    var a1: [4]T = undefined;
    for (0..4) |i| {
        a[i] = u[2 * i] ^ mul(T, u[2 * i + 1], embed[t.omega]);
        a1[i] = a[i] ^ u[2 * i + 1];
    }
    var b: [2][4]T = undefined;
    for (&b, 0..) |*bh, h| {
        const b0 = a[2 * h] ^ mul(T, a[2 * h + 1], embed[t.delta]);
        const b1 = a1[2 * h] ^ mul(T, a1[2 * h + 1], embed[mul(u8, t.delta, t.delta)]);
        bh.* = .{ b0, b1, b0 ^ a[2 * h + 1], b1 ^ a1[2 * h + 1] };
    }
    for (0..4) |j| {
        const got = b[0][j] ^ mul(T, b[1][j], embed[frobenius(u8, t.gamma, j)]);
        assert(got == want[j] and got ^ b[1][j] == want[j + 4]);
    }

    var f: Field = undefined;
    for (&f.consts, consts) |*d, x| d.* = x;
    for (&f.conj, conj) |*d, row| {
        for (d, row) |*e, x| e.* = x;
    }
    for (&f.pair_bits, pair_bits) |*d, row| {
        for (d, row) |*e, x| e.* = x;
    }
    return f;
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 2) std.process.fatal("usage: gen_qs_constants <output.h>", .{});
    const t = try tower();
    var out: Writer.Allocating = .init(arena);
    const w = &out.writer;
    try w.print(
        \\/* Generated by tools/gen_qs_constants.zig. Do not edit. */
        \\
        \\/* omega = 0x{x:0>2}, delta = 0x{x:0>2}, gamma = 0x{x:0>2} in GF(2^8) */
        \\/* Coordinate k of a byte in the basis omega^(k & 1) delta^((k >> 1) & 1) gamma^(k >> 2): the parity of the byte masked with this. */
        \\static const uint8_t qs_tower_rows[8] = {{
    , .{ t.omega, t.delta, t.gamma });
    for (t.rows, 0..) |r, i| try w.print("{s} 0x{x:0>2}", .{ if (i > 0) "," else "", r });
    try w.writeAll(" };\n\n");
    const fields = [3]Field{ try field(128, t), try field(192, t), try field(256, t) };

    try w.writeAll("/* Indexed by lambda / 64 - 2, zero past lambda. */\n");
    try w.print("static const uint64_t qs_const[3][{d}][4] = {{\n", .{names.len});
    for (fields) |f| {
        try w.writeAll("    {\n");
        for (f.consts, names) |x, name| {
            try w.writeAll("        ");
            try writeElem(w, x);
            try w.print(", /* {s} */\n", .{name});
        }
        try w.writeAll("    },\n");
    }
    try w.writeAll("};\n");
    for (names, 0..) |name, i| {
        var upper: [8]u8 = undefined;
        std.ascii.upperString(upper[0..name.len], name);
        try w.print("#define QS_{s} {d}\n", .{ upper[0..name.len], i });
    }
    try w.writeAll("static const uint64_t qs_conjugates[3][8][8][4] = {\n");
    for (fields) |f| {
        try w.writeAll("    {\n");
        for (f.conj) |row| try writeRow(w, row);
        try w.writeAll("    },\n");
    }
    try w.writeAll("};\nstatic const uint64_t qs_pair_bits[3][4][8][4] = {\n");
    for (fields) |f| {
        try w.writeAll("    {\n");
        for (f.pair_bits) |row| try writeRow(w, row);
        try w.writeAll("    },\n");
    }
    try w.writeAll("};\n");
    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = args[1], .data = out.written() });
}
