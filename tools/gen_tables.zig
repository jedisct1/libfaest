//! Writes src/faest/tables.c, the constant tables of the CRT step of FAEST v3.0.
//! Usage: zig run tools/gen_tables.zig -- <crt_tables.zig> <output.c>

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

const Set = struct { name: []const u8, lambda: usize, tau: usize, w_grind: usize, n_mult: usize };

const sets = [_]Set{
    .{ .name = "128s", .lambda = 128, .tau = 11, .w_grind = 7, .n_mult = 312 },
    .{ .name = "128f", .lambda = 128, .tau = 17, .w_grind = 8, .n_mult = 312 },
    .{ .name = "192s", .lambda = 192, .tau = 16, .w_grind = 12, .n_mult = 504 },
    .{ .name = "192f", .lambda = 192, .tau = 24, .w_grind = 8, .n_mult = 504 },
    .{ .name = "256s", .lambda = 256, .tau = 22, .w_grind = 6, .n_mult = 696 },
    .{ .name = "256f", .lambda = 256, .tau = 33, .w_grind = 8, .n_mult = 704 },
    .{ .name = "em_192s", .lambda = 192, .tau = 16, .w_grind = 8, .n_mult = 504 },
    .{ .name = "em_192f", .lambda = 192, .tau = 25, .w_grind = 8, .n_mult = 504 },
};

// F, G, W_tree and W_gate come from a search, so they are copied from crt_tables.zig.
const Tables = struct { f: []u64, g: []u64, w_tree: []u64, w_gate: []u64 };

// Polynomials over GF(2); @shlExact checks that no product overflows.
const Poly = u256;

fn words(bits: usize) usize {
    return (bits + 63) / 64;
}

fn degree(a: Poly) usize {
    return @bitSizeOf(Poly) - 1 - @clz(a);
}

fn mul(a: Poly, b: Poly) Poly {
    var r: Poly = 0;
    var rest = b;
    while (rest != 0) : (rest &= rest - 1) r ^= @shlExact(a, @intCast(@ctz(rest)));
    return r;
}

fn mod(a: Poly, m: Poly) Poly {
    var r = a;
    while (r != 0 and degree(r) >= degree(m)) r ^= m << @intCast(degree(r) - degree(m));
    return r;
}

fn irreducible(f: Poly) bool {
    var g: Poly = 2;
    while (2 * degree(g) <= degree(f)) : (g += 1) {
        if (mod(f, g) == 0) return false;
    }
    return true;
}

const Lift = struct { moduli: []u16, m_tree: []u64, w_crt: []u64 };

fn lift(arena: Allocator, lambda: usize, tau: usize, w_grind: usize) !Lift {
    const delta_bits = lambda - w_grind;
    const moduli = try arena.alloc(u16, tau);
    var f: Poly = 1;
    for (moduli, 0..) |*m, i| {
        const deg = delta_bits / tau + @intFromBool(i < delta_bits % tau);
        f = if (degree(f) == deg) f + 1 else @as(Poly, 1) << @intCast(deg);
        while (!irreducible(f)) f += 1;
        assert(degree(f) == deg);
        m.* = @intCast(f);
    }
    var product: Poly = 1;
    for (moduli) |m| product = mul(product, m);

    const dw = words(delta_bits);
    const w_crt = try arena.alloc(u64, lambda * dw);
    @memset(w_crt, 0);
    var column: usize = 0;
    for (moduli, 0..) |m, skip| {
        var others: Poly = 1;
        for (moduli, 0..) |o, i| {
            if (i != skip) others = mul(others, o);
        }
        var inverse: Poly = 1;
        var square = mod(others, m);
        for (1..degree(m)) |_| {
            square = mod(mul(square, square), m);
            inverse = mod(mul(inverse, square), m);
        }
        var lifted = mod(mul(others, inverse), product);
        for (0..degree(m)) |_| {
            var rest = lifted;
            while (rest != 0) : (rest &= rest - 1) {
                w_crt[@ctz(rest) * dw + column / 64] |= @as(u64, 1) << @intCast(column % 64);
            }
            column += 1;
            lifted = mod(@shlExact(lifted, 1), product);
        }
    }

    const m_tree = try arena.alloc(u64, words(delta_bits + 1));
    for (m_tree, 0..) |*word, i| word.* = @truncate(product >> @intCast(64 * i));
    return .{ .moduli = moduli, .m_tree = m_tree, .w_crt = w_crt };
}

// 8x8 blocks for gf2p8affineqb: byte 7 - i of block (o, g) is row 8 o + i, bits 8 g to 8 g + 7.
fn gfniBlocks(arena: Allocator, matrix: []const u64, out_bits: usize, in_bits: usize) ![]u64 {
    const in_bytes = (in_bits + 7) / 8;
    const blocks = try arena.alloc(u64, (out_bits + 7) / 8 * in_bytes);
    for (blocks, 0..) |*q, k| {
        const o = k / in_bytes;
        const g = k % in_bytes;
        q.* = 0;
        for (0..8) |i| {
            const r = 8 * o + i;
            if (r >= out_bits) break;
            const byte: u8 = @truncate(matrix[r * words(in_bits) + g / 8] >> @intCast(8 * (g % 8)));
            q.* |= @as(u64, byte) << @intCast(8 * (7 - i));
        }
    }
    return blocks;
}

// The same blocks for gfni_matvec10: (8 o8 + j, g) at (o8, g, j), zero past the last output byte.
fn gfniBlocksBy8(arena: Allocator, matrix: []const u64, out_bits: usize, in_bits: usize) ![]u64 {
    const in_bytes = (in_bits + 7) / 8;
    const out_bytes = (out_bits + 7) / 8;
    const blocks = try gfniBlocks(arena, matrix, out_bits, in_bits);
    const grouped = try arena.alloc(u64, (out_bytes + 7) / 8 * in_bytes * 8);
    for (grouped, 0..) |*q, k| {
        const o = k / (8 * in_bytes) * 8 + k % 8;
        q.* = if (o < out_bytes) blocks[o * in_bytes + (k / 8) % in_bytes] else 0;
    }
    return grouped;
}

// Byte offsets for the Four Russians lookups of linalg_generic.h, one per row o and nibble g.
fn m4rOffsets(arena: Allocator, matrix: []const u64, rows: usize, cols: usize) ![]u16 {
    const ng = (cols + 3) / 4;
    const offsets = try arena.alloc(u16, rows * ng);
    for (offsets, 0..) |*off, k| {
        const o = k / ng;
        const g = k % ng;
        const nibble = (matrix[o * words(cols) + g / 16] >> @intCast(4 * (g % 16))) & 0xf;
        off.* = @intCast(32 * (16 * g + nibble));
    }
    return offsets;
}

fn block(text: []const u8, name: []const u8) ![]const u8 {
    const head = "pub const t";
    var i: usize = 0;
    while (std.mem.findPos(u8, text, i, head)) |at| : (i = at + 1) {
        var rest = text[at + head.len ..];
        rest = std.mem.cutPrefix(u8, rest, "_") orelse rest;
        rest = std.mem.cutPrefix(u8, rest, name) orelse continue;
        rest = std.mem.cutPrefix(u8, rest, ": Tables = tables: {") orelse continue;
        const body, _ = std.mem.cut(u8, rest, "break :tables") orelse return error.Parse;
        return body;
    }
    return error.Parse;
}

fn table(arena: Allocator, body: []const u8, name: []const u8) ![]u64 {
    var buf: [64]u8 = undefined;
    const head = try std.fmt.bufPrint(&buf, "const {s} = [_]u64{{", .{name});
    _, const rest = std.mem.cut(u8, body, head) orelse return error.Parse;
    const list, _ = std.mem.cut(u8, rest, "};") orelse return error.Parse;
    var values: std.ArrayList(u64) = .empty;
    var i: usize = 0;
    while (std.mem.findPos(u8, list, i, "0x")) |at| {
        i = std.mem.findNonePos(u8, list, at + 2, "0123456789abcdef") orelse list.len;
        if (i > at + 2) try values.append(arena, try std.fmt.parseInt(u64, list[at + 2 .. i], 16));
    }
    return values.items;
}

fn emitArray(w: *Writer, comptime T: type, set: []const u8, name: []const u8, values: []const T) !void {
    const ctype, const per_line, const fmt = switch (T) {
        u64 => .{ "uint64_t", 4, " 0x{x:0>16}ULL," },
        u16 => .{ "uint16_t", 8, " 0x{x:0>4}," },
        else => @compileError("no C type for " ++ @typeName(T)),
    };
    try w.print("static const " ++ ctype ++ " t{s}_{s}[{d}] = {{\n", .{ set, name, values.len });
    var lines = std.mem.window(T, values, per_line, per_line);
    while (lines.next()) |line| {
        try w.writeAll("   ");
        for (line) |v| try w.print(fmt, .{v});
        try w.writeAll("\n");
    }
    try w.writeAll("};\n");
}

fn emitSet(arena: Allocator, w: *Writer, text: []const u8, s: Set) !void {
    const body = try block(text, s.name);
    var t: Tables = undefined;
    inline for (comptime std.meta.fieldNames(Tables)) |field| {
        @field(t, field) = try table(arena, body, field);
    }
    const delta_bits = s.lambda - s.w_grind;
    assert(t.f.len == s.n_mult * words(s.lambda));
    assert(t.g.len == s.n_mult * words(delta_bits));
    assert(t.w_tree.len == s.lambda * words(delta_bits));
    assert(t.w_gate.len == s.lambda * words(s.n_mult));
    const l = try lift(arena, s.lambda, s.tau, s.w_grind);

    inline for (comptime std.meta.fieldNames(Tables)) |field| {
        try emitArray(w, u64, s.name, field, @field(t, field));
    }
    try emitArray(w, u64, s.name, "w_crt", l.w_crt);
    try emitArray(w, u64, s.name, "m_tree", l.m_tree);
    try emitArray(w, u16, s.name, "moduli", l.moduli);
    const gfni = [_]struct { []const u8, []const u64, usize, usize }{
        .{ "w_crt_gfni", l.w_crt, s.lambda, delta_bits },
        .{ "g_gfni", t.g, s.n_mult, delta_bits },
    };
    for (gfni) |m| try emitArray(w, u64, s.name, m[0], try gfniBlocks(arena, m[1], m[2], m[3]));
    const gfni8 = [_]struct { []const u8, []const u64, usize, usize }{
        .{ "f_gfni", t.f, s.n_mult, s.lambda },
        .{ "w_tree_gfni", t.w_tree, s.lambda, delta_bits },
        .{ "w_gate_gfni", t.w_gate, s.lambda, s.n_mult },
    };
    for (gfni8) |m| try emitArray(w, u64, s.name, m[0], try gfniBlocksBy8(arena, m[1], m[2], m[3]));
    try emitArray(w, u16, s.name, "w_crt_m4r", try m4rOffsets(arena, l.w_crt, delta_bits, delta_bits));
    try w.print(
        \\const faest_tables faest_tables_{0s} = {{
        \\    t{0s}_f, t{0s}_g, t{0s}_w_tree, t{0s}_w_gate, t{0s}_w_crt, t{0s}_m_tree, t{0s}_moduli,
        \\    t{0s}_w_crt_gfni, t{0s}_g_gfni, t{0s}_f_gfni, t{0s}_w_tree_gfni, t{0s}_w_gate_gfni,
        \\    t{0s}_w_crt_m4r,
        \\}};
        \\
    , .{s.name});
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) std.process.fatal("usage: gen_tables <crt_tables.zig> <output.c>", .{});

    const text = try std.Io.Dir.cwd().readFileAlloc(io, args[1], arena, .unlimited);
    var out: std.Io.Writer.Allocating = .init(arena);
    const w = &out.writer;
    try w.writeAll("/* Generated by tools/gen_tables.zig. Do not edit. */\n\n#include \"tables.h\"\n\n");
    for (sets, 0..) |s, i| {
        if (i > 0) try w.writeAll("\n");
        try emitSet(arena, w, text, s);
    }
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = args[2], .data = out.written() });
}
