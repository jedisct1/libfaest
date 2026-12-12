//! The in-place AVX-512 Keccak round on eight states, for gen_keccak_avx512.zig and climb.zig.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

pub const Set = std.StaticBitSet(128);

// rot[x][y]
const rot = [5][5]u8{
    .{ 0, 36, 3, 41, 18 },
    .{ 1, 44, 10, 45, 2 },
    .{ 62, 6, 43, 15, 61 },
    .{ 28, 55, 25, 21, 56 },
    .{ 27, 20, 39, 8, 14 },
};

fn a(x: usize, y: usize) u8 {
    return @intCast(x + 5 * y);
}

fn c(x: usize) u8 {
    return @intCast(25 + x);
}

const t0 = 30;
const t1 = 31;

pub const Op = struct {
    kind: Kind,
    /// The rotation of rol; for chi, which operand of a ^ (~b & c) is in dst.
    n: u8,
    dst: u8,
    /// The registers read, dst included when it is read.
    srcs: [3]u8,
    nsrcs: usize,

    const Kind = enum { mov, x3, x2, rol, chi, rc };

    fn init(kind: Kind, n: u8, dst: u8, srcs: []const u8) Op {
        var op: Op = .{ .kind = kind, .n = n, .dst = dst, .srcs = @splat(0), .nsrcs = srcs.len };
        @memcpy(op.srcs[0..srcs.len], srcs);
        return op;
    }
};

pub const Round = struct {
    ops: []const Op,
    /// For each op, the earlier ops it must stay after, false dependencies included.
    deps: []const Set,
    plan_lens: [5]usize,

    pub fn init(gpa: Allocator) !Round {
        var ops: std.ArrayList(Op) = .empty;
        defer ops.deinit(gpa);
        for (0..5) |x| {
            try ops.append(gpa, .init(.mov, 0, c(x), &.{a(x, 0)}));
            try ops.append(gpa, .init(.x3, 0, c(x), &.{ c(x), a(x, 1), a(x, 2) }));
        }
        for (0..5) |x| try ops.append(gpa, .init(.x3, 0, c(x), &.{ c(x), a(x, 3), a(x, 4) }));
        try ops.appendSlice(gpa, &.{
            .init(.rol, 1, t0, &.{c(1)}),      .init(.rol, 1, t1, &.{c(3)}),
            .init(.x2, 0, t0, &.{ t0, c(4) }), .init(.x2, 0, t1, &.{ t1, c(1) }),
            .init(.rol, 1, c(1), &.{c(0)}),    .init(.x2, 0, c(1), &.{ c(1), c(3) }),
            .init(.rol, 1, c(3), &.{c(2)}),    .init(.x2, 0, c(3), &.{ c(3), c(0) }),
            .init(.rol, 1, c(0), &.{c(4)}),    .init(.x2, 0, c(0), &.{ c(0), c(2) }),
        });
        const d = [5]u8{ t0, c(3), t1, c(0), c(1) };
        var plan_lens: [5]usize = undefined;
        for (0..5) |y| {
            const plan = try chiPlan(gpa, (2 * y) % 5);
            defer gpa.free(plan);
            plan_lens[y] = plan.len;
            var regs: [7]u8 = .{ 0, 0, 0, 0, 0, c(2), c(4) };
            for (regs[0..5], 0..) |*r, x| r.* = a((3 * y + x) % 5, x);
            for (0..5) |x| try ops.append(gpa, .init(.x2, 0, regs[x], &.{ regs[x], d[(3 * y + x) % 5] }));
            for (0..5) |x| {
                const n = rot[(3 * y + x) % 5][x];
                if (n != 0) try ops.append(gpa, .init(.rol, n, regs[x], &.{regs[x]}));
            }
            for (plan) |p| switch (p) {
                .mov => |m| try ops.append(gpa, .init(.mov, 0, regs[m.to], &.{regs[m.from]})),
                .chi => |ch| {
                    const s1 = regs[ch.srcs[if (ch.k == 0) 1 else 0]];
                    const s2 = regs[ch.srcs[if (ch.k == 2) 1 else 2]];
                    try ops.append(gpa, .init(.chi, ch.k, regs[ch.dst], &.{ regs[ch.dst], s1, s2 }));
                },
            };
            if (y == 0) try ops.append(gpa, .init(.rc, 0, regs[0], &.{regs[0]}));
        }

        const deps = try gpa.alloc(Set, ops.items.len);
        errdefer gpa.free(deps);
        var last_write: [32]?usize = @splat(null);
        var readers: [32]Set = @splat(.empty);
        for (ops.items, deps, 0..) |op, *e, j| {
            const srcs = op.srcs[0..op.nsrcs];
            e.* = readers[op.dst];
            for (srcs) |r| if (last_write[r]) |w| e.set(w);
            if (last_write[op.dst]) |w| e.set(w);
            for (srcs) |r| readers[r].set(j);
            last_write[op.dst] = j;
            readers[op.dst] = .empty;
        }
        return .{ .ops = try ops.toOwnedSlice(gpa), .deps = deps, .plan_lens = plan_lens };
    }

    pub fn deinit(r: Round, gpa: Allocator) void {
        gpa.free(r.ops);
        gpa.free(r.deps);
    }

    /// rc is the register that points to the round constants, and escape doubles the % for inline assembly.
    pub fn emit(r: Round, w: *Writer, order: []const u8, rnd: usize, rc: []const u8, escape: bool) Writer.Error!void {
        var zmm: [32]Zmm = undefined;
        for (&zmm, 0..) |*z, l| z.* = .{ .n = @intCast(l), .escape = escape };
        // The rounds run in place: every round moves lane (x, y) to column x, row x + 2 y.
        for (0..5) |x| for (0..5) |y| {
            var row = y;
            for (0..rnd) |_| row = (x + 2 * row) % 5;
            zmm[a(x, y)].n = a(x, row);
        };
        for (order) |i| {
            const op = r.ops[i];
            const d = zmm[op.dst];
            const s = op.srcs;
            switch (op.kind) {
                .mov => try w.print("vmovdqa64 {f},{f}\n", .{ zmm[s[0]], d }),
                .x3 => try w.print("vpternlogq $0x96,{f},{f},{f}\n", .{ zmm[s[2]], zmm[s[1]], d }),
                .x2 => try w.print("vpxorq {f},{f},{f}\n", .{ zmm[s[1]], d, d }),
                .rol => try w.print("vprolq ${d},{f},{f}\n", .{ op.n, zmm[s[0]], d }),
                .chi => try w.print("vpternlogq $0x{x},{f},{f},{f}\n", .{ chi_imm[op.n], zmm[s[2]], zmm[s[1]], d }),
                .rc => try w.print("vpxorq {d}({s}){s},{f},{f}\n", .{ 8 * rnd, rc, if (escape) "%{1to8%}" else "{1to8}", d, d }),
            }
        }
    }
};

const Zmm = struct {
    n: u8,
    escape: bool,

    pub fn format(z: Zmm, w: *Writer) Writer.Error!void {
        try w.print("{s}zmm{d}", .{ if (z.escape) "%%" else "%", z.n });
    }
};

// vpternlogq immediates for a ^ (~b & c), with operand k in dst and the other two, in order, in src2 and src3.
const chi_imm = [3]u8{ chiImm(0), chiImm(1), chiImm(2) };

fn chiImm(k: usize) u8 {
    var r: u8 = 0;
    for (0..8) |i| {
        const b = [3]u1{ @truncate(i >> 2), @truncate(i >> 1), @truncate(i) };
        const v: [3]u1 = switch (k) {
            0 => b,
            1 => .{ b[1], b[0], b[2] },
            else => .{ b[1], b[2], b[0] },
        };
        if (v[0] ^ (~v[1] & v[2]) == 1) r |= @as(u8, 1) << @intCast(i);
    }
    return r;
}

const PlanOp = union(enum) {
    mov: struct { from: u8, to: u8 },
    chi: struct { k: u8, dst: u8, srcs: [3]u8 },
};

// What registers 0-6 hold (0-4 the plane, 5-6 the temps): b0-b4 as 0-4, o0-o4 as 5-9, or empty.
const State = [7]u8;
const empty = 10;

/// Shortest list of chi and mov ops that leaves out[X] in the register that held b[X+off], using two temps.
fn chiPlan(gpa: Allocator, off: usize) ![]PlanOp {
    const Node = struct { state: State, depth: usize, parent: usize, op: PlanOp };
    const Search = struct {
        gpa: Allocator,
        nodes: std.ArrayList(Node) = .empty,
        seen: std.AutoHashMapUnmanaged(State, void) = .empty,

        fn push(s: *@This(), state: State, parent: usize, op: PlanOp) !void {
            if ((try s.seen.getOrPut(s.gpa, state)).found_existing) return;
            try s.nodes.append(s.gpa, .{ .state = state, .depth = s.nodes.items[parent].depth + 1, .parent = parent, .op = op });
        }
    };
    var search: Search = .{ .gpa = gpa };
    defer search.nodes.deinit(gpa);
    defer search.seen.deinit(gpa);

    var goal: [5]u8 = undefined;
    for (0..5) |x| goal[(x + off) % 5] = @intCast(5 + x);
    const start: State = .{ 0, 1, 2, 3, 4, empty, empty };
    try search.seen.put(gpa, start, {});
    try search.nodes.append(gpa, .{ .state = start, .depth = 0, .parent = undefined, .op = undefined });

    var i: usize = 0;
    while (i < search.nodes.items.len) : (i += 1) {
        const node = search.nodes.items[i];
        const st = node.state;
        if (std.mem.eql(u8, st[0..5], &goal)) {
            const plan = try gpa.alloc(PlanOp, node.depth);
            var j = i;
            for (0..plan.len) |k| {
                plan[plan.len - 1 - k] = search.nodes.items[j].op;
                j = search.nodes.items[j].parent;
            }
            return plan;
        }
        var done: [5]bool = @splat(false);
        for (st) |v| if (v >= 5 and v < empty) {
            done[v - 5] = true;
        };
        var needed: [5]bool = @splat(false);
        for (0..5) |x| if (!done[x]) for (0..3) |k| {
            needed[(x + k) % 5] = true;
        };
        const missing = for (0..5) |v| {
            if (needed[v] and std.mem.indexOfScalar(u8, &st, @intCast(v)) == null) break true;
        } else false;
        if (missing or node.depth > 11) continue;

        for (0..5) |x| {
            if (done[x]) continue;
            var srcs: [3]u8 = undefined;
            for (&srcs, 0..) |*s, j| s.* = @intCast(std.mem.indexOfScalar(u8, &st, @intCast((x + j) % 5)).?);
            for (0..3) |k| {
                for (st, 0..) |v, d| if (v == (x + k) % 5) {
                    var s = srcs;
                    s[k] = @intCast(d);
                    var ns = st;
                    ns[d] = @intCast(5 + x);
                    try search.push(ns, i, .{ .chi = .{ .k = @intCast(k), .dst = @intCast(d), .srcs = s } });
                };
            }
        }
        for (st, 0..) |v, s| {
            if (v == empty) continue;
            for (st, 0..) |u, d| {
                if (d == s or u == v) continue;
                if (u < 5 and needed[u] and std.mem.countScalar(u8, &st, u) == 1) continue;
                if (u >= 5 and u < empty) continue;
                var ns = st;
                ns[d] = v;
                try search.push(ns, i, .{ .mov = .{ .from = @intCast(s), .to = @intCast(d) } });
            }
        }
    }
    return error.NoPlan;
}
