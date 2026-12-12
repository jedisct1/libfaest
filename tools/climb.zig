//! Hill climbing on the instruction order of the in-place AVX-512 Keccak round on eight states.
//! Usage: zig run tools/climb.zig -- [cpu] [seconds] [seed]; clear improvements are saved to best_x8_<cpu>.json.

const std = @import("std");
const Io = std.Io;
const Writer = Io.Writer;
const asm_x8 = @import("keccak_x8_asm.zig");
const Round = asm_x8.Round;

const rcs = [24]u64{
    0x1,                0x8082,             0x800000000000808a, 0x8000000080008000,
    0x808b,             0x80000001,         0x8000000080008081, 0x8000000000008009,
    0x8a,               0x88,               0x80008009,         0x8000000a,
    0x8000808b,         0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x800a,             0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x80000001,         0x8000000080008008,
};

const harness =
    \\#include <stdio.h>
    \\#include <stdint.h>
    \\#include <string.h>
    \\#include <x86intrin.h>
    \\extern void (*const fns[])(void*); extern const int nf;
    \\static char ctx[4096] __attribute__((aligned(64))), ref[4096] __attribute__((aligned(64)));
    \\int main(){ unsigned x; static uint64_t best[1024]; for(int f=0;f<nf;f++) best[f]=~0ull;
    \\ for(int f=0;f<nf;f++){ for(int i=0;i<4096;i++) ctx[i]=(char)(i*i*7+i); fns[f](ctx); if(f==0) memcpy(ref,ctx,1600); else if(memcmp(ref,ctx,1600)) best[f]=1; }
    \\ for(int r=0;r<40;r++) for(int f=0;f<nf;f++){ uint64_t t=__rdtscp(&x); for(int i=0;i<20;i++) fns[f](ctx); t=__rdtscp(&x)-t; if(best[f]!=1&&t<best[f]) best[f]=t; }
    \\ for(int f=0;f<nf;f++) printf("%.1f\n", best[f]==1?1e9:best[f]/20.0); }
    \\
;

fn func(w: *Writer, round: Round, i: usize, order: []const u8) !void {
    try w.print(".globl f{d}\n.p2align 6\nf{d}:\n", .{ i, i });
    try w.writeAll("push %rbx\npush %rbp\npush %r12\npush %r13\npush %r14\npush %r15\nlea RC(%rip),%rbp\nmov $6,%r15d\n");
    for (0..25) |j| try w.print("vmovdqu64 {d}(%rdi),%zmm{d}\n", .{ 64 * j, j });
    try w.writeAll(".p2align 6\n1:\n");
    for (0..4) |rnd| try round.emit(w, order, rnd, "%rbp", false);
    try w.writeAll("add $32,%rbp\ndec %r15d\njnz 1b\n");
    for (0..25) |j| try w.print("vmovdqu64 %zmm{d},{d}(%rdi)\n", .{ j, 64 * j });
    try w.writeAll("pop %r15\npop %r14\npop %r13\npop %r12\npop %rbp\npop %rbx\nret\n");
}

fn writeAsm(w: *Writer, round: Round, orders: []const []const u8) !void {
    try w.writeAll(".text\n");
    for (orders, 0..) |order, i| try func(w, round, i, order);
    try w.writeAll(".section .rodata\n.p2align 6\nRC:\n");
    for (rcs) |rc| try w.print(".quad 0x{x}\n", .{rc});
    try w.writeAll(".data\n.globl fns\n.p2align 3\nfns:\n");
    for (0..orders.len) |i| try w.print(".quad f{d}\n", .{i});
    try w.print(".globl nf\nnf:\n.long {d}\n.section .note.GNU-stack,\"\",@progbits\n", .{orders.len});
}

const Bench = struct {
    io: Io,
    gpa: std.mem.Allocator,
    round: Round,
    core: []const u8,
    dir: []const u8,
    v_s: []const u8,
    h_c: []const u8,
    h_o: []const u8,
    exe: []const u8,

    /// Measures each order in TSC ticks per permutation; an order whose output differs from orders[0] gets 1e9.
    fn evaluate(b: Bench, orders: []const []const u8, times: []f64) !void {
        const io = b.io;
        const cwd = Io.Dir.cwd();
        try cwd.createDirPath(io, b.dir);
        {
            var file = try cwd.createFile(io, b.v_s, .{});
            defer file.close(io);
            var buf: [4096]u8 = undefined;
            var fw = file.writer(io, &buf);
            try writeAsm(&fw.interface, b.round, orders);
            try fw.interface.flush();
        }
        cwd.access(io, b.h_o, .{}) catch |err| switch (err) {
            error.FileNotFound => {
                try cwd.writeFile(io, .{ .sub_path = b.h_c, .data = harness });
                try run(io, &.{ "clang", "-O2", "-march=znver4", "-fPIC", "-c", b.h_c, "-o", b.h_o });
            },
            else => return err,
        };
        try run(io, &.{ "gcc", "-no-pie", b.v_s, b.h_o, "-o", b.exe });

        var child = try std.process.spawn(io, .{ .argv = &.{ "taskset", "-c", b.core, b.exe }, .stdout = .pipe });
        defer child.kill(io);
        var buf: [256]u8 = undefined;
        var reader = child.stdout.?.readerStreaming(io, &buf);
        const out = try reader.interface.allocRemaining(b.gpa, .unlimited);
        defer b.gpa.free(out);
        if (!(try child.wait(io)).eql(.success)) return error.CommandFailed;
        var it = std.mem.tokenizeAny(u8, out, " \t\r\n");
        for (times) |*t| t.* = try std.fmt.parseFloat(f64, it.next() orelse return error.MissingTime);
    }
};

fn run(io: Io, argv: []const []const u8) !void {
    var child = try std.process.spawn(io, .{ .argv = argv });
    defer child.kill(io);
    if (!(try child.wait(io)).eql(.success)) return error.CommandFailed;
}

fn mutate(rng: std.Random, deps: []const asm_x8.Set, cur: []const u8, out: []u8) void {
    var o: std.ArrayList(u8) = .initBuffer(out);
    o.appendSliceAssumeCapacity(cur);
    const moves = [_]usize{ 1, 1, 2, 3, 5 };
    for (0..moves[rng.uintLessThan(usize, moves.len)]) |_| {
        const i = rng.uintLessThan(usize, o.items.len);
        const x = o.orderedRemove(i);
        var lo: usize = 0;
        var hi = o.items.len;
        for (o.items, 0..) |y, p| {
            if (deps[x].isSet(y)) lo = @max(lo, p + 1);
            if (deps[y].isSet(x)) hi = @min(hi, p);
        }
        const near = if (rng.float(f64) < 0.7)
            std.math.clamp((i + rng.uintAtMost(usize, 24)) -| 12, lo, hi)
        else
            rng.intRangeAtMost(usize, lo, hi);
        o.insertAssumeCapacity(near, x);
    }
}

fn save(io: Io, path: []const u8, time: f64, order: []const u8) !void {
    var file = try Io.Dir.cwd().createFile(io, path, .{});
    defer file.close(io);
    var buf: [1024]u8 = undefined;
    var fw = file.writer(io, &buf);
    const w = &fw.interface;
    try w.print("[{d:.1}, [", .{time});
    for (order, 0..) |op, i| try w.print("{s}{d}", .{ if (i == 0) "" else ", ", op });
    try w.writeAll("]]");
    try w.flush();
}

fn seconds(io: Io, since: Io.Timestamp) f64 {
    return @as(f64, @floatFromInt(since.untilNow(io, .awake).nanoseconds)) / std.time.ns_per_s;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const core = if (args.len > 1) args[1] else "4";
    const secs = if (args.len > 2) try std.fmt.parseFloat(f64, args[2]) else 600;
    var prng: std.Random.DefaultPrng = .init(@bitCast(if (args.len > 3) try std.fmt.parseInt(i64, args[3], 10) else 1));
    const rng = prng.random();

    const round: Round = try .init(gpa);
    defer round.deinit(gpa);
    const dir = try std.fmt.allocPrint(arena, "climb_x8_{s}", .{core});
    const bench: Bench = .{
        .io = io,
        .gpa = gpa,
        .round = round,
        .core = core,
        .dir = dir,
        .v_s = try std.fmt.allocPrint(arena, "{s}/v.s", .{dir}),
        .h_c = try std.fmt.allocPrint(arena, "{s}/h.c", .{dir}),
        .h_o = try std.fmt.allocPrint(arena, "{s}/h.o", .{dir}),
        .exe = try std.fmt.allocPrint(arena, "{s}/v", .{dir}),
    };
    const best_path = try std.fmt.allocPrint(arena, "best_x8_{s}.json", .{core});

    var stdout_buf: [256]u8 = undefined;
    var stdout: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const out = &stdout.interface;

    const n = round.ops.len;
    const cur = try arena.alloc(u8, n);
    for (cur, 0..) |*op, i| op.* = @intCast(i);
    var v: [32]f64 = undefined;
    try bench.evaluate(&.{ cur, cur }, v[0..2]);
    const pl = round.plan_lens;
    try out.print("{d} [{d}, {d}, {d}, {d}, {d}] [{d:.1}, {d:.1}]\n", .{ n, pl[0], pl[1], pl[2], pl[3], pl[4], v[0], v[1] });
    try out.flush();

    var cands: [32][]u8 = undefined;
    cands[0] = cur;
    cands[1] = cur;
    for (cands[2..]) |*cand| cand.* = try arena.alloc(u8, n);
    const t0: Io.Timestamp = .now(io, .awake);
    var last = t0;
    while (seconds(io, t0) < secs) {
        for (cands[2..]) |cand| mutate(rng, round.deps, cur, cand);
        try bench.evaluate(&cands, &v);
        const cv = @min(v[0], v[1]);
        const b = 2 + std.sort.argMin(f64, v[2..], {}, std.sort.asc(f64)).?;
        if (v[b] < cv + 0.5) {
            if (v[b] < cv - 1) {
                @memcpy(cur, cands[b]);
                try save(io, best_path, v[b], cur);
            } else if (rng.float(f64) < 0.3) @memcpy(cur, cands[b]);
        }
        if (seconds(io, last) > 30) {
            try out.print("{d:.0}s {d:.1}\n", .{ seconds(io, t0), cv });
            try out.flush();
            last = .now(io, .awake);
        }
    }
}
