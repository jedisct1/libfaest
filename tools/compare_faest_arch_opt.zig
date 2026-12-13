//! Benchmarks libfaest against faest-arch-opt, the FAEST team's optimized code.
//! Usage, from the repository root: zig run tools/compare_faest_arch_opt.zig -- [samples]

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const cwd = Io.Dir.cwd();

    const args = try init.minimal.args.toSlice(arena);
    const samples = if (args.len > 1 and args[1].len > 0) args[1] else "100";
    const work_path = env(init, "WORK") orelse "tmp/compare";
    try cwd.createDirPath(io, work_path);
    const work = try cwd.realPathFileAlloc(io, work_path, arena);
    const pin: []const []const u8 = if (try onPath(init, "taskset")) &.{ "taskset", "-c", env(init, "CORE") orelse "2" } else &.{};

    var stdout_buffer: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writerStreaming(io, &stdout_buffer);
    const out = &stdout.interface;

    try step(out, "Building libfaest");
    const prefix = try std.fs.path.join(arena, &.{ work, "libfaest" });
    try run(io, .{ .argv = &.{ "zig", "build", "-Drelease", "-Dwith-benchmark", "--prefix", prefix } });

    const src = env(init, "FAEST_ARCH_OPT_DIR") orelse try std.fs.path.join(arena, &.{ work, "faest-arch-opt" });
    const have_src = if (cwd.statFile(io, src, .{})) |stat| stat.kind == .directory else |_| false;
    if (!have_src) {
        try step(out, "Cloning faest-arch-opt");
        try run(io, .{ .argv = &.{ "git", "clone", "--depth", "1", "https://github.com/faest-sign/faest-arch-opt.git", src } });
    }
    const bench = try std.fs.path.join(arena, &.{ src, "build_compare/test/bench" });
    cwd.access(io, bench, .{ .execute = true }) catch {
        try step(out, "Building faest-arch-opt");
        try run(io, .{ .argv = &.{ "meson", "setup", "build_compare", "--buildtype=release", "-Db_lto=true", "-Doptimization=3" }, .cwd = .{ .path = src }, .stdout = .ignore });
        try run(io, .{ .argv = &.{ "meson", "compile", "-C", "build_compare" }, .cwd = .{ .path = src }, .stdout = .ignore });
    };

    try step(out, "Running libfaest");
    const libfaest_path = try std.fs.path.join(arena, &.{ work, "libfaest.txt" });
    const libfaest_file = try cwd.createFile(io, libfaest_path, .{});
    defer libfaest_file.close(io);
    const benchmark = try std.fs.path.join(arena, &.{ prefix, "bin/faest-benchmark" });
    try run(io, .{ .argv = try std.mem.concat(arena, []const u8, &.{ pin, &.{ benchmark, "all", samples } }), .stdout = .{ .file = libfaest_file } });

    try step(out, "Running faest-arch-opt");
    var arch_opt: Io.Writer.Allocating = .init(arena);
    for ([_][]const u8{ "sign", "verify" }) |op| {
        const filter = try std.fmt.allocPrint(arena, "bench {s} - v3::*", .{op});
        const argv = try std.mem.concat(arena, []const u8, &.{ pin, &.{ bench, filter, "--benchmark-samples", samples } });
        const result = try std.process.run(arena, io, .{ .argv = argv });
        try extract(&arch_opt.writer, op, result.stdout);
    }
    try cwd.writeFile(io, .{ .sub_path = try std.fs.path.join(arena, &.{ work, "arch-opt.txt" }), .data = arch_opt.written() });

    const libfaest = try cwd.readFileAlloc(io, libfaest_path, arena, .unlimited);
    try out.print("\n{s}\n", .{std.mem.sliceTo(libfaest, '\n')});
    try printTable(arena, out, arch_opt.written(), libfaest);
    try out.print("(microseconds, means over {s} samples)\n", .{samples});
    try out.flush();
}

/// Turns the raw output of faest-arch-opt's benchmark into lines like "v3::faest_em_128_f sign 409.3 us".
pub fn extract(out: *Io.Writer, op: []const u8, raw: []const u8) !void {
    var name: []const u8 = "";
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "bench sign - v3::") or std.mem.startsWith(u8, line, "bench verify - v3::"))
            name = fields(4, line)[3];
        if (std.mem.startsWith(u8, line, "sign ") or std.mem.startsWith(u8, line, "verify ")) {
            // The mean and its unit start the next line.
            const mean = fields(2, lines.next() orelse break);
            try out.print("{s} {s} {s} {s}\n", .{ name, op, mean[0], mean[1] });
        }
    }
}

const Times = struct { sign: ?f64 = null, verify: ?f64 = null };
const Sets = std.array_hash_map.String(Times);

pub fn printTable(arena: Allocator, out: *Io.Writer, arch_opt: []const u8, libfaest: []const u8) !void {
    var theirs: Sets = .empty;
    var lines = std.mem.tokenizeScalar(u8, arch_opt, '\n');
    while (lines.next()) |line| {
        const f = fields(4, line);
        const name = try std.mem.replaceOwned(u8, arena, std.mem.cutPrefix(u8, f[0], "v3::") orelse f[0], "_", "");
        const value = std.fmt.parseFloat(f64, f[2]) catch continue;
        const us = if (std.mem.eql(u8, f[3], "ms")) value * 1000 else if (std.mem.eql(u8, f[3], "ns")) value / 1000 else value;
        try record(arena, &theirs, name, f[1], us);
    }

    // faestem128f sign median 186.28 us mean 190.12 us min ...: the mean is always in microseconds.
    var ours: Sets = .empty;
    lines = std.mem.tokenizeScalar(u8, libfaest, '\n');
    while (lines.next()) |line| {
        const f = fields(7, line);
        try record(arena, &ours, f[0], f[1], std.fmt.parseFloat(f64, f[6]) catch continue);
    }

    try out.print("{s:<12} {s:>12} {s:>12} {s:>8} {s:>12} {s:>12} {s:>8}\n", .{ "set", "theirs sign", "ours sign", "x", "theirs vrfy", "ours vrfy", "x" });
    for (ours.keys(), ours.values()) |set, our| {
        const their = theirs.get(set) orelse continue;
        const ts = their.sign orelse continue;
        const os = our.sign orelse continue;
        const tv = their.verify orelse 0;
        const ov = our.verify orelse 0;
        try out.print("{s:<12} {d:>12.1} {d:>12.1} {d:>8.2} {d:>12.1} {d:>12.1} {d:>8.2}\n", .{ set, ts, os, ts / os, tv, ov, tv / ov });
    }
}

fn record(arena: Allocator, sets: *Sets, name: []const u8, op: []const u8, value: f64) !void {
    const is_sign = std.mem.eql(u8, op, "sign");
    if (!is_sign and !std.mem.eql(u8, op, "verify")) return;
    const times = (try sets.getOrPutValue(arena, name, .{})).value_ptr;
    if (is_sign) times.sign = value else times.verify = value;
}

fn fields(comptime n: usize, line: []const u8) [n][]const u8 {
    var result: [n][]const u8 = @splat("");
    var it = std.mem.tokenizeAny(u8, line, " \t");
    for (&result) |*field| field.* = it.next() orelse break;
    return result;
}

fn env(init: std.process.Init, name: []const u8) ?[]const u8 {
    const value = init.environ_map.get(name) orelse return null;
    return if (value.len == 0) null else value;
}

fn onPath(init: std.process.Init, program: []const u8) !bool {
    var dirs = std.mem.splitScalar(u8, init.environ_map.get("PATH") orelse "", ':');
    while (dirs.next()) |dir| {
        const path = try std.fs.path.join(init.arena.allocator(), &.{ dir, program });
        Io.Dir.cwd().access(init.io, path, .{ .execute = true }) catch continue;
        return true;
    }
    return false;
}

fn step(out: *Io.Writer, what: []const u8) !void {
    try out.print("[+] {s}\n", .{what});
    try out.flush();
}

fn run(io: Io, options: std.process.SpawnOptions) !void {
    var child = try std.process.spawn(io, options);
    const term = try child.wait(io);
    if (!term.eql(.success)) std.process.fatal("{s} {f}", .{ options.argv[0], term });
}
