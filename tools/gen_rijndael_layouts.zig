//! Prints the byte permutations of wide Rijndael on the AES instructions, for src/faest/fast/rijndael_layout.h.
//! Usage: zig run tools/gen_rijndael_layouts.zig

const std = @import("std");

fn layout(nb: usize) [32]usize {
    const shifts = [4]usize{ 0, 1, if (nb == 8) 3 else 2, if (nb == 8) 4 else 3 };
    var pre: [32]usize = @splat(0);
    for (0..2) |h| for (0..4) |a| for (0..4) |r| {
        // The AES round sends input column a, row r, to output column a - r of the same half.
        const ap = (a + 4 - r) % 4;
        if (h == 0 and ap >= nb - 4) continue;
        const col = if (h == 0) ap else nb - 4 + ap;
        const c = (col + shifts[r]) % nb;
        pre[16 * h + 4 * a + r] = (if (c < nb - 4) 4 * c else 16 + 4 * (c - (nb - 4))) + r;
    };
    return pre;
}

pub fn main(init: std.process.Init) !void {
    var buffer: [256]u8 = undefined;
    var stdout: std.Io.File.Writer = .init(.stdout(), init.io, &buffer);
    const w = &stdout.interface;
    for ([_]usize{ 6, 8 }) |nb| {
        try w.print("nb = {d}:", .{nb});
        for (layout(nb), 0..) |p, i| try w.print("{s} {d}", .{ if (i == 0) "" else ",", p });
        try w.writeAll("\n");
    }
    try w.flush();
}
