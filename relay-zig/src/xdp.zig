//! The XDP programs. libbpf loads the ingress filter, as for relay-c:
//! its maps are defined in BTF, which a loader written here would have to parse.

const std = @import("std");
const linux = std.os.linux;
const sys = @import("sys.zig");
const net = @import("net.zig");

const Object = opaque {};
const Program = opaque {};

const Insn = extern struct {
    code: u8,
    regs: u8 = 0,
    off: i16 = 0,
    imm: i32 = 0,
};

// va_list is passed as a pointer on x86_64, the one target this relay runs on.
const PrintFn = *const fn (
    level: c_int,
    format: [*:0]const u8,
    args: *anyopaque,
) callconv(.c) c_int;

extern "bpf" fn libbpf_set_print(f: ?PrintFn) ?PrintFn;
extern "bpf" fn bpf_object__open_mem(
    buf: *const anyopaque,
    size: usize,
    opts: ?*const anyopaque,
) ?*Object;
extern "bpf" fn bpf_object__load(obj: *Object) c_int;
extern "bpf" fn bpf_object__close(obj: *Object) void;
extern "bpf" fn bpf_object__find_program_by_name(
    obj: *Object,
    name: [*:0]const u8,
) ?*Program;
extern "bpf" fn bpf_object__find_map_fd_by_name(obj: *Object, name: [*:0]const u8) c_int;
extern "bpf" fn bpf_program__fd(prog: *Program) c_int;
extern "bpf" fn bpf_prog_load(
    prog_type: c_int,
    name: [*:0]const u8,
    license: [*:0]const u8,
    insns: [*]const Insn,
    insn_cnt: usize,
    opts: ?*const anyopaque,
) c_int;
extern "bpf" fn bpf_link_create(
    prog_fd: c_int,
    target_fd: c_int,
    attach_type: c_int,
    opts: ?*const anyopaque,
) c_int;
extern "bpf" fn bpf_map_update_elem(
    fd: c_int,
    key: *const anyopaque,
    value: *const anyopaque,
    flags: u64,
) c_int;

extern "c" fn vfprintf(stream: *anyopaque, format: [*:0]const u8, args: *anyopaque) c_int;
extern "c" var stderr: *anyopaque;

const BPF_PROG_TYPE_XDP = 6;
const BPF_XDP = 37;
const XDP_PASS = 2;
const LIBBPF_WARN = 0;

const sockfilter_o = @embedFile("sockfilter");

fn libbpfWarn(level: c_int, format: [*:0]const u8, args: *anyopaque) callconv(.c) c_int {
    return if (level == LIBBPF_WARN) vfprintf(stderr, format, args) else 0;
}

/// Iface is an interface with an XDP program on it.
/// Closing the link detaches the program.
pub const Iface = struct {
    ifindex: u32 = 0,
    link_fd: c_int = -1,
    prog_fd: c_int = -1,
    xsks_map_fd: c_int = -1,
    filter_map_fd: c_int = -1,
    /// Owns prog_fd and the map fds when set.
    obj: ?*Object = null,

    /// attachFilter loads underlay/ebpf/sockfilter.c, which redirects the
    /// frames addAddrPort names to the socket registerXsk names.
    pub fn attachFilter(name: []const u8) !Iface {
        _ = libbpf_set_print(libbpfWarn);
        var x: Iface = .{ .ifindex = try net.ifaceIndex(name) };
        x.obj = bpf_object__open_mem(sockfilter_o.ptr, sockfilter_o.len, null) orelse
            return sys.fromErrno(std.c._errno().*);
        errdefer x.close();
        _ = try sys.checkC(bpf_object__load(x.obj.?));
        const prog = bpf_object__find_program_by_name(x.obj.?, "bpf_sock_filter") orelse
            return error.FileNotFound;
        x.prog_fd = bpf_program__fd(prog);
        x.xsks_map_fd = bpf_object__find_map_fd_by_name(x.obj.?, "xsks_map");
        x.filter_map_fd = bpf_object__find_map_fd_by_name(x.obj.?, "sock_map_flt");
        if (x.xsks_map_fd < 0 or x.filter_map_fd < 0) return error.FileNotFound;
        try x.link();
        return x;
    }

    /// attachPass attaches a bare XDP_PASS, which is afxdp.NewTxInterface:
    /// mlx5 opens a queue's AF_XDP rings only in XDP mode, and without a
    /// program the bind succeeds and the driver never drains the TX ring.
    pub fn attachPass(name: []const u8) !Iface {
        _ = libbpf_set_print(libbpfWarn);
        var x: Iface = .{ .ifindex = try net.ifaceIndex(name) };
        const insns = [_]Insn{
            .{ .code = 0xb7, .imm = XDP_PASS }, // r0 = XDP_PASS
            .{ .code = 0x95 }, // exit
        };
        x.prog_fd = try sys.checkC(bpf_prog_load(
            BPF_PROG_TYPE_XDP,
            "afxdp_txpass",
            "GPL",
            &insns,
            insns.len,
            null,
        ));
        errdefer x.close();
        try x.link();
        return x;
    }

    /// link attaches through a BPF link rather than netlink: the program
    /// leaves the device when the fd closes, which includes a killed relay.
    fn link(x: *Iface) !void {
        x.link_fd = try sys.checkC(
            bpf_link_create(x.prog_fd, @intCast(x.ifindex), BPF_XDP, null),
        );
    }

    /// addAddrPort is afxdp.Interface.AddAddrPort. The key is sockfilter.c's addrPort:
    /// 16 bytes of address, the port in network order,
    /// the family as 4 or 6, and a byte of padding.
    pub fn addAddrPort(x: *const Iface, ip: [4]u8, port: u16) !void {
        var key: [20]u8 = @splat(0);
        key[0..4].* = ip;
        std.mem.writeInt(u16, key[16..18], port, .big);
        key[18] = 4;
        const value: u8 = 0;
        _ = try sys.checkC(bpf_map_update_elem(x.filter_map_fd, &key, &value, 0));
    }

    pub fn registerXsk(x: *const Iface, queue: u32, fd: linux.fd_t) !void {
        const value: u32 = @intCast(fd);
        _ = try sys.checkC(bpf_map_update_elem(x.xsks_map_fd, &queue, &value, 0));
    }

    pub fn close(x: *Iface) void {
        if (x.link_fd >= 0) _ = linux.close(x.link_fd);
        if (x.obj) |obj| {
            bpf_object__close(obj);
        } else if (x.prog_fd >= 0) {
            _ = linux.close(x.prog_fd);
        }
        x.* = .{};
    }
};
