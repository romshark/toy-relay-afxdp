//! Raw Linux syscall results as Zig errors. std.posix no longer wraps the
//! socket calls AF_XDP needs, so the relay calls std.os.linux directly.

const std = @import("std");
const linux = std.os.linux;

pub const Error = error{
    AccessDenied,
    PermissionDenied,
    AddressFamilyNotSupported,
    ProtocolNotSupported,
    OperationNotSupported,
    InvalidArgument,
    DeviceBusy,
    NoDevice,
    SystemResources,
    WouldBlock,
    Interrupted,
    FileNotFound,
    AlreadyExists,
    BadMessage,
    Unexpected,
};

pub fn check(rc: usize) Error!usize {
    return switch (linux.errno(rc)) {
        .SUCCESS => rc,
        .ACCES => error.AccessDenied,
        .PERM => error.PermissionDenied,
        .AFNOSUPPORT => error.AddressFamilyNotSupported,
        .PROTONOSUPPORT => error.ProtocolNotSupported,
        .OPNOTSUPP => error.OperationNotSupported,
        .INVAL => error.InvalidArgument,
        .BUSY => error.DeviceBusy,
        .NODEV, .NXIO => error.NoDevice,
        .NOMEM, .NOBUFS => error.SystemResources,
        .AGAIN => error.WouldBlock,
        .INTR => error.Interrupted,
        .NOENT => error.FileNotFound,
        .EXIST => error.AlreadyExists,
        .BADMSG => error.BadMessage,
        else => |e| {
            std.log.err("unexpected errno {t}", .{e});
            return error.Unexpected;
        },
    };
}

/// checkC is check for libbpf, which returns a negative errno as a c_int.
pub fn checkC(rc: c_int) Error!c_int {
    _ = try check(@bitCast(@as(isize, rc)));
    return rc;
}

/// fromErrno is the error for a C call that failed and set errno to e.
pub fn fromErrno(e: c_int) Error {
    _ = check(@bitCast(-@as(isize, e))) catch |err| return err;
    return error.Unexpected;
}

pub fn fd(rc: usize) Error!linux.fd_t {
    return @intCast(try check(rc));
}
