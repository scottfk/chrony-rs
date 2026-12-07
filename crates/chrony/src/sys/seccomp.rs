//! libseccomp, as `sys_linux.c` uses it.

use std::ffi::{CString, c_int, c_uint, c_void};

pub const ACT_KILL: u32 = 0;
pub const ACT_TRAP: u32 = 0x0003_0000;
pub const ACT_ALLOW: u32 = 0x7fff_0000;

/// `SCMP_CMP_EQ`.
const CMP_EQ: c_int = 4;

/// `struct scmp_arg_cmp`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct ArgCmp {
    arg: c_uint,
    op: c_int,
    datum_a: u64,
    datum_b: u64,
}

#[link(name = "seccomp")]
unsafe extern "C" {
    fn seccomp_init(def_action: u32) -> *mut c_void;
    fn seccomp_release(ctx: *mut c_void);
    fn seccomp_syscall_resolve_name(name: *const std::ffi::c_char) -> c_int;
    fn seccomp_rule_add_array(
        ctx: *mut c_void,
        action: u32,
        syscall: c_int,
        arg_cnt: c_uint,
        arg_array: *const ArgCmp,
    ) -> c_int;
    fn seccomp_load(ctx: *const c_void) -> c_int;
}

/// A filter being made (`scmp_filter_ctx`).
#[derive(Debug)]
pub struct Filter(*mut c_void);

impl Drop for Filter {
    /// `seccomp_release()`.
    fn drop(&mut self) {
        // SAFETY: made by seccomp_init().
        unsafe { seccomp_release(self.0) };
    }
}

/// `SCMP_SYS(name)`: the number of the system call, or the pseudo-syscall number
/// libseccomp gives a call this architecture doesn't have.
pub fn syscall(name: &str) -> c_int {
    let c = CString::new(name).expect("no NUL");
    // SAFETY: a valid C string.
    unsafe { seccomp_syscall_resolve_name(c.as_ptr()) }
}

impl Filter {
    /// `seccomp_init()`.
    pub fn new(default_action: u32) -> Option<Filter> {
        // SAFETY: plain call.
        let ctx = unsafe { seccomp_init(default_action) };
        (!ctx.is_null()).then_some(Filter(ctx))
    }

    /// `seccomp_rule_add()` with the arguments (number, value) that must be equal.
    pub fn rule_add(&mut self, action: u32, syscall: c_int, args_eq: &[(c_uint, u64)]) -> bool {
        let args: Vec<ArgCmp> =
            args_eq.iter().map(|&(arg, v)| ArgCmp { arg, op: CMP_EQ, datum_a: v, datum_b: 0 }).collect();
        // SAFETY: args has arg_cnt elements.
        unsafe { seccomp_rule_add_array(self.0, action, syscall, args.len() as c_uint, args.as_ptr()) >= 0 }
    }

    /// `seccomp_load()`.
    pub fn load(&self) -> bool {
        // SAFETY: a valid context.
        unsafe { seccomp_load(self.0) >= 0 }
    }
}
