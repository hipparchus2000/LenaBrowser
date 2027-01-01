//! Renderer sandbox (slice 9).
//!
//! Screenshot/headless rendering runs in a child process
//! (`--render-worker`) that restricts itself before any page
//! code runs:
//!  - rlimits: CPU, address space, file size, open files,
//!    no core dumps;
//!  - PR_SET_NO_NEW_PRIVS;
//!  - seccomp denylist (x86_64): ptrace, mount, module
//!    loading, bpf, keyring, namespace escape, io_uring,
//!    reboot and friends return EPERM;
//!  - Landlock when the kernel offers it: read-only /etc,
//!    /usr, /lib*, read-write only the profile directory
//!    and /tmp.
//!
//! Honest limits: this is a denylist, not Chrome's allowlist
//! sandbox; the interactive window still renders in-process
//! (framebuffer IPC is the next slice); network is allowed
//! (a browser needs it) — SSRF/private-address policy is a
//! separate layer. Every layer reports whether it applied.

use std::path::Path;

#[derive(Debug, Default)]
pub struct SandboxReport {
    pub rlimits: bool,
    pub no_new_privs: bool,
    pub seccomp: bool,
    pub landlock: bool,
}

impl SandboxReport {
    pub fn summary(&self) -> String {
        format!(
            "rlimits={} no_new_privs={} seccomp={} landlock={}",
            self.rlimits, self.no_new_privs, self.seccomp,
            self.landlock
        )
    }
}

/// Apply restrictions in the current (worker) process.
/// `profile` is the only user directory left writable.
#[cfg(not(unix))]
pub fn restrict(_profile: &Path) -> SandboxReport {
    // Windows sandbox (AppContainer/job objects) is the
    // Windows-shell slice; until then the worker is a
    // separate process with no extra restriction, stated.
    SandboxReport::default()
}

#[cfg(unix)]
pub fn restrict(profile: &Path) -> SandboxReport {
    let mut report = SandboxReport::default();
    unsafe {
        report.rlimits = apply_rlimits();
        report.no_new_privs =
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0;
        report.landlock = apply_landlock(profile);
        report.seccomp = apply_seccomp();
    }
    report
}

#[cfg(unix)]
unsafe fn apply_rlimits() -> bool {
    fn set(resource: libc::__rlimit_resource_t, soft: u64) -> bool {
        let limit = libc::rlimit {
            rlim_cur: soft,
            rlim_max: soft,
        };
        unsafe { libc::setrlimit(resource, &limit) == 0 }
    }
    let cpu = set(libc::RLIMIT_CPU, 60);
    let mem = set(libc::RLIMIT_AS, 2 * 1024 * 1024 * 1024);
    let fsize = set(libc::RLIMIT_FSIZE, 64 * 1024 * 1024);
    let nofile = set(libc::RLIMIT_NOFILE, 256);
    let core = set(libc::RLIMIT_CORE, 0);
    cpu && mem && fsize && nofile && core
}

// ---- Landlock -------------------------------------------------
// Syscall numbers (generic): create_ruleset 444, add_rule
// 445, restrict_self 446. Access rights are ABI-versioned;
// we request the v1 set and mask by reported ABI.

#[cfg(unix)]
const LANDLOCK_CREATE_RULESET: libc::c_long = 444;
#[cfg(unix)]
const LANDLOCK_ADD_RULE: libc::c_long = 445;
#[cfg(unix)]
const LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
#[cfg(unix)]
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

#[cfg(unix)]
const FS_EXECUTE: u64 = 1 << 0;
#[cfg(unix)]
const FS_WRITE_FILE: u64 = 1 << 1;
#[cfg(unix)]
const FS_READ_FILE: u64 = 1 << 2;
#[cfg(unix)]
const FS_READ_DIR: u64 = 1 << 3;
#[cfg(unix)]
const FS_REMOVE_DIR: u64 = 1 << 4;
#[cfg(unix)]
const FS_REMOVE_FILE: u64 = 1 << 5;
#[cfg(unix)]
const FS_MAKE_CHAR: u64 = 1 << 6;
#[cfg(unix)]
const FS_MAKE_DIR: u64 = 1 << 7;
#[cfg(unix)]
const FS_MAKE_REG: u64 = 1 << 8;
#[cfg(unix)]
const FS_MAKE_SOCK: u64 = 1 << 9;
#[cfg(unix)]
const FS_MAKE_FIFO: u64 = 1 << 10;
#[cfg(unix)]
const FS_MAKE_BLOCK: u64 = 1 << 11;
#[cfg(unix)]
const FS_MAKE_SYM: u64 = 1 << 12;
#[cfg(unix)]
const FS_REFER: u64 = 1 << 13; // ABI 2
#[cfg(unix)]
const FS_TRUNCATE: u64 = 1 << 14; // ABI 3

#[cfg(unix)]
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
}

#[cfg(unix)]
#[repr(C)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[cfg(unix)]
unsafe fn landlock_add_path(
    ruleset_fd: i32,
    path: &Path,
    access: u64,
) -> bool {
    let Ok(cpath) = std::ffi::CString::new(
        path.as_os_str().as_encoded_bytes(),
    ) else {
        return false;
    };
    let fd = libc::open(
        cpath.as_ptr(),
        libc::O_PATH | libc::O_CLOEXEC,
    );
    if fd < 0 {
        return false;
    }
    let attr = PathBeneathAttr {
        allowed_access: access,
        parent_fd: fd,
    };
    let rc = libc::syscall(
        LANDLOCK_ADD_RULE,
        ruleset_fd,
        LANDLOCK_RULE_PATH_BENEATH,
        &attr as *const PathBeneathAttr,
        0u32,
    );
    libc::close(fd);
    rc == 0
}

#[cfg(unix)]
unsafe fn apply_landlock(profile: &Path) -> bool {
    // ABI version query: create_ruleset(NULL, 0, VERSION).
    let abi = libc::syscall(
        LANDLOCK_CREATE_RULESET,
        std::ptr::null::<RulesetAttr>(),
        0usize,
        1u32, // LANDLOCK_CREATE_RULESET_VERSION
    );
    if abi < 1 {
        return false;
    }
    let mut handled = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    if abi >= 2 {
        handled |= FS_REFER;
    }
    if abi >= 3 {
        handled |= FS_TRUNCATE;
    }
    let attr = RulesetAttr { handled_access_fs: handled };
    let ruleset_fd = libc::syscall(
        LANDLOCK_CREATE_RULESET,
        &attr as *const RulesetAttr,
        std::mem::size_of::<RulesetAttr>(),
        0u32,
    ) as i32;
    if ruleset_fd < 0 {
        return false;
    }
    let read_only = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR;
    let read_write = handled & !(FS_MAKE_CHAR | FS_MAKE_BLOCK);
    let _ = std::fs::create_dir_all(profile);
    let mut ok = true;
    for path in ["/etc", "/usr", "/lib", "/lib64", "/dev"] {
        // /dev needs write for /dev/null etc. via existing
        // fds; path rules cover new opens.
        let access = if path == "/dev" {
            read_only | FS_WRITE_FILE
        } else {
            read_only
        };
        if Path::new(path).exists() {
            ok &= landlock_add_path(
                ruleset_fd,
                Path::new(path),
                access,
            );
        }
    }
    // TLS trust store may live outside /etc (SSL_CERT_FILE
    // / SSL_CERT_DIR): allow those exact paths read-only.
    for var in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        if let Ok(path) = std::env::var(var) {
            let p = Path::new(&path);
            if p.exists() {
                let _ = landlock_add_path(
                    ruleset_fd, p, read_only);
                if let Some(parent) = p.parent() {
                    let _ = landlock_add_path(
                        ruleset_fd, parent, read_only);
                }
            }
        }
    }
    ok &= landlock_add_path(ruleset_fd, profile, read_write);
    ok &= landlock_add_path(
        ruleset_fd,
        Path::new("/tmp"),
        read_write,
    );
    if !ok {
        libc::close(ruleset_fd);
        return false;
    }
    let rc = libc::syscall(
        LANDLOCK_RESTRICT_SELF,
        ruleset_fd,
        0u32,
    );
    libc::close(ruleset_fd);
    rc == 0
}

// ---- Seccomp denylist (x86_64) --------------------------------

#[cfg(all(unix, target_arch = "x86_64"))]
unsafe fn apply_seccomp() -> bool {
    // BPF: verify arch, load syscall nr, deny listed, allow
    // the rest. Denylist is honest, not an allowlist.
    const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    // x86_64 syscall numbers denied to page code.
    const DENY: &[u32] = &[
        101, // ptrace
        165, // mount
        166, // umount2
        167, // swapon
        168, // swapoff
        169, // reboot
        170, // sethostname
        171, // setdomainname
        172, // iopl
        173, // ioperm
        174, // create_module
        175, // init_module
        176, // delete_module
        179, // quotactl
        246, // kexec_load
        272, // unshare
        298, // perf_event_open
        308, // setns
        310, // process_vm_readv
        311, // process_vm_writev
        313, // finit_module
        317, // seccomp (no stacking filters)
        320, // kexec_file_load
        321, // bpf
        323, // userfaultfd
        425, // io_uring_setup
        426, // io_uring_enter
        427, // io_uring_register
        428, // open_tree
        429, // move_mount
        430, // fsopen
        431, // fsconfig
        432, // fsmount
        433, // fspick
        442, // mount_setattr
        161, // chroot
        155, // pivot_root
        227, // clock_settime
        248, // add_key
        249, // request_key
        250, // keyctl
        // clone3 allowed: glibc thread spawn needs it and
        // does not fall back to clone on EPERM.
    ];

    let mut prog: Vec<SockFilter> = Vec::new();
    // arch = seccomp_data.arch (offset 4)
    prog.push(SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 4 });
    // if arch != x86_64 -> errno (jump over next insn)
    prog.push(SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_X86_64,
    });
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
    });
    // nr = seccomp_data.nr (offset 0)
    prog.push(SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: 0 });
    for &nr in DENY {
        prog.push(SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: nr,
        });
        prog.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        });
    }
    prog.push(SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    // PR_SET_SECCOMP = 22, SECCOMP_MODE_FILTER = 2.
    libc::prctl(22, 2, &fprog as *const SockFprog as usize, 0, 0)
        == 0
}

#[cfg(all(unix, not(target_arch = "x86_64")))]
unsafe fn apply_seccomp() -> bool {
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn report_summary_names_layers() {
        let r = super::SandboxReport {
            rlimits: true,
            no_new_privs: true,
            seccomp: false,
            landlock: false,
        };
        assert_eq!(
            r.summary(),
            "rlimits=true no_new_privs=true \
             seccomp=false landlock=false"
        );
    }
}
