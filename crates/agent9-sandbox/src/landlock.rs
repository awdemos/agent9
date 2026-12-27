use std::collections::BTreeSet;
use std::io;
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};

use crate::NetworkPolicy;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;
const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const ABI1_FS_MASK: u64 = (1 << 13) - 1;
const ABI2_FS_MASK: u64 = (1 << 14) - 1;
const ABI3_FS_MASK: u64 = (1 << 15) - 1;
const RO_DIR_ACCESS: u64 = ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;

const DEFAULT_RO_DIRS: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc/alternatives",
];
const DEFAULT_RO_FILES: &[&str] = &["/etc/ld.so.cache", "/dev/urandom"];

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: libc::c_int,
}

#[repr(C)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// Owns the parent-side Landlock fds until the child has been spawned.
/// Dropping closes them; the kernel gives the ruleset fd close-on-exec.
pub struct PreparedRuleset {
    pub ruleset_fd: RawFd,
    path_fds: Vec<RawFd>,
}

impl Drop for PreparedRuleset {
    fn drop(&mut self) {
        unsafe {
            for fd in self.path_fds.drain(..) {
                libc::close(fd);
            }
            libc::close(self.ruleset_fd);
        }
    }
}

fn handled_fs_mask(abi: u64) -> u64 {
    match abi {
        0 | 1 => ABI1_FS_MASK,
        2 => ABI2_FS_MASK,
        _ => ABI3_FS_MASK,
    }
}

fn open_path_fd(path: &Path) -> io::Result<RawFd> {
    let c = std::ffi::CString::new(path.as_os_str().to_string_lossy().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(fd) }
}

fn add_rule(
    ruleset_fd: RawFd,
    path_fds: &mut Vec<RawFd>,
    path: &Path,
    rw: bool,
    handled_mask: u64,
) -> io::Result<()> {
    let fd = open_path_fd(path)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let access = match (is_dir, rw) {
        (true, true) => handled_mask,
        (true, false) => handled_mask & RO_DIR_ACCESS,
        (false, true) => handled_mask & (ACCESS_FS_WRITE_FILE | ACCESS_FS_READ_FILE | ACCESS_FS_TRUNCATE),
        (false, false) => handled_mask & ACCESS_FS_READ_FILE,
    };
    let rule = PathBeneathAttr {
        allowed_access: access,
        parent_fd: fd,
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &rule as *const PathBeneathAttr,
            0u32,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    path_fds.push(fd);
    Ok(())
}

pub fn prepare_ruleset(
    allowed_root: &Path,
    extra_ro: &[PathBuf],
    extra_rw: &[PathBuf],
    network: &NetworkPolicy,
) -> io::Result<PreparedRuleset> {
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi <= 0 {
        return Err(io::Error::last_os_error());
    }
    let abi_num = abi as u64;
    let handled_mask = handled_fs_mask(abi_num);
    let handled_net = match network {
        NetworkPolicy::Full => 0,
        NetworkPolicy::None => {
            if abi_num >= 4 {
                LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
            } else {
                0
            }
        }
        NetworkPolicy::TcpPorts(_) => {
            if abi_num < 4 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "tcp_ports policy requires Landlock ABI >= 4",
                ));
            }
            LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
        }
    };
    let attr = RulesetAttr {
        handled_access_fs: handled_mask,
        handled_access_net: handled_net,
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = PreparedRuleset {
        ruleset_fd: ruleset_fd as RawFd,
        path_fds: Vec::new(),
    };

    let mut ro_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut ro_files: BTreeSet<PathBuf> = BTreeSet::new();
    for d in DEFAULT_RO_DIRS {
        if let Ok(c) = Path::new(d).canonicalize() {
            ro_dirs.insert(c);
        }
    }
    for f in DEFAULT_RO_FILES {
        if Path::new(f).exists()
            && let Ok(c) = Path::new(f).canonicalize()
        {
            ro_files.insert(c);
        }
    }
    for p in extra_ro {
        let c = p.canonicalize().map_err(|e| {
            io::Error::new(e.kind(), format!("extra_ro_paths {}: {e}", p.display()))
        })?;
        if c.is_dir() {
            ro_dirs.insert(c);
        } else {
            ro_files.insert(c);
        }
    }
    for p in extra_rw {
        let _ = p.canonicalize().map_err(|e| {
            io::Error::new(e.kind(), format!("extra_rw_paths {}: {e}", p.display()))
        })?;
    }

    let canon_root = allowed_root.canonicalize()?;
    add_rule(out.ruleset_fd, &mut out.path_fds, &canon_root, true, handled_mask)?;
    if Path::new("/dev/null").exists()
        && let Ok(c) = Path::new("/dev/null").canonicalize()
    {
        add_rule(out.ruleset_fd, &mut out.path_fds, &c, true, handled_mask)?;
    }
    for d in ro_dirs {
        add_rule(out.ruleset_fd, &mut out.path_fds, &d, false, handled_mask)?;
    }
    for f in ro_files {
        add_rule(out.ruleset_fd, &mut out.path_fds, &f, false, handled_mask)?;
    }
    for p in extra_rw {
        let c = p.canonicalize()?;
        add_rule(out.ruleset_fd, &mut out.path_fds, &c, true, handled_mask)?;
    }
    if let NetworkPolicy::TcpPorts(ports) = network {
        for port in ports {
            let rule = NetPortAttr {
                allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP,
                port: u64::from(*port),
            };
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    out.ruleset_fd,
                    LANDLOCK_RULE_NET_PORT,
                    &rule as *const NetPortAttr,
                    0u32,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(out)
}
