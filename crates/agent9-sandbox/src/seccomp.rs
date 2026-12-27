use std::collections::HashMap;
use std::io;

use crate::NetworkPolicy;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_RET_K: u16 = 0x06;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | 1;
const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const SOCK_STREAM: u32 = 1;

#[derive(Clone, Debug)]
pub struct PreparedSeccomp {
    filters: Vec<libc::sock_filter>,
}

impl PreparedSeccomp {
    pub fn for_policy(policy: &NetworkPolicy) -> io::Result<Option<Self>> {
        let filters = match policy {
            NetworkPolicy::Full => return Ok(None),
            NetworkPolicy::None => build_filter(false),
            NetworkPolicy::TcpPorts(ports) => {
                if ports.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "tcp_ports policy requires at least one allowed port",
                    ));
                }
                build_filter(true)
            }
        };
        Ok(Some(Self { filters }))
    }

    pub fn apply(&mut self) -> io::Result<()> {
        let mut prog = libc::sock_fprog {
            len: self.filters.len() as libc::c_ushort,
            filter: self.filters.as_mut_ptr(),
        };
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER as libc::c_ulong,
                &mut prog as *mut libc::sock_fprog as libc::c_ulong,
                0,
                0,
            )
        };
        if rc != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

fn build_filter(allow_tcp: bool) -> Vec<libc::sock_filter> {
    enum Item {
        Ins(u16, u32),
        Jmp(u32, usize, usize),
        Label(usize),
    }

    let l_next1 = 1usize;
    let l_next2 = 2usize;
    let l_sock = 3usize;
    let l_type = 4usize;
    let l_deny = 5usize;
    let l_allow = 6usize;
    let l_chk6 = 7usize;

    let mut items = vec![
        Item::Ins(BPF_LD_W_ABS, 0),
        Item::Jmp(libc::SYS_io_uring_setup as u32, l_deny, l_next1),
        Item::Label(l_next1),
        Item::Jmp(libc::SYS_socket as u32, l_sock, l_allow),
        Item::Label(l_sock),
        Item::Ins(BPF_LD_W_ABS, 16),
    ];
    if allow_tcp {
        items.push(Item::Jmp(AF_INET, l_type, l_chk6));
        items.push(Item::Label(l_chk6));
        items.push(Item::Ins(BPF_LD_W_ABS, 16));
        items.push(Item::Jmp(AF_INET6, l_type, l_allow));
        items.push(Item::Label(l_type));
        items.push(Item::Ins(BPF_LD_W_ABS, 24));
        items.push(Item::Ins(BPF_ALU_AND_K, 0x0f));
        items.push(Item::Jmp(SOCK_STREAM, l_allow, l_deny));
    } else {
        items.push(Item::Jmp(AF_INET, l_deny, l_next2));
        items.push(Item::Label(l_next2));
        items.push(Item::Jmp(AF_INET6, l_deny, l_allow));
    }
    items.push(Item::Label(l_deny));
    items.push(Item::Ins(BPF_RET_K, SECCOMP_RET_ERRNO_EPERM));
    items.push(Item::Label(l_allow));
    items.push(Item::Ins(BPF_RET_K, SECCOMP_RET_ALLOW));

    let mut labels: HashMap<usize, usize> = HashMap::new();
    let mut pc = 0usize;
    for it in &items {
        match it {
            Item::Label(id) => {
                labels.insert(*id, pc);
            }
            _ => pc += 1,
        }
    }

    let mut out = Vec::with_capacity(pc);
    for it in items {
        match it {
            Item::Label(_) => {}
            Item::Ins(code, k) => out.push(libc::sock_filter { code, jt: 0, jf: 0, k }),
            Item::Jmp(k, jt_label, jf_label) => {
                let jt_target = *labels.get(&jt_label).expect("label exists");
                let jf_target = *labels.get(&jf_label).expect("label exists");
                let next_pc = out.len() + 1;
                let jt_off = jt_target - next_pc;
                let jf_off = jf_target - next_pc;
                assert!(jt_off < 256 && jf_off < 256, "bpf jump offset overflow");
                out.push(libc::sock_filter {
                    code: BPF_JMP_JEQ_K,
                    jt: jt_off as u8,
                    jf: jf_off as u8,
                    k,
                });
            }
        }
    }
    out
}
