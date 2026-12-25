#[cfg(target_os = "macos")]
use parking_lot::Mutex;
#[cfg(target_os = "macos")]
use std::collections::HashMap;
#[cfg(target_os = "macos")]
use std::net::IpAddr;
use std::net::SocketAddr;
#[cfg(target_os = "macos")]
use std::sync::OnceLock;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    /// Human-friendly display name (outer `.app` bundle name if inside an app bundle, otherwise binary basename).
    pub name: String,
    /// Full executable path resolved via Darwin `proc_pidpath` (e.g. `/Applications/Telegram.app/Contents/MacOS/Telegram`).
    pub path: String,
}

/// Extracts a clean display name from an executable path:
/// - `/Applications/Google Chrome.app/Contents/.../Google Chrome Helper` -> `"Google Chrome"`
/// - `/opt/homebrew/bin/curl` -> `"curl"`
pub fn display_name_from_path(path: &str) -> String {
    let trimmed = path.trim();
    if let Some(app_pos) = trimmed.find(".app/") {
        let prefix = &trimmed[..app_pos];
        if let Some(app_name) = prefix.rsplit('/').next() {
            if !app_name.is_empty() {
                return app_name.to_string();
            }
        }
    }
    trimmed
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(trimmed)
        .to_string()
}

/// Resolves the local process (`pid`, `name`, `path`) owning a client TCP source `SocketAddr` on macOS
/// in `< 0.3ms` with zero subprocess spawning via `sysctlbyname("net.inet.tcp.pcblist_n")` +
/// three-tier Darwin identity lookup (`proc_pidpath` -> `KERN_PROCARGS2` -> `proc_name`).
#[cfg(target_os = "macos")]
pub fn find_process_by_local_addr(local_peer: SocketAddr) -> Option<ProcessInfo> {
    let target_port = local_peer.port();
    if target_port == 0 {
        return None;
    }

    let pid = lookup_tcp_owner_pid_sysctl(local_peer)?;
    let (name, path) = resolve_pid_identity_cached(pid)?;
    Some(ProcessInfo {
        pid: pid as u32,
        name,
        path,
    })
}

#[cfg(not(target_os = "macos"))]
pub fn find_process_by_local_addr(_local_peer: SocketAddr) -> Option<ProcessInfo> {
    None
}

pub fn find_process_name_by_local_addr(local_peer: SocketAddr) -> Option<String> {
    find_process_by_local_addr(local_peer).map(|info| info.name)
}

#[cfg(target_os = "macos")]
fn pid_identity_cache() -> &'static Mutex<HashMap<i32, (String, String, Instant)>> {
    static CACHE: OnceLock<Mutex<HashMap<i32, (String, String, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::with_capacity(256)))
}

#[cfg(target_os = "macos")]
fn resolve_pid_identity_cached(pid: i32) -> Option<(String, String)> {
    if pid <= 0 {
        return None;
    }
    let now = Instant::now();
    {
        let mut cache = pid_identity_cache().lock();
        if let Some((cached_name, cached_path, ts)) = cache.get(&pid) {
            if now.saturating_duration_since(*ts) <= Duration::from_secs(20) {
                return Some((cached_name.clone(), cached_path.clone()));
            }
            cache.remove(&pid);
        }
    }

    // Three-tier lookup:
    // 1. `proc_pidpath`: fastest path lookup for live on-disk binaries.
    // 2. `sysctl([CTL_KERN, KERN_PROCARGS2, pid])`: recovers full exec path even when an app/CLI
    //    auto-updated in-place and unlinked the running process's vnode (where `proc_pidpath`
    //    returns `ENOENT`).
    // 3. `proc_name`: final fallback when full exec path is unavailable (e.g. `EPERM` non-root).
    let (name, path) = if let Some(p) = raw_proc_pidpath(pid).or_else(|| raw_sysctl_procargs2_path(pid)) {
        (display_name_from_path(&p), p)
    } else if let Some(n) = raw_proc_name(pid) {
        (n, String::new())
    } else {
        return None;
    };

    let mut cache = pid_identity_cache().lock();
    if cache.len() >= 512 {
        cache.retain(|_, (_, _, ts)| now.saturating_duration_since(*ts) <= Duration::from_secs(20));
    }
    cache.insert(pid, (name.clone(), path.clone(), now));
    Some((name, path))
}

#[cfg(target_os = "macos")]
fn raw_proc_pidpath(pid: i32) -> Option<String> {
    const MAX_PATH_LEN: usize = 4096;
    let mut buf = [0u8; MAX_PATH_LEN];
    let ret = unsafe {
        libc::proc_pidpath(
            pid,
            buf.as_mut_ptr() as *mut libc::c_void,
            MAX_PATH_LEN as u32,
        )
    };
    if ret <= 0 {
        return None;
    }
    let slice = &buf[..(ret as usize).min(MAX_PATH_LEN)];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let path = std::str::from_utf8(&slice[..end]).ok()?.trim().to_string();
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

/// Parses the NUL-terminated `exec_path` immediately following `argc: i32` in a Darwin
/// `KERN_PROCARGS2` buffer.
#[cfg(any(target_os = "macos", test))]
fn parse_procargs2_exec_path(raw: &[u8]) -> Option<String> {
    if raw.len() <= 4 {
        return None;
    }
    let rest = &raw[4..];
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let path = std::str::from_utf8(&rest[..end]).ok()?.trim();
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

#[cfg(target_os = "macos")]
fn raw_sysctl_procargs2_path(pid: i32) -> Option<String> {
    let mut mib: [libc::c_int; 3] = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut needed: libc::size_t = 0;
    let rc_len = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut needed,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc_len != 0 || needed <= 4 {
        return None;
    }
    // Cap allocation to avoid oversized buffers for processes with huge env blocks;
    // `exec_path` is always at byte offset 4 at the very start of the buffer.
    let mut size = needed.min(256 * 1024);
    let mut buf = vec![0u8; size];
    let rc_read = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc_read != 0 || size <= 4 || size > buf.len() {
        return None;
    }
    parse_procargs2_exec_path(&buf[..size])
}

#[cfg(target_os = "macos")]
fn raw_proc_name(pid: i32) -> Option<String> {
    extern "C" {
        fn proc_name(pid: libc::c_int, buffer: *mut libc::c_void, buffersize: u32) -> libc::c_int;
    }
    const MAX_NAME_LEN: usize = 256;
    let mut buf = [0u8; MAX_NAME_LEN];
    let ret = unsafe { proc_name(pid, buf.as_mut_ptr() as *mut libc::c_void, MAX_NAME_LEN as u32) };
    if ret <= 0 {
        return None;
    }
    let slice = &buf[..(ret as usize).min(MAX_NAME_LEN)];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let name = std::str::from_utf8(&slice[..end]).ok()?.trim().to_string();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Queries XNU `net.inet.tcp.pcblist_n` to find the `so_last_pid` of the TCP socket whose
/// local endpoint (`inp_laddr:inp_lport`) matches `local_peer`.
///
/// Verified Darwin `<netinet/in_pcb.h>` / `<sys/socketvar.h>` tagged record layout:
/// - Header `xinpgen`: `xig_len` at `0..4` (`u32` LE)
/// - Tagged items: `(xgn_len: u32 LE, xgn_kind: u32 LE)`
///   - `XSO_INPCB = 0x10` (`xinpcb_n`, len >= 80):
///     - `16..18`: `inp_fport` (`u16` BE)
///     - `18..20`: `inp_lport` (`u16` BE)
///     - `44`: `inp_vflag` (`0x01` = `INP_IPV4`, `0x02` = `INP_IPV6`)
///     - `64..80`: `inp_dependladdr` (IPv4 at `76..80`, IPv6 at `64..80`)
///   - `XSO_SOCKET = 0x01` (`xsocket_n`, len >= 76):
///     - `68..72`: `so_last_pid` (`i32` LE)
#[cfg(target_os = "macos")]
fn lookup_tcp_owner_pid_sysctl(local_peer: SocketAddr) -> Option<i32> {
    const MIB_NAME: &[u8] = b"net.inet.tcp.pcblist_n\0";
    const XSO_SOCKET: u32 = 0x01;
    const XSO_INPCB: u32 = 0x10;
    const INP_IPV4: u8 = 0x01;
    const INP_IPV6: u8 = 0x02;

    let mut needed: libc::size_t = 0;
    let rc_len = unsafe {
        libc::sysctlbyname(
            MIB_NAME.as_ptr() as *const libc::c_char,
            std::ptr::null_mut(),
            &mut needed,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc_len != 0 || needed < 24 {
        return None;
    }

    let mut alloc = needed.saturating_add(64 * 1024);
    let mut buf = vec![0u8; alloc];
    let rc_read = unsafe {
        libc::sysctlbyname(
            MIB_NAME.as_ptr() as *const libc::c_char,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut alloc,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc_read != 0 || alloc < 24 || alloc > buf.len() {
        return None;
    }

    let raw = &buf[..alloc];
    let raw_xig_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let xig_len = (raw_xig_len + 7) & !7;
    if raw_xig_len < 16 || xig_len >= raw.len() {
        return None;
    }

    let target_port = local_peer.port();
    let target_ip = local_peer.ip();

    let mut off = xig_len;
    let mut current_inpcb_matched = false;
    let mut fallback_port_only_pid: Option<i32> = None;
    let mut current_port_only_matched = false;

    while off + 8 <= raw.len() {
        let r_len = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize;
        let r_kind = u32::from_le_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]]);
        if r_len < 8 || off + r_len > raw.len() {
            break;
        }
        if r_len == raw_xig_len && r_kind == 0 {
            break;
        }

        let chunk = &raw[off..off + r_len];
        if r_kind == XSO_INPCB {
            current_inpcb_matched = false;
            current_port_only_matched = false;
            if chunk.len() >= 80 {
                let fport = u16::from_be_bytes([chunk[16], chunk[17]]);
                let lport = u16::from_be_bytes([chunk[18], chunk[19]]);
                if lport == target_port && fport != target_port {
                    current_port_only_matched = true;
                    let vflag = chunk[44];
                    current_inpcb_matched = match target_ip {
                        IpAddr::V4(v4) => {
                            let octs = v4.octets();
                            if vflag & INP_IPV4 != 0 {
                                chunk[76..80] == octs || chunk[76..80] == [0, 0, 0, 0]
                            } else if vflag & INP_IPV6 != 0 {
                                // Dual-stack IPv4-mapped IPv6 socket (`::ffff:a.b.c.d`)
                                chunk[64..76] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
                                    && chunk[76..80] == octs
                            } else {
                                false
                            }
                        }
                        IpAddr::V6(v6) => {
                            (vflag & INP_IPV6 != 0) && chunk[64..80] == v6.octets()
                        }
                    };
                }
            }
        } else if r_kind == XSO_SOCKET && chunk.len() >= 76 {
            if current_inpcb_matched || current_port_only_matched {
                let pid = i32::from_le_bytes([chunk[68], chunk[69], chunk[70], chunk[71]]);
                if pid > 0 {
                    if current_inpcb_matched {
                        return Some(pid);
                    }
                    if fallback_port_only_pid.is_none() {
                        fallback_port_only_pid = Some(pid);
                    }
                }
            }
            current_inpcb_matched = false;
            current_port_only_matched = false;
        }

        // XNU aligns every `xgen` structure in `pcblist_n` to 64-bit (`sizeof(uint64_t)`) boundaries!
        let step = (r_len + 7) & !7;
        off += step;
    }

    fallback_port_only_pid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_display_name_extraction() {
        assert_eq!(
            display_name_from_path(
                "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
            ),
            "Google Chrome"
        );
        assert_eq!(
            display_name_from_path("/Applications/Telegram.app/Contents/MacOS/Telegram"),
            "Telegram"
        );
        assert_eq!(display_name_from_path("/opt/homebrew/bin/curl"), "curl");
    }

    #[test]
    fn test_parse_procargs2_exec_path_and_self_lookup() {
        let mut fake_buf = Vec::new();
        fake_buf.extend_from_slice(&2i32.to_ne_bytes());
        fake_buf.extend_from_slice(b"/usr/local/bin/example-cli\0\0arg0\0");
        assert_eq!(
            parse_procargs2_exec_path(&fake_buf).as_deref(),
            Some("/usr/local/bin/example-cli")
        );
        assert_eq!(parse_procargs2_exec_path(&[0, 0, 0]), None);
        assert_eq!(parse_procargs2_exec_path(&[1, 0, 0, 0, 0]), None);

        #[cfg(target_os = "macos")]
        {
            let self_pid = std::process::id() as i32;
            let p2 = raw_sysctl_procargs2_path(self_pid);
            assert!(p2.is_some(), "KERN_PROCARGS2 must resolve current process path");
            let pn = raw_proc_name(self_pid);
            assert!(pn.is_some(), "proc_name must resolve current process name");
        }
    }
}
