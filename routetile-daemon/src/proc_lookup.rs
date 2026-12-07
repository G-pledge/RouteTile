//! 找出「这条连接是谁发起的」。
//!
//! nftables 重定向后，中继接受连接拿到的对端是应用 socket 的本地端点；
//! 原始目标由 `SO_ORIGINAL_DST` / `IP_ORIGDSTADDR` 单独取回。查找步骤：
//!
//! 1. 从 `/proc/net/tcp*` 或 `/proc/net/udp*` 按本地和远端 IP、端口找到 socket inode 及所属 uid
//! 2. 「全部接管」模式下优先查最近命中的热 PID 缓存（浏览器所有网络来自同一个 NetworkService
//!    进程，命中只需 <0.2ms），未命中时再按 uid 过滤扫描 `/proc/<pid>/fd/*`

use routetile_core::config::InterceptScope;
use routetile_core::Protocol;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Mutex;

const RECENT_PID_CAP: usize = 24;

static RECENT_PIDS: Mutex<VecDeque<u32>> = Mutex::new(VecDeque::new());

fn recent_pids_snapshot() -> Vec<u32> {
    RECENT_PIDS
        .lock()
        .map(|q| q.iter().copied().collect())
        .unwrap_or_default()
}

fn remember_pid(pid: u32) {
    if let Ok(mut q) = RECENT_PIDS.lock() {
        if let Some(pos) = q.iter().position(|&p| p == pid) {
            q.remove(pos);
        }
        q.push_front(pid);
        if q.len() > RECENT_PID_CAP {
            q.pop_back();
        }
    }
}

/// 进程的展示与匹配信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// 进程名（`/proc/<pid>/comm`，最多 15 个字符）
    pub name: String,
    /// 可执行文件全路径（`/proc/<pid>/exe`，没有权限时是 None）
    pub exe: Option<String>,
    /// 父进程/祖先命令链（如 git、zsh、konsole），遇到桌面会话根进程时停止
    pub ancestors: Vec<String>,
}

const MAX_ANCESTOR_DEPTH: usize = 8;

/// 读进程名、可执行文件路径以及父进程/祖先命令链。
pub fn process_info(pid: u32) -> Option<ProcessInfo> {
    let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()?
        .trim()
        .to_string();

    if name.is_empty() {
        return None;
    }

    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| path.display().to_string());

    let ancestors = process_ancestors(pid);

    Some(ProcessInfo {
        name,
        exe,
        ancestors,
    })
}

/// 向上采集父进程链（例如 `git-remote-https -> git -> zsh -> konsole`），
/// 遇到系统/桌面根进程（如 `systemd`、`plasmashell`）即停止，避免桌面应用误继承桌面外壳。
pub fn process_ancestors(pid: u32) -> Vec<String> {
    let mut ancestors = Vec::new();
    let mut visited = vec![pid];
    let mut current = pid;

    for _ in 0..MAX_ANCESTOR_DEPTH {
        let Some(ppid) = parent_pid(current) else {
            break;
        };
        if ppid <= 1 || visited.contains(&ppid) {
            break;
        }
        visited.push(ppid);

        let Ok(raw_comm) = std::fs::read_to_string(format!("/proc/{ppid}/comm")) else {
            break;
        };
        let comm = raw_comm.trim();
        if comm.is_empty() || is_session_root(comm) {
            break;
        }

        let exe = std::fs::read_link(format!("/proc/{ppid}/exe"))
            .ok()
            .map(|p| p.display().to_string());

        match exe {
            Some(path) => {
                let clean = path.trim_end_matches(" (deleted)").to_string();
                let base = clean.rsplit('/').next().unwrap_or(&clean);
                if !base.eq_ignore_ascii_case(comm) && !ancestors.iter().any(|a| a == comm) {
                    ancestors.push(comm.to_string());
                }
                if !clean.is_empty() && !ancestors.iter().any(|a| a == &clean) {
                    ancestors.push(clean);
                }
            }
            None => {
                if !ancestors.iter().any(|a| a == comm) {
                    ancestors.push(comm.to_string());
                }
            }
        }

        current = ppid;
    }

    ancestors
}

fn parent_pid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_ppid_from_stat(&stat)
}

fn parse_ppid_from_stat(stat: &str) -> Option<u32> {
    // `/proc/<pid>/stat` 格式：`<pid> (<comm>) <state> <ppid> ...`
    // comm 本身可能含空格或括号，必须从右往左找最后一个 `)`。
    let after_comm = stat.rfind(')')?;
    let mut fields = stat[after_comm + 1..].split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

fn is_session_root(comm: &str) -> bool {
    matches!(
        comm,
        "systemd"
            | "init"
            | "plasmashell"
            | "kwin_wayland"
            | "kwin_x11"
            | "gnome-shell"
            | "sddm"
            | "gdm"
            | "gdm-session-wor"
            | "lightdm"
            | "dbus-daemon"
            | "dbus-broker"
    )
}

/// 找出持有这条 TCP 连接的进程，按本地和远端 IP、端口匹配 socket。
pub fn owner_of_connection(
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
    candidates: &[u32],
) -> Option<u32> {
    let entries = sockets_on_connection(local, remote);
    let inodes: Vec<u64> = entries.iter().map(|(inode, _)| *inode).collect();
    find_owner_in_candidates(&inodes, candidates)
}

/// 全机反查：优先查最近命中的热 PID 缓存，未命中再按 socket uid 过滤扫描 `/proc`。
pub fn owner_of_connection_anywhere(
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
) -> Option<u32> {
    let entries = sockets_on_connection(local, remote);
    find_owner_anywhere(&entries)
}

/// 找出持有这条 UDP 会话的进程。
///
/// UDP 套接字可能是已 connect 的（本地+远端都精确），也可能是未 connect 的
/// （远端为 0.0.0.0:0 / [::]:0，本地也可能是通配地址），且 Chrome / Go 等常使用
/// IPv6 双栈套接字发送 IPv4 UDP，因此按匹配精确度从高到低查找。
pub fn owner_of_udp_connection(
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
    candidates: &[u32],
) -> Option<u32> {
    let entries = sockets_on_udp_connection(local, remote);
    let inodes: Vec<u64> = entries.iter().map(|(inode, _)| *inode).collect();
    find_owner_in_candidates(&inodes, candidates)
}

/// 全机反查 UDP 会话的发起进程（同样带热 PID 缓存和 uid 过滤）。
pub fn owner_of_udp_connection_anywhere(
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
) -> Option<u32> {
    let entries = sockets_on_udp_connection(local, remote);
    find_owner_anywhere(&entries)
}

fn find_owner_in_candidates(inodes: &[u64], candidates: &[u32]) -> Option<u32> {
    if inodes.is_empty() {
        return None;
    }

    for pid in candidates {
        // 一个进程可能同时持有多个 socket，必须全部检查；只看第一个 socket
        // 会漏掉先建立了其它连接、随后又发起当前连接的程序。
        if holds_any(*pid, inodes) {
            return Some(*pid);
        }
    }

    None
}

fn find_owner_anywhere(socket_entries: &[(u64, u32)]) -> Option<u32> {
    if socket_entries.is_empty() {
        return None;
    }

    let inodes: Vec<u64> = socket_entries.iter().map(|(inode, _)| *inode).collect();
    let uids: Vec<u32> = socket_entries.iter().map(|(_, uid)| *uid).collect();

    // 1. 快速路径：优先查最近命中的热进程（浏览器等网络大户基本一次命中）
    let hot = recent_pids_snapshot();
    for &pid in &hot {
        if holds_any(pid, &inodes) {
            remember_pid(pid);
            return Some(pid);
        }
    }

    // 2. 慢路径：扫描 /proc，跳过热缓存已查过的和 uid 不符的系统进程
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return None;
    };

    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        if hot.contains(&pid) {
            continue;
        }
        // 只打开同 uid 进程的 fd 目录，直接跳过大量 root 后台进程
        if let Ok(meta) = entry.metadata() {
            if !uids.contains(&meta.uid()) {
                continue;
            }
        }

        if holds_any(pid, &inodes) {
            remember_pid(pid);
            return Some(pid);
        }
    }

    None
}

/// 在阻塞线程池里反查连接的归属进程（TCP / UDP 共用），避免阻塞异步转发线程。
pub async fn lookup_owner_async(
    protocol: Protocol,
    local: Option<SocketAddr>,
    remote: SocketAddr,
    intercept: InterceptScope,
    cgroup: PathBuf,
) -> (u32, Option<String>, Option<String>, Vec<String>) {
    let Some(local) = local else {
        return (0, None, None, Vec::new());
    };
    tokio::task::spawn_blocking(move || {
        let owner = match (protocol, intercept) {
            (Protocol::Tcp, InterceptScope::Cgroup) => {
                owner_of_connection(local, remote, &cgroup_pids(&cgroup))
            }
            (Protocol::Tcp, InterceptScope::All) => owner_of_connection_anywhere(local, remote),
            (Protocol::Udp, InterceptScope::Cgroup) => {
                owner_of_udp_connection(local, remote, &cgroup_pids(&cgroup))
            }
            (Protocol::Udp, InterceptScope::All) => owner_of_udp_connection_anywhere(local, remote),
        };
        match owner.and_then(process_info) {
            Some(info) => (owner.unwrap_or(0), Some(info.name), info.exe, info.ancestors),
            None => (0, None, None, Vec::new()),
        }
    })
    .await
    .unwrap_or((0, None, None, Vec::new()))
}

/// `/proc/net/tcp*` 里本地和远端 IP、端口都匹配的 `(inode, uid)`。
fn sockets_on_connection(
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
) -> Vec<(u64, u32)> {
    let mut results = Vec::new();

    if local.is_ipv4() != remote.is_ipv4() {
        return results;
    }

    let file = if remote.is_ipv4() {
        "/proc/net/tcp"
    } else {
        "/proc/net/tcp6"
    };

    let Ok(text) = std::fs::read_to_string(file) else {
        return results;
    };

    for line in text.lines().skip(1) {
        // sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }

        let Some((local_addr, local_port)) = parse_proc_endpoint(fields[1]) else {
            continue;
        };
        let Some((remote_addr, remote_port)) = parse_proc_endpoint(fields[2]) else {
            continue;
        };

        if local_addr != local.ip()
            || local_port != local.port()
            || remote_addr != remote.ip()
            || remote_port != remote.port()
        {
            continue;
        }

        if let (Ok(uid), Ok(inode)) = (fields[7].parse::<u32>(), fields[9].parse::<u64>()) {
            if inode != 0 {
                results.push((inode, uid));
            }
        }
    }

    results
}

/// `/proc/net/udp*` 里匹配这条 UDP 会话的 `(inode, uid)`（精确匹配优先于未 connect / 通配匹配）。
fn sockets_on_udp_connection(
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
) -> Vec<(u64, u32)> {
    if local.is_ipv4() != remote.is_ipv4() {
        return Vec::new();
    }

    // IPv4 UDP 可能是普通 v4 socket，也可能是双栈 IPv6 socket 发出的，所以同时查 udp 和 udp6
    let files: &[&str] = if remote.is_ipv4() {
        &["/proc/net/udp", "/proc/net/udp6"]
    } else {
        &["/proc/net/udp6"]
    };

    let mut exact = Vec::new();
    let mut connected_any_local = Vec::new();
    let mut unconnected_exact_local = Vec::new();
    let mut unconnected_any_local = Vec::new();

    for file in files {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };

        for line in text.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }

            let Some((local_addr, local_port)) = parse_proc_endpoint(fields[1]) else {
                continue;
            };
            if local_port != local.port() {
                continue;
            }
            let Some((remote_addr, remote_port)) = parse_proc_endpoint(fields[2]) else {
                continue;
            };
            let (Ok(uid), Ok(inode)) = (fields[7].parse::<u32>(), fields[9].parse::<u64>()) else {
                continue;
            };
            if inode == 0 {
                continue;
            }

            let local_exact = ip_equals_or_mapped(local_addr, local.ip());
            let local_any = local_addr.is_unspecified();
            let remote_exact =
                remote_port == remote.port() && ip_equals_or_mapped(remote_addr, remote.ip());
            let remote_unconnected = remote_port == 0 && remote_addr.is_unspecified();

            if local_exact && remote_exact {
                exact.push((inode, uid));
            } else if local_any && remote_exact {
                connected_any_local.push((inode, uid));
            } else if local_exact && remote_unconnected {
                unconnected_exact_local.push((inode, uid));
            } else if local_any && remote_unconnected {
                unconnected_any_local.push((inode, uid));
            }
        }
    }

    if !exact.is_empty() {
        exact
    } else if !connected_any_local.is_empty() {
        connected_any_local
    } else if !unconnected_exact_local.is_empty() {
        unconnected_exact_local
    } else {
        unconnected_any_local
    }
}

/// 比较两个 IP 是否相等，并把 IPv4 映射的 IPv6 地址（`::ffff:a.b.c.d`）视作等价。
fn ip_equals_or_mapped(a: std::net::IpAddr, b: std::net::IpAddr) -> bool {
    normalize_ip(a) == normalize_ip(b)
}

fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        other => other,
    }
}

/// 解析 `/proc/net/tcp*` 的地址字段。内核按本机字节序输出地址分组。
fn parse_proc_endpoint(text: &str) -> Option<(std::net::IpAddr, u16)> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match address.len() {
        8 => {
            let value = u32::from_str_radix(address, 16).ok()?;
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(value.to_le_bytes()))
        }
        32 => {
            let mut octets = [0; 16];
            for (chunk, output) in address
                .as_bytes()
                .as_chunks::<8>()
                .0
                .iter()
                .zip(octets.as_chunks_mut::<4>().0)
            {
                let chunk = std::str::from_utf8(chunk).ok()?;
                output.copy_from_slice(&u32::from_str_radix(chunk, 16).ok()?.to_le_bytes());
            }
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    Some((ip, port))
}

/// 这个进程是否持有这些 inode 中的任意一个。
fn holds_any(pid: u32, inodes: &[u64]) -> bool {
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return false;
    };

    for entry in entries.flatten() {
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };

        let text = target.to_string_lossy();
        let Some(inode) = text
            .strip_prefix("socket:[")
            .and_then(|rest| rest.strip_suffix(']'))
            .and_then(|digits| digits.parse::<u64>().ok())
        else {
            continue;
        };

        if inodes.contains(&inode) {
            return true;
        }
    }

    false
}

/// 路由组里的所有进程号。读不到就返回空表。
pub fn cgroup_pids(cgroup: &std::path::Path) -> Vec<u32> {
    let path = cgroup.join("cgroup.procs");
    std::fs::read_to_string(path)
        .map(|text| {
            text.lines()
                .filter_map(|line| line.trim().parse::<u32>().ok())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn 能读到进程名和程序路径() {
        let info = process_info(std::process::id() as u32).expect("读不到自己的进程信息");
        assert!(!info.name.is_empty());
        assert!(info.exe.is_some(), "自己的 exe 应该读得到");
    }

    #[test]
    fn proc_tcp_ipv4_地址按内核字节序解析() {
        assert_eq!(
            parse_proc_endpoint("0100007F:01BB"),
            Some(("127.0.0.1".parse().unwrap(), 443))
        );
    }

    #[test]
    fn proc_tcp_ipv6_地址按四字节分组解析() {
        assert_eq!(
            parse_proc_endpoint("00000000000000000000000001000000:01BB"),
            Some(("::1".parse().unwrap(), 443))
        );
    }

    #[test]
    fn 不存在的进程返回_none() {
        assert!(process_info(4294967294).is_none());
    }

    /// 子进程先建立另一个连接，再验证仍能按目标连接的完整地址反查归属。
    #[test]
    fn 能按本地端口反查出进程号() {
        use std::io::Write;

        // 先起两个本地监听，子进程先连一个，再连目标；这样目标 socket
        // 不会是它 fd 列表里的第一个 socket。
        let first_listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("监听失败");
        let first_port = first_listener.local_addr().unwrap().port();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("监听失败");
        let port = listener.local_addr().unwrap().port();

        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(format!(
                "import socket,time,sys\n\
                 first=socket.create_connection(('127.0.0.1',{first_port}))\n\
                 s=socket.create_connection(('127.0.0.1',{port}))\n\
                 print(*s.getsockname(), *s.getpeername(), flush=True)\n\
                 time.sleep(5)"
            ))
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("起不了子进程");

        let _ = first_listener.accept().expect("第一个连接没连上来");
        let _ = listener.accept().expect("目标连接没连上来");

        let mut buf = [0u8; 64];
        let mut out = child.stdout.take().unwrap();
        let n = out.read(&mut buf).expect("读不到子进程输出");
        let fields: Vec<_> = String::from_utf8_lossy(&buf[..n])
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let local: std::net::SocketAddr = format!("{}:{}", fields[0], fields[1])
            .parse()
            .expect("解析本地地址失败");
        let remote: std::net::SocketAddr = format!("{}:{}", fields[2], fields[3])
            .parse()
            .expect("解析目标地址失败");

        let found = owner_of_connection(local, remote, &[child.id()]);
        assert_eq!(found, Some(child.id()), "本地端口反查失败");
        assert_eq!(
            owner_of_connection(
                local,
                std::net::SocketAddr::from(([127, 0, 0, 1], port.wrapping_add(1))),
                &[child.id()],
            ),
            None,
            "远端地址不同的连接不能误认成同一条"
        );

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::io::stdout().flush();
    }

    /// 「全部接管」模式那条路：不给候选进程，靠扫全机找。
    #[test]
    fn 不点名也能全机反查出进程号() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("监听失败");
        let port = listener.local_addr().unwrap().port();

        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(format!(
                "import socket,time\n\
                 s=socket.create_connection(('127.0.0.1',{port}))\n\
                 print(*s.getsockname(), *s.getpeername(), flush=True)\n\
                 time.sleep(5)"
            ))
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("起不了子进程");

        let (_, _) = listener.accept().expect("没连上来");

        let mut buf = [0u8; 64];
        let mut out = child.stdout.take().unwrap();
        let n = out.read(&mut buf).expect("读不到子进程输出");
        let fields: Vec<_> = String::from_utf8_lossy(&buf[..n])
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let local: std::net::SocketAddr = format!("{}:{}", fields[0], fields[1])
            .parse()
            .expect("解析本地地址失败");
        let remote: std::net::SocketAddr = format!("{}:{}", fields[2], fields[3])
            .parse()
            .expect("解析目标地址失败");

        assert_eq!(
            owner_of_connection_anywhere(local, remote),
            Some(child.id()),
            "全机反查失败"
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn udp_已连接与未连接套接字都能反查出进程号() {
        let server = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("UDP 监听失败");
        let port = server.local_addr().unwrap().port();

        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(format!(
                "import socket,time\n\
                 u1=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n\
                 u1.bind(('127.0.0.1', 0))\n\
                 u1.sendto(b'hi', ('127.0.0.1', {port}))\n\
                 u2=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n\
                 u2.connect(('127.0.0.1', {port}))\n\
                 u2.send(b'hi2')\n\
                 print(*u1.getsockname(), *u2.getsockname(), flush=True)\n\
                 time.sleep(5)"
            ))
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("起不了子进程");

        let mut buf = [0u8; 96];
        let mut out = child.stdout.take().unwrap();
        let n = out.read(&mut buf).expect("读不到子进程输出");
        let fields: Vec<_> = String::from_utf8_lossy(&buf[..n])
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let unconnected_local: std::net::SocketAddr =
            format!("{}:{}", fields[0], fields[1]).parse().unwrap();
        let connected_local: std::net::SocketAddr =
            format!("{}:{}", fields[2], fields[3]).parse().unwrap();
        let remote = std::net::SocketAddr::from(([127, 0, 0, 1], port));

        assert_eq!(
            owner_of_udp_connection(unconnected_local, remote, &[child.id()]),
            Some(child.id()),
            "未连接 UDP 套接字反查失败"
        );
        assert_eq!(
            owner_of_udp_connection_anywhere(connected_local, remote),
            Some(child.id()),
            "已连接 UDP 套接字全机反查失败"
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn stat_含空格括号的进程名也能正确解析父进程号() {
        let line = "4242 (Web Content (1)) S 1024 4242 4242 0 -1";
        assert_eq!(parse_ppid_from_stat(line), Some(1024));
    }

    #[test]
    fn 能沿父进程链查到启动它的上级命令() {
        let mut sh = std::process::Command::new("sh")
            .arg("-c")
            .arg("python3 -c 'import os,time; print(os.getpid(), flush=True); time.sleep(5)'; true")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("起不了 sh 子进程");

        let mut buf = [0u8; 32];
        let mut out = sh.stdout.take().unwrap();
        let n = out.read(&mut buf).expect("读不到孙进程 pid");
        let grandchild_pid: u32 = String::from_utf8_lossy(&buf[..n])
            .trim()
            .parse()
            .expect("解析孙进程 pid 失败");

        let info = process_info(grandchild_pid).expect("读不到孙进程信息");
        assert!(
            info.ancestors
                .iter()
                .any(|a| a.ends_with("/sh") || a.ends_with("/bash") || a.ends_with("/dash") || a == "sh"),
            "祖先链里应该包含上级 shell，实际: {:?}",
            info.ancestors
        );

        let _ = std::process::Command::new("kill")
            .args(["-9", &grandchild_pid.to_string()])
            .status();
        let _ = sh.kill();
        let _ = sh.wait();
    }
}
