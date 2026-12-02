//! 找出「这条连接是谁发起的」。
//!
//! nftables 重定向后，中继接受连接拿到的对端是应用 socket 的本地端点；
//! 原始目标由 `SO_ORIGINAL_DST` 单独取回。因此按完整本地和远端端点查找：
//!
//! 1. 从 `/proc/net/tcp*` 按本地和远端 IP、端口找到 socket inode
//! 2. 在候选进程的 `/proc/<pid>/fd/*` 里找到谁持有这个 inode
//!
//! 候选进程分两种：
//! - 「只管路由组」模式下只扫组里的进程，很快
//! - 「全部接管」模式下整机都可能是发起者，只能扫所有进程的 fd，
//!   本机实测 3400 个 fd 约 10ms（Python 量），Rust 更快，够用

/// 进程的展示信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    /// 进程名（`/proc/<pid>/comm`，最多 15 个字符）
    pub name: String,
    /// 可执行文件全路径（`/proc/<pid>/exe`，没有权限时是 None）
    pub exe: Option<String>,
}

/// 读进程名和可执行文件路径。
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

    Some(ProcessInfo { name, exe })
}

/// 找出持有这条 TCP 连接的进程，按本地和远端 IP、端口匹配 socket。
pub fn owner_of_connection(
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
    candidates: &[u32],
) -> Option<u32> {
    let inodes = inodes_on_connection(local, remote);
    find_owner_in_candidates(&inodes, candidates)
}

/// 全机反查：不限定候选进程，扫所有进程的 fd 找谁持有这条 TCP 连接。
pub fn owner_of_connection_anywhere(
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
) -> Option<u32> {
    let inodes = inodes_on_connection(local, remote);
    find_owner_anywhere(&inodes)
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
    let inodes = inodes_on_udp_connection(local, remote);
    find_owner_in_candidates(&inodes, candidates)
}

/// 全机反查 UDP 会话的发起进程。
pub fn owner_of_udp_connection_anywhere(
    local: std::net::SocketAddr,
    remote: std::net::SocketAddr,
) -> Option<u32> {
    let inodes = inodes_on_udp_connection(local, remote);
    find_owner_anywhere(&inodes)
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

fn find_owner_anywhere(inodes: &[u64]) -> Option<u32> {
    if inodes.is_empty() {
        return None;
    }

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

        // 每个进程看一眼它的 fd 就能判定，命中就立刻返回
        if holds_any(pid, inodes) {
            return Some(pid);
        }
    }

    None
}

/// `/proc/net/tcp*` 里本地和远端 IP、端口都匹配的 socket inode。
fn inodes_on_connection(local: std::net::SocketAddr, remote: std::net::SocketAddr) -> Vec<u64> {
    let mut inodes = Vec::new();

    if local.is_ipv4() != remote.is_ipv4() {
        return inodes;
    }

    let files: &[&str] = if remote.is_ipv4() {
        &["/proc/net/tcp"]
    } else if remote.is_ipv6() {
        &["/proc/net/tcp6"]
    } else {
        return inodes;
    };

    for file in files {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };

        for line in text.lines().skip(1) {
            // sl local_address rem_address st ... uid timeout inode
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

            if let Ok(inode) = fields[9].parse::<u64>() {
                if inode != 0 {
                    inodes.push(inode);
                }
            }
        }
    }

    inodes
}

/// `/proc/net/udp*` 里匹配这条 UDP 会话的 socket inode（精确匹配优先于未 connect / 通配匹配）。
fn inodes_on_udp_connection(local: std::net::SocketAddr, remote: std::net::SocketAddr) -> Vec<u64> {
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
            let Ok(inode) = fields[9].parse::<u64>() else {
                continue;
            };
            if inode == 0 {
                continue;
            }

            let local_exact = ip_equals_or_mapped(local_addr, local.ip());
            let local_any = local_addr.is_unspecified();
            let remote_exact = remote_port == remote.port() && ip_equals_or_mapped(remote_addr, remote.ip());
            let remote_unconnected = remote_port == 0 && remote_addr.is_unspecified();

            if local_exact && remote_exact {
                exact.push(inode);
            } else if local_any && remote_exact {
                connected_any_local.push(inode);
            } else if local_exact && remote_unconnected {
                unconnected_exact_local.push(inode);
            } else if local_any && remote_unconnected {
                unconnected_any_local.push(inode);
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
                .chunks_exact(8)
                .zip(octets.chunks_exact_mut(4))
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
}
