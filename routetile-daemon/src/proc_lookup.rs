//! 找出「这条连接是谁发起的」。
//!
//! 被 nftables 重定向过来的连接，客户端地址是 `127.0.0.1:<原端口>`，
//! 端口保持不变。于是查法就很直接：
//!
//! 1. 从 `/proc/net/tcp` 找到本地端口对应的 socket inode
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

/// 谁在本地监听着/占着这个端口。找不到就 None。
pub fn owner_of_local_port(port: u16, candidates: &[u32]) -> Option<u32> {
    let inodes = inodes_on_port(port);
    if inodes.is_empty() {
        return None;
    }

    for pid in candidates {
        if let Some(inode) = socket_inode_of_pid(*pid) {
            if inodes.contains(&inode) {
                return Some(*pid);
            }
            continue;
        }

        // 一个进程可能持有多个 socket，逐个比
        if holds_any(*pid, &inodes) {
            return Some(*pid);
        }
    }

    None
}

/// 全机反查：不限定候选进程，扫所有进程的 fd 找谁拿着这个端口。
///
/// 「全部接管」模式下必须用这个——路由组里一个进程都没有，
/// 只扫组里的进程会永远查不到归属，界面上就全是问号。
pub fn owner_of_local_port_anywhere(port: u16) -> Option<u32> {
    let inodes = inodes_on_port(port);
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
        if holds_any(pid, &inodes) {
            return Some(pid);
        }
    }

    None
}

/// `/proc/net/tcp` 里本地端口等于 `port` 的那些 socket inode。
fn inodes_on_port(port: u16) -> Vec<u64> {
    let mut inodes = Vec::new();

    for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };

        for line in text.lines().skip(1) {
            // sl local_address rem_address st ... uid timeout inode
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }

            let Some((_, port_hex)) = fields[1].split_once(':') else {
                continue;
            };

            let Ok(local_port) = u16::from_str_radix(port_hex, 16) else {
                continue;
            };

            if local_port != port {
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

/// 某个进程第一个 socket 的 inode（够用了，大多数程序只有一个连接）。
fn socket_inode_of_pid(pid: u32) -> Option<u64> {
    let entries = std::fs::read_dir(format!("/proc/{pid}/fd")).ok()?;

    for entry in entries.flatten() {
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };

        let text = target.to_string_lossy();
        if let Some(inode) = text
            .strip_prefix("socket:[")
            .and_then(|rest| rest.strip_suffix(']'))
            .and_then(|digits| digits.parse::<u64>().ok())
        {
            return Some(inode);
        }
    }

    None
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
    fn 不存在的进程返回_none() {
        assert!(process_info(4294967294).is_none());
    }

    /// 起一个子进程去连一个端口，再从子进程的「本地端口」反查它自己。
    #[test]
    fn 能按本地端口反查出进程号() {
        use std::io::Write;

        // 先在本机起一个监听，子进程连它，然后一直挂着
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("监听失败");
        let port = listener.local_addr().unwrap().port();

        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(format!(
                "import socket,time,sys\n\
                 s=socket.create_connection(('127.0.0.1',{port}))\n\
                 print(s.getsockname()[1], flush=True)\n\
                 time.sleep(5)"
            ))
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("起不了子进程");

        let (_, _) = listener.accept().expect("没连上来");

        let mut buf = [0u8; 32];
        let mut out = child.stdout.take().unwrap();
        let n = out.read(&mut buf).expect("读不到子进程输出");
        let local_port: u16 = String::from_utf8_lossy(&buf[..n])
            .trim()
            .parse()
            .expect("解析端口失败");

        let found = owner_of_local_port(local_port, &[child.id()]);
        assert_eq!(found, Some(child.id()), "本地端口反查失败");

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
                 print(s.getsockname()[1], flush=True)\n\
                 time.sleep(5)"
            ))
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("起不了子进程");

        let (_, _) = listener.accept().expect("没连上来");

        let mut buf = [0u8; 32];
        let mut out = child.stdout.take().unwrap();
        let n = out.read(&mut buf).expect("读不到子进程输出");
        let local_port: u16 = String::from_utf8_lossy(&buf[..n])
            .trim()
            .parse()
            .expect("解析端口失败");

        assert_eq!(
            owner_of_local_port_anywhere(local_port),
            Some(child.id()),
            "全机反查失败"
        );

        let _ = child.kill();
        let _ = child.wait();
    }
}
