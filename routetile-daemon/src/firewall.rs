//! 防火墙规则：把目标 cgroup 的出站 TCP 引到本地中继。
//!
//! 为什么必须用 nftables：eBPF 的 connect 钩子能在内核里改写目标地址，
//! 但改完之后用户态就拿不到「原始目标」了（钩子里没有可靠的关联键交给用户态）。
//! 只有 netfilter 的 NAT 重定向能保留原始目标，用户态再用
//! `SO_ORIGINAL_DST` 取回来。所以这里分工是：
//!   - eBPF：观测连接、上报给用户态（谁在连哪里）
//!   - nftables：把包引到中继
//!   - 中继：查规则、决定直连还是走代理、搬运字节

use anyhow::{Context, Result};
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use tracing::{debug, info, warn};

use crate::proxy_handler::SELF_MARK;
use routetile_core::config::InterceptScope;

/// 防火墙表名，删除和创建都用它。
const TABLE: &str = "routetile";

/// 重定向规则的持有者：活着的时候规则在，析构时自动清掉。
pub struct RedirectGuard {
    installed: bool,
}

impl RedirectGuard {
    /// 安装重定向规则。
    ///
    /// - `cgroup` 是 systemd cgroup v2 的路径（/sys/fs/cgroup/...）
    /// - `relay_port` 是本地中继监听的端口
    /// - `bypass` 是上游代理地址，避免把代理自己的流量又拐回来
    pub fn install(
        cgroup: &Path,
        relay_port: u16,
        bypass: &[SocketAddr],
        scope: InterceptScope,
    ) -> Result<Self> {
        let script = build_script(cgroup, relay_port, bypass, scope)?;

        // 先把上一次可能残留的表删掉，保证可重复执行
        let _ = run_nft("delete table inet routetile");

        debug!("生成的 nft 脚本:\n{}", script);

        apply_script(&script).with_context(|| {
            // 脚本不写进错误里：太长，日志和界面都读不下去；排查时看 debug 日志
            "安装 nftables 规则失败（脚本已写入 debug 日志）".to_string()
        })?;

        match scope {
            InterceptScope::All => info!("已安装重定向规则：全部程序（root 除外）-> 127.0.0.1:{}", relay_port),
            InterceptScope::Cgroup => info!(
                "已安装重定向规则：cgroup {} -> 127.0.0.1:{}",
                cgroup.display(),
                relay_port
            ),
        }

        Ok(Self { installed: true })
    }

    /// 手动卸掉规则（析构时也会调用）。
    pub fn remove(&mut self) {
        if !self.installed {
            return;
        }
        if let Err(e) = run_nft("delete table inet routetile") {
            warn!("清除 nftables 规则失败: {:#}", e);
        }
        self.installed = false;
    }
}

impl Drop for RedirectGuard {
    fn drop(&mut self) {
        self.remove();
    }
}

/// 生成 nft 脚本。
fn build_script(
    cgroup: &Path,
    relay_port: u16,
    bypass: &[SocketAddr],
    scope: InterceptScope,
) -> Result<String> {
    // 只管路由组时，要在规则里带 cgroup 限定；管全部进程就不带，整机生效
    let match_expr = match scope {
        InterceptScope::All => String::new(),
        InterceptScope::Cgroup => cgroup_match(cgroup)?,
    };

    let mut s = String::new();
    s.push_str("table inet routetile {\n");
    s.push_str("  chain out {\n");
    s.push_str("    type nat hook output priority -100;\n");

    // 1. 中继自己和上游代理的连接带着标记，直接放行（防回环的第一道保险）
    s.push_str(&format!("    meta mark {:#x} return\n", SELF_MARK));
    // 2. 回环流量不重定向
    s.push_str("    ip daddr 127.0.0.0/8 return\n");
    s.push_str("    ip6 daddr ::1 return\n");
    // 3. root 进程放行：守护进程以 root 运行，这条是第二道保险
    s.push_str("    meta skuid 0 return\n");
    // 4. 上游代理地址放行
    for addr in bypass {
        match addr {
            SocketAddr::V4(v4) => s.push_str(&format!(
                "    ip daddr {} tcp dport {} return\n",
                v4.ip(),
                v4.port()
            )),
            SocketAddr::V6(v6) => s.push_str(&format!(
                "    ip6 daddr {} tcp dport {} return\n",
                v6.ip(),
                v6.port()
            )),
        }
    }
    // 5. 目标 cgroup 的 TCP 全部引到中继。
    //    `redirect to :端口` 必须紧跟在传输协议匹配之后，否则 nft 会报
    //    "transport protocol mapping is only valid after transport protocol match"。
    //    我们只接管 TCP，所以这里固定匹配 tcp。
    s.push_str(&format!(
        "    meta l4proto tcp {}redirect to :{}\n",
        match_expr, relay_port
    ));

    s.push_str("  }\n");
    s.push_str("}\n");
    Ok(s)
}

/// 把 cgroup 路径翻译成 nft 的 `socket cgroupv2 level N "相对路径"` 匹配表达式。
fn cgroup_match(cgroup: &Path) -> Result<String> {
    let text = cgroup.to_string_lossy().to_string();
    let relative = text
        .strip_prefix("/sys/fs/cgroup")
        .unwrap_or(&text)
        .trim_matches('/');

    if relative.is_empty() {
        // 目标是整个 cgroup 根，等于匹配所有进程。
        // 只靠 mark 和 skuid 两道保险兜住，这里明确警告。
        warn!("cgroup 路径是根 cgroup，规则会作用于所有非 root 进程");
        return Ok(String::new());
    }

    let level = relative.split('/').count();
    Ok(format!(
        "socket cgroupv2 level {} \"{}\" ",
        level, relative
    ))
}

/// 用 `nft -f -` 一次性提交整个脚本，失败时整批回滚。
fn apply_script(script: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("无法启动 nft 命令，请先安装 nftables")?;

    child
        .stdin
        .as_mut()
        .context("无法写入 nft 标准输入")?
        .write_all(script.as_bytes())
        .context("写入 nft 脚本失败")?;

    let output = child.wait_with_output().context("等待 nft 执行失败")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("nft 执行失败: {}", stderr.trim());
    }

    Ok(())
}

fn run_nft(args: &str) -> Result<()> {
    let output = Command::new("nft")
        .args(args.split_whitespace())
        .output()
        .context("无法执行 nft 命令")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("nft {} 失败: {}", args, stderr.trim());
    }

    let _ = TABLE;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 用「用户+网络命名空间」里的 nft 做真实语法检查，不需要 root。
    ///
    /// 这条测试能抓住「redirect 前面缺协议匹配」这类只在真机上才暴露的错。
    /// 两种接管范围都要查一遍：全部接管是现在默认的做法。
    #[test]
    fn nft_脚本语法正确() {
        for scope in [InterceptScope::All, InterceptScope::Cgroup] {
            check_script(scope);
        }
    }

    fn check_script(scope: InterceptScope) {
        let script = build_script(
            Path::new("/sys/fs/cgroup/routetile"),
            12345,
            &["127.0.0.1:7897".parse().unwrap()],
            scope,
        )
        .expect("生成脚本失败");

        let mut child = match Command::new("unshare")
            .args(["-rn", "nft", "-c", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            // 环境不支持用户命名空间就跳过，别让测试假失败
            Err(_) => return,
        };

        child
            .stdin
            .as_mut()
            .expect("拿不到 stdin")
            .write_all(script.as_bytes())
            .expect("写入脚本失败");

        let output = child.wait_with_output().expect("等待 nft 失败");
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // unshare 本身没有权限时也不算脚本错
            if stderr.contains("unshare:") {
                return;
            }
            panic!(
                "nft 语法检查失败（{:?}）:\n{}\n脚本:\n{}",
                scope,
                stderr.trim(),
                script
            );
        }
    }

    #[test]
    fn cgroup_路径换算层级() {
        let expr = cgroup_match(Path::new(
            "/sys/fs/cgroup/user.slice/user-1000.slice/session-3.scope",
        ))
        .unwrap();
        assert_eq!(
            expr,
            "socket cgroupv2 level 3 \"user.slice/user-1000.slice/session-3.scope\" "
        );
    }

    #[test]
    fn 根_cgroup_不加限定() {
        assert_eq!(cgroup_match(Path::new("/sys/fs/cgroup")).unwrap(), "");
    }

    #[test]
    fn 脚本包含所有保险规则() {
        let script = build_script(
            Path::new("/sys/fs/cgroup/user.slice/app.slice"),
            12345,
            &["10.0.0.1:1080".parse().unwrap()],
            InterceptScope::Cgroup,
        )
        .unwrap();

        assert!(script.contains(&format!("meta mark {:#x} return", SELF_MARK)));
        assert!(script.contains("ip daddr 127.0.0.0/8 return"));
        assert!(script.contains("meta skuid 0 return"));
        assert!(script.contains("ip daddr 10.0.0.1 tcp dport 1080 return"));
        assert!(script.contains("socket cgroupv2 level 2 \"user.slice/app.slice\""));
        assert!(script.contains("redirect to :12345"));
    }

    #[test]
    fn 全部接管时不带_cgroup_限定但仍然有保险规则() {
        let script = build_script(
            Path::new("/sys/fs/cgroup/routetile"),
            12345,
            &["10.0.0.1:1080".parse().unwrap()],
            InterceptScope::All,
        )
        .unwrap();

        assert!(
            !script.contains("cgroupv2"),
            "接管全部进程时不该带 cgroup 限定:\n{script}"
        );
        // 防回环那几条一条都不能少
        assert!(script.contains(&format!("meta mark {:#x} return", SELF_MARK)));
        assert!(script.contains("ip daddr 127.0.0.0/8 return"));
        assert!(script.contains("meta skuid 0 return"));
        assert!(script.contains("ip daddr 10.0.0.1 tcp dport 1080 return"));
        assert!(script.contains("meta l4proto tcp redirect to :12345"));
    }
}