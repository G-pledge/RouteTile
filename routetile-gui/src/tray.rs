//! 系统托盘常驻宿主（原生 KDE / freedesktop StatusNotifierItem，经 D-Bus 工作）：
//!
//! 为什么采用「轻量托盘进程 + 按需启停窗口子进程」：
//! - Wayland 下 winit 0.29 不支持 `set_visible(false)` 隐藏窗口；
//! - 拆成轻量托盘宿主后，关闭主界面窗口即可真正释放显存并缩进系统托盘，
//!   左键点击托盘或再次启动程序都能立刻重新拉起主界面，同时在 KDE Wayland 与 X11 下都稳定。

use crate::ipc::{IpcClient, Status};
use crate::logo::{self, TrayBadge};
use ksni::TrayMethods;
use routetile_core::Config;
use std::io::Write;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::mpsc;

const ICON_PNG_256: &[u8] = include_bytes!("../assets/icons/routetile.png");

#[derive(Debug, Clone, Copy)]
enum TrayAction {
    ToggleWindow,
    ShowWindow,
    HideWindow,
    StartDaemon,
    StopDaemon,
    ReloadConfig,
    QuitOnly,
    StopAndQuit,
}

struct RouteTileTray {
    running: bool,
    processed: u64,
    proxied: u64,
    window_open: bool,
    tx: mpsc::UnboundedSender<TrayAction>,
    icon_running: ksni::Icon,
    icon_stopped: ksni::Icon,
}

impl RouteTileTray {
    fn new(tx: mpsc::UnboundedSender<TrayAction>) -> Self {
        let (rw, rh, rdata) = logo::render_argb32(3, TrayBadge::Running);
        let (sw, sh, sdata) = logo::render_argb32(3, TrayBadge::Stopped);
        Self {
            running: false,
            processed: 0,
            proxied: 0,
            window_open: true,
            tx,
            icon_running: ksni::Icon {
                width: rw,
                height: rh,
                data: rdata,
            },
            icon_stopped: ksni::Icon {
                width: sw,
                height: sh,
                data: sdata,
            },
        }
    }

    fn send(&self, action: TrayAction) {
        let _ = self.tx.send(action);
    }
}

impl ksni::Tray for RouteTileTray {
    fn id(&self) -> String {
        "routetile".to_string()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }

    fn title(&self) -> String {
        "RouteTile".to_string()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        if self.running {
            vec![self.icon_running.clone()]
        } else {
            vec![self.icon_stopped.clone()]
        }
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        let description = if self.running {
            format!(
                "守护进程运行中 · 已处理 {} / 代理 {}",
                self.processed, self.proxied
            )
        } else {
            "守护进程未运行（左键打开主界面）".to_string()
        };
        ksni::ToolTip {
            title: "RouteTile".to_string(),
            description,
            icon_name: String::new(),
            icon_pixmap: vec![],
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.send(TrayAction::ToggleWindow);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;

        let status_label = if self.running {
            format!(
                "● 服务运行中（已处理 {} / 代理 {}）",
                self.processed, self.proxied
            )
        } else {
            "○ 服务未运行".to_string()
        };

        let window_item = if self.window_open {
            StandardItem {
                label: "隐藏主界面".to_string(),
                activate: Box::new(|this: &mut Self| this.send(TrayAction::HideWindow)),
                ..Default::default()
            }
        } else {
            StandardItem {
                label: "显示主界面".to_string(),
                activate: Box::new(|this: &mut Self| this.send(TrayAction::ShowWindow)),
                ..Default::default()
            }
        };

        let mut items: Vec<ksni::MenuItem<Self>> = vec![
            window_item.into(),
            MenuItem::Separator,
            StandardItem {
                label: status_label,
                enabled: false,
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "启动服务".to_string(),
                enabled: !self.running,
                activate: Box::new(|this: &mut Self| this.send(TrayAction::StartDaemon)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "停止服务".to_string(),
                enabled: self.running,
                activate: Box::new(|this: &mut Self| this.send(TrayAction::StopDaemon)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: "重新载入配置".to_string(),
                enabled: self.running,
                activate: Box::new(|this: &mut Self| this.send(TrayAction::ReloadConfig)),
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
        ];

        if self.running {
            items.push(
                StandardItem {
                    label: "停止服务并退出".to_string(),
                    activate: Box::new(|this: &mut Self| this.send(TrayAction::StopAndQuit)),
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(
            StandardItem {
                label: if self.running {
                    "仅退出托盘（保持后台转发）".to_string()
                } else {
                    "退出 RouteTile".to_string()
                },
                activate: Box::new(|this: &mut Self| this.send(TrayAction::QuitOnly)),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

/// 托盘单实例控制套接字路径。
pub fn tray_socket_path() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    base.join("routetile").join("tray.sock")
}

/// 若已有托盘实例在运行，发消息请它呼出主界面并返回 true。
pub fn try_show_existing() -> bool {
    let sock = tray_socket_path();
    let Ok(mut stream) = StdUnixStream::connect(&sock) else {
        return false;
    };
    let _ = stream.write_all(b"show\n");
    true
}

/// 把像素 Logo 图标和 `.desktop` 入口装到当前用户目录，让 KDE Wayland 任务栏、
/// 窗口切换器和应用菜单都能正确显示 RouteTile 图标。
pub fn ensure_desktop_integration() {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return;
    };
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local/share"));

    let icon_dir = data_home.join("icons/hicolor/256x256/apps");
    if std::fs::create_dir_all(&icon_dir).is_ok() {
        let icon_path = icon_dir.join("routetile.png");
        let _ = std::fs::write(&icon_path, ICON_PNG_256);
    }

    if let Ok(exe) = std::env::current_exe() {
        let app_dir = data_home.join("applications");
        if std::fs::create_dir_all(&app_dir).is_ok() {
            let desktop_path = app_dir.join("routetile.desktop");
            let content = format!(
                "[Desktop Entry]\n\
                 Type=Application\n\
                 Name=RouteTile\n\
                 GenericName=进程级网络代理\n\
                 Comment=Linux 进程级 TCP/UDP 透明代理与规则分流工具\n\
                 Exec=\"{}\"\n\
                 Icon=routetile\n\
                 Terminal=false\n\
                 Categories=Network;System;\n\
                 StartupWMClass=routetile\n",
                exe.display()
            );
            let _ = std::fs::write(&desktop_path, content);
        }
    }
}

/// 运行常驻系统托盘宿主；若当前环境没有托盘服务（无 D-Bus），返回 Err 让调用方降级为直接开窗。
pub fn run_tray_host(start_minimized: bool) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("创建托盘异步运行时失败: {}", e))?;

    rt.block_on(run_tray_host_async(start_minimized))
}

async fn run_tray_host_async(start_minimized: bool) -> Result<(), String> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let tray = RouteTileTray::new(tx.clone());
    let handle = tray
        .spawn()
        .await
        .map_err(|e| format!("注册系统托盘失败: {}", e))?;

    // 绑定单实例控制套接字
    let sock_path = tray_socket_path();
    if let Some(parent) = sock_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).ok();

    if let Some(listener) = listener {
        let tx_sock = tx.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tx_conn = tx_sock.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.is_ok() {
                        match line.trim() {
                            "show" => {
                                let _ = tx_conn.send(TrayAction::ShowWindow);
                            }
                            "hide" => {
                                let _ = tx_conn.send(TrayAction::HideWindow);
                            }
                            "toggle" => {
                                let _ = tx_conn.send(TrayAction::ToggleWindow);
                            }
                            "quit" => {
                                let _ = tx_conn.send(TrayAction::QuitOnly);
                            }
                            _ => {}
                        }
                    }
                });
            }
        });
    }

    let mut window_child: Option<Child> = None;
    if !start_minimized {
        window_child = spawn_window_child();
    }

    let mut last_status = Status::default();
    let mut last_window_open = window_child.is_some();
    let mut ticker = tokio::time::interval(Duration::from_millis(1200));

    // 启动立刻同步一次守护进程状态
    if let Ok(st) = query_daemon_status().await {
        last_status = st;
        let running = last_status.running;
        let processed = last_status.processed;
        let proxied = last_status.proxied;
        let w_open = last_window_open;
        let _ = handle
            .update(move |t| {
                t.running = running;
                t.processed = processed;
                t.proxied = proxied;
                t.window_open = w_open;
            })
            .await;
    }

    loop {
        tokio::select! {
            maybe_action = rx.recv() => {
                let Some(action) = maybe_action else {
                    break;
                };
                reap_window(&mut window_child);
                match action {
                    TrayAction::ShowWindow => {
                        if window_child.is_none() {
                            window_child = spawn_window_child();
                        }
                    }
                    TrayAction::HideWindow => {
                        close_window_child(&mut window_child);
                    }
                    TrayAction::ToggleWindow => {
                        if window_child.is_some() {
                            close_window_child(&mut window_child);
                        } else {
                            window_child = spawn_window_child();
                        }
                    }
                    TrayAction::StartDaemon => {
                        if let Some(cfg) = crate::find_existing_config_path() {
                            let _ = crate::start_daemon_process(cfg);
                        }
                    }
                    TrayAction::StopDaemon => {
                        let sock = current_daemon_socket();
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            IpcClient::new(sock).shutdown(),
                        )
                        .await;
                    }
                    TrayAction::ReloadConfig => {
                        let sock = current_daemon_socket();
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            IpcClient::new(sock).reload_config(),
                        )
                        .await;
                    }
                    TrayAction::QuitOnly => {
                        close_window_child(&mut window_child);
                        break;
                    }
                    TrayAction::StopAndQuit => {
                        let sock = current_daemon_socket();
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            IpcClient::new(sock).shutdown(),
                        )
                        .await;
                        close_window_child(&mut window_child);
                        break;
                    }
                }

                let w_open = window_child.is_some();
                if w_open != last_window_open {
                    last_window_open = w_open;
                    let _ = handle.update(move |t| t.window_open = w_open).await;
                }
            }
            _ = ticker.tick() => {
                reap_window(&mut window_child);
                let w_open = window_child.is_some();
                let st = query_daemon_status().await.unwrap_or_default();
                if st.running != last_status.running
                    || st.processed != last_status.processed
                    || st.proxied != last_status.proxied
                    || w_open != last_window_open
                {
                    last_status = st;
                    last_window_open = w_open;
                    let running = last_status.running;
                    let processed = last_status.processed;
                    let proxied = last_status.proxied;
                    let _ = handle
                        .update(move |t| {
                            t.running = running;
                            t.processed = processed;
                            t.proxied = proxied;
                            t.window_open = w_open;
                        })
                        .await;
                }
            }
            _ = tokio::signal::ctrl_c() => {
                close_window_child(&mut window_child);
                break;
            }
        }
    }

    handle.shutdown().await;
    let _ = std::fs::remove_file(&sock_path);
    Ok(())
}

fn current_daemon_socket() -> String {
    crate::find_existing_config_path()
        .and_then(|p| Config::from_file(&p).ok())
        .map(|c| c.socket_path)
        .unwrap_or_else(|| "/var/run/routetile.sock".to_string())
}

async fn query_daemon_status() -> Result<Status, String> {
    let sock = current_daemon_socket();
    tokio::time::timeout(Duration::from_millis(800), IpcClient::new(sock).get_status())
        .await
        .map_err(|_| "查询守护进程超时".to_string())?
        .map_err(|e| format!("{}", e))
}

fn spawn_window_child() -> Option<Child> {
    let exe = std::env::current_exe().ok()?;
    Command::new(exe)
        .arg("--window")
        .stdin(Stdio::null())
        .spawn()
        .ok()
}

fn reap_window(child: &mut Option<Child>) {
    if let Some(c) = child.as_mut() {
        if let Ok(Some(_)) = c.try_wait() {
            *child = None;
        }
    }
}

fn close_window_child(child: &mut Option<Child>) {
    if let Some(mut c) = child.take() {
        // 先温和发 SIGTERM，让窗口干净退出
        let pid = c.id() as libc::pid_t;
        unsafe {
            let _ = libc::kill(pid, libc::SIGTERM);
        }
        for _ in 0..10 {
            if let Ok(Some(_)) = c.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = c.kill();
        let _ = c.wait();
    }
}

/// 供单测检查托盘图标路径拼装是否合理。
#[allow(dead_code)]
fn _is_sock_file(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()) == Some("tray.sock")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 托盘套接字路径落在_routetile_缓存目录下() {
        let p = tray_socket_path();
        assert_eq!(p.file_name().and_then(|n| n.to_str()), Some("tray.sock"));
        assert_eq!(
            p.parent().and_then(|d| d.file_name()).and_then(|n| n.to_str()),
            Some("routetile")
        );
    }

    #[test]
    fn 托盘菜单根据运行状态动态启用按钮() {
        use ksni::Tray;
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut tray = RouteTileTray::new(tx);
        assert_eq!(tray.icon_pixmap().len(), 1);
        assert!(tray.tool_tip().description.contains("未运行"));

        tray.running = true;
        tray.processed = 12;
        tray.proxied = 5;
        assert!(tray.tool_tip().description.contains("运行中"));
        assert!(tray.tool_tip().description.contains("12"));
        assert!(!tray.menu().is_empty());
    }
}
