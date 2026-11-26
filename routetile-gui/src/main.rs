mod dpi;
mod ipc;
mod theme;

use iced::widget::{button, column, container, row, scrollable, text, Space};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Stdio};
use iced::{
    clipboard, Application, Command, Element, Font, Length, Pixels, Settings, Size, Subscription,
};
use routetile_core::config::RuleAction;
use routetile_core::types::{ConnectionRecord, MatchPattern, ProxyAction};
use routetile_core::Config;

use ipc::{IpcClient, Status};
use theme::{ButtonKind, PanelKind, Pixel, TextKind};

/// 像素字体（12px 点阵；只在 12 的整数倍字号下锐利）
const PIXEL: Font = Font::with_name("Ark Pixel 12px Mono zh-Hans");

/// 正文基准：2 倍点阵 → 24 个设备像素
const DEV_TEXT: f32 = 24.0;
/// 大号数字：3 倍点阵 → 36 个设备像素
const DEV_BIG: f32 = 36.0;

type El<'a> = Element<'a, Message, Pixel>;

pub fn main() -> iced::Result {
    let scale = dpi::detect_scale();

    App::run(Settings {
        fonts: vec![std::borrow::Cow::Borrowed(include_bytes!(
            "../assets/fonts/ark-pixel-12px-monospaced-zh_hans.ttf"
        ))],
        default_font: PIXEL,
        default_text_size: Pixels(DEV_TEXT / scale),
        window: iced::window::Settings {
            // 窗口尺寸也按设备像素给，保证内部布局能落在整像素网格上
            size: Size::new(1280.0 / scale, 820.0 / scale),
            ..Default::default()
        },
        flags: scale,
        ..Default::default()
    })
}

#[derive(Debug, Clone)]
enum Message {
    TabSelected(Tab),
    ConfigLoaded(Result<(Config, PathBuf), String>),
    StartFinished(Result<(), String>),
    StopFinished(Result<String, String>),
    CopyText(String),
    StartDaemon,
    StopDaemon,
    ReloadConfig,
    StatusUpdate(Result<Status, String>),
    ConnectionsUpdate(Result<Vec<ConnectionRecord>, String>),
    ReloadFinished(Result<String, String>),
    Tick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Rules,
    Connections,
    Logs,
}

impl Tab {
    fn label(self) -> &'static str {
        match self {
            Tab::Dashboard => "仪表盘",
            Tab::Rules => "规则表",
            Tab::Connections => "连接",
            Tab::Logs => "日志",
        }
    }
}

struct App {
    scale: f32,
    tab: Tab,
    status: Status,
    config: Option<Config>,
    /// 配置文件实际路径（启动守护进程时要用）
    config_path: Option<PathBuf>,
    /// 点了「启动服务」后开始计时，超时还没上线就提示手动命令
    start_pending: Option<std::time::Instant>,
    /// 「停止服务」请求已发出，等守护进程消失
    stop_pending: bool,
    /// 守护进程已答应退出，等它真的消失后给一句绿色确认
    stop_requested: bool,
    /// 界面启动时刻（自测用）
    started_at: std::time::Instant,
    /// 自测用的自动停止已经触发过
    auto_stop_done: bool,
    /// 自测用的自动启动已经触发过
    auto_start_done: bool,
    connections: Vec<ConnectionRecord>,
    ipc: IpcClient,
    socket_path: String,
    notice: Option<(String, TextKind)>,
    logs: Vec<String>,
}

impl Application for App {
    type Executor = iced::executor::Default;
    type Message = Message;
    type Theme = Pixel;
    type Flags = f32;

    fn new(scale: f32) -> (Self, Command<Message>) {
        (
            Self {
                scale,
                tab: initial_tab(),
                status: Status::default(),
                config: None,
                config_path: None,
                start_pending: None,
                stop_pending: false,
                stop_requested: false,
                started_at: std::time::Instant::now(),
                auto_stop_done: false,
                auto_start_done: false,
                connections: Vec::new(),
                ipc: IpcClient::new("/var/run/routetile.sock".to_string()),
                socket_path: "/var/run/routetile.sock".to_string(),
                notice: None,
                logs: vec![
                    "[BOOT] 图形界面已启动".to_string(),
                    "[BOOT] 正在寻找守护进程…".to_string(),
                ],
            },
            Command::batch(vec![
                Command::perform(load_config(), Message::ConfigLoaded),
                Command::perform(async {}, |_| Message::Tick),
            ]),
        )
    }

    fn title(&self) -> String {
        String::from("RouteTile")
    }

    fn update(&mut self, message: Message) -> Command<Message> {
        match message {
            Message::TabSelected(tab) => {
                self.tab = tab;
            }
            Message::ConfigLoaded(result) => match result {
                Ok((config, path)) => {
                    self.config_path = Some(path.clone());
                    // 配置文件说了算：socket 路径可能不是默认值
                    self.socket_path = config.socket_path.clone();
                    self.ipc = IpcClient::new(self.socket_path.clone());
                    self.log(
                        "CONF",
                        &format!(
                            "配置读取成功（{}）：{} 个代理 / {} 条规则",
                            path.display(),
                            config.proxies.len(),
                            config.rules.len()
                        ),
                    );
                    self.config = Some(config);
                    self.notice = None;
                }
                Err(e) => {
                    self.log("CONF", &format!("配置读取失败：{}", e));
                    self.notice = Some((format!("配置读取失败：{}", e), TextKind::Red));
                }
            },
            Message::StartDaemon => {
                let Some(config_path) = self.config_path.clone() else {
                    self.notice = Some((
                        "还没有配置文件，先跑 routetile-cli gen-config".to_string(),
                        TextKind::Red,
                    ));
                    return Command::none();
                };

                let manual = manual_daemon_command(&config_path);
                self.start_pending = Some(std::time::Instant::now());

                return Command::perform(
                    start_daemon(config_path),
                    move |result| match result {
                        Ok(()) => Message::StartFinished(Ok(())),
                        Err(e) => Message::StartFinished(Err(format!("{}|{}", e, manual))),
                    },
                );
            }
            Message::StartFinished(result) => match result {
                Ok(()) => {
                    self.log("WM", "已弹出系统密码框，等待输入密码");
                    self.notice = Some((
                        "已弹出系统密码框，输入密码后守护进程会自动上线".to_string(),
                        TextKind::Gold,
                    ));
                }
                Err(reason) => {
                    // 失败原因 | 手动命令
                    let mut parts = reason.splitn(2, '|');
                    let why = parts.next().unwrap_or("未知原因").to_string();
                    let manual = parts.next().unwrap_or_default().to_string();

                    self.start_pending = None;
                    self.log("WM", &format!("自动启动失败：{}", why));
                    self.notice = Some((
                        format!("自动启动失败：{}。手动命令：{}", why, manual),
                        TextKind::Red,
                    ));
                }
            },
            Message::StopDaemon => {
                if self.stop_pending {
                    return Command::none();
                }
                let client = self.ipc.clone();
                self.stop_pending = true;
                self.log("IPC", "请求守护进程停止");

                return Command::perform(
                    async move { client.shutdown().await.map_err(|e| e.to_string()) },
                    Message::StopFinished,
                );
            }
            Message::StopFinished(result) => {
                self.stop_pending = false;
                match result {
                    Ok(message) => {
                        self.log("IPC", &message);
                        self.stop_requested = true;
                        self.notice = Some((message, TextKind::Gold));
                    }
                    Err(e) => {
                        self.stop_requested = false;
                        self.log("IPC", &format!("停止失败：{}", e));
                        self.notice = Some((
                            format!("停止失败：{}。可以手动 pkill routetile-daemon", e),
                            TextKind::Red,
                        ));
                    }
                }
            }
            Message::CopyText(what) => {
                self.log("UI", &format!("已复制：{}", what));
                return clipboard::write(what);
            }
            Message::ReloadConfig => {
                let client = self.ipc.clone();
                self.log("IPC", "发送配置重载请求");
                return Command::perform(
                    async move { client.reload_config().await.map_err(|e| e.to_string()) },
                    Message::ReloadFinished,
                );
            }
            Message::ReloadFinished(result) => match result {
                Ok(message) => {
                    self.log("IPC", &message);
                    self.notice = Some((message, TextKind::Green));
                    return Command::perform(load_config(), Message::ConfigLoaded);
                }
                Err(e) => {
                    self.log("IPC", &format!("重载失败：{}", e));
                    self.notice = Some((format!("重载失败：{}", e), TextKind::Red));
                }
            },
            Message::StatusUpdate(result) => {
                match result {
                    Ok(status) => {
                        if status.running && !self.status.running {
                            // 下面那行状态提示已经说了「在线」，这里不再重复
                            self.log("IPC", "已连接到守护进程");
                            self.notice = None;
                        }
                        if status.running {
                            self.start_pending = None;
                        }
                        self.status = status;
                    }
                    Err(_) => {
                        if self.status.running {
                            self.log("IPC", "与守护进程失去联系");
                        }
                        if self.stop_requested {
                            // 答应退出之后真的失联了，才算停成功
                            self.stop_requested = false;
                            self.stop_pending = false;
                            self.notice = Some((
                                "守护进程已停止，防火墙规则已清理".to_string(),
                                TextKind::Green,
                            ));
                        }
                        if let Some(started) = self.start_pending {
                            if started.elapsed().as_secs() >= 10 {
                                self.start_pending = None;
                                self.log("WM", "等了 10 秒仍未上线，可能授权被取消");
                                self.notice = Some((
                                    format!(
                                        "等了 10 秒还没上线：可能取消了密码框，也可能启动报错。原因看 {}，手动命令在下面",
                                        daemon_log_path().display()
                                    ),
                                    TextKind::Red,
                                ));
                            }
                        }
                        self.status = Status::default();
                    }
                }
                return Command::perform(
                    async {
                        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                    },
                    |_| Message::Tick,
                );
            }
            Message::Tick => {
                // 自测用：ROUTETILE_AUTOSTART_MS=2000 时自动点一次「启动服务」，
                // 用来验证提权启动这条链路（会真的弹系统密码框）。
                if let Ok(ms) = std::env::var("ROUTETILE_AUTOSTART_MS") {
                    if let Ok(ms) = ms.parse::<u64>() {
                        if !self.status.running
                            && self.start_pending.is_none()
                            && !self.auto_start_done
                            && self.started_at.elapsed().as_millis() as u64 >= ms
                        {
                            self.auto_start_done = true;
                            self.log("TEST", "自测：模拟点击「启动服务」");

                            let start = self.update(Message::StartDaemon);
                            let next_tick = Command::perform(
                                async {
                                    tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                                },
                                |_| Message::Tick,
                            );
                            return Command::batch(vec![start, next_tick]);
                        }
                    }
                }

                // 自测用：ROUTETILE_AUTOSTOP_MS=3000 时自动点一次「停止服务」，
                // 这样无人值守也能验证停止链路是否真的通到守护进程。
                if let Ok(ms) = std::env::var("ROUTETILE_AUTOSTOP_MS") {
                    if let Ok(ms) = ms.parse::<u64>() {
                        if self.status.running
                            && !self.stop_pending
                            && self.started_at.elapsed().as_millis() as u64 >= ms
                            && !self.auto_stop_done
                        {
                            self.auto_stop_done = true;
                            self.log("TEST", "自测：模拟点击「停止服务」");

                            // 注意：不能在这里直接 return，否则会丢掉下一秒的轮询，
                            // 界面就会卡在旧状态上不动。
                            let stop = self.update(Message::StopDaemon);
                            let next_tick = Command::perform(
                                async {
                                    tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                                },
                                |_| Message::Tick,
                            );
                            return Command::batch(vec![stop, next_tick]);
                        }
                    }
                }

                let client = self.ipc.clone();
                let client2 = self.ipc.clone();
                return Command::batch(vec![
                    Command::perform(
                        async move { client.get_status().await.map_err(|e| e.to_string()) },
                        Message::StatusUpdate,
                    ),
                    Command::perform(
                        async move { client2.get_connections().await.map_err(|e| e.to_string()) },
                        Message::ConnectionsUpdate,
                    ),
                ]);
            }
            Message::ConnectionsUpdate(result) => {
                if let Ok(conns) = result {
                    self.connections = conns;
                }
            }
        }

        Command::none()
    }

    fn subscription(&self) -> Subscription<Message> {
        Subscription::none()
    }

    fn view(&self) -> El<'_> {
        let p = |n: f32| self.dev(n);

        let header = container(
            row![
                text("◆").size(p(DEV_BIG)).style(TextKind::Gold),
                text(" ROUTETILE").size(p(DEV_BIG)).style(TextKind::Gold),
                Space::with_width(Length::Fixed(p(16.0))),
                text("进程级网络代理").size(p(DEV_TEXT)).style(TextKind::Muted),
                Space::with_width(Length::Fill),
                self.status_lamp(),
            ]
            .align_items(iced::Alignment::Center),
        )
        .style(PanelKind::Header)
        .padding([p(8.0), p(12.0)])
        .width(Length::Fill);

        let tabs = row![
            Space::with_width(Length::Fixed(p(12.0))),
            tab_button(Tab::Dashboard, self.tab, p(DEV_TEXT)),
            Space::with_width(Length::Fixed(p(6.0))),
            tab_button(Tab::Rules, self.tab, p(DEV_TEXT)),
            Space::with_width(Length::Fixed(p(6.0))),
            tab_button(Tab::Connections, self.tab, p(DEV_TEXT)),
            Space::with_width(Length::Fixed(p(6.0))),
            tab_button(Tab::Logs, self.tab, p(DEV_TEXT)),
        ]
        .align_items(iced::Alignment::Center);

        let body = container(match self.tab {
            Tab::Dashboard => self.dashboard_view(),
            Tab::Rules => self.rules_view(),
            Tab::Connections => self.connections_view(),
            Tab::Logs => self.logs_view(),
        })
        .style(PanelKind::Panel)
        .padding(p(12.0))
        .width(Length::Fill)
        .height(Length::Fill);

        let footer = container(
            row![
                text(format!("v{}", env!("CARGO_PKG_VERSION")))
                    .size(p(DEV_TEXT))
                    .style(TextKind::Muted),
                Space::with_width(Length::Fixed(p(8.0))),
                text("·").size(p(DEV_TEXT)).style(TextKind::Muted),
                Space::with_width(Length::Fixed(p(8.0))),
                text(self.socket_path.clone())
                    .size(p(DEV_TEXT))
                    .style(TextKind::Muted),
                Space::with_width(Length::Fill),
                text(format!("内核观测 {} · 中继处理 {}", self.status.observed, self.status.processed))
                    .size(p(DEV_TEXT))
                    .style(TextKind::Muted),
            ]
            .align_items(iced::Alignment::Center),
        )
        .style(PanelKind::Status)
        .padding([p(6.0), p(12.0)])
        .width(Length::Fill);

        column![
            header,
            container(tabs)
                .padding([p(10.0), p(0.0)])
                .width(Length::Fill),
            body,
            footer,
        ]
        .into()
    }

    fn theme(&self) -> Pixel {
        Pixel::new(self.scale)
    }
}

impl App {
    /// 设备像素 → 逻辑像素。
    fn dev(&self, n: f32) -> f32 {
        n / self.scale
    }

    fn log(&mut self, level: &str, message: &str) {
        self.logs.push(format!("[{}] {}", level, message));
        if self.logs.len() > 500 {
            self.logs.remove(0);
        }
    }

    fn status_lamp(&self) -> El<'_> {
        let (glyph, label, kind) = if self.status.running {
            ("■", "运行中", TextKind::Green)
        } else {
            ("□", "未连接", TextKind::Red)
        };

        row![
            text(glyph).size(self.dev(DEV_TEXT)).style(kind),
            text(format!(" {}", label))
                .size(self.dev(DEV_TEXT))
                .style(kind),
        ]
        .align_items(iced::Alignment::Center)
        .into()
    }

    fn dashboard_view(&self) -> El<'_> {
        let p = |n: f32| self.dev(n);
        let running = self.status.running;
        let proxy_count = self.config.as_ref().map_or(0, |c| c.proxies.len());
        let rule_count = self.config.as_ref().map_or(0, |c| c.rules.len());

        // 按钮只有在真能干事的时候才亮：避免点了没反应，也避免重复启动
        let can_start = !running && self.config.is_some() && self.start_pending.is_none();
        let can_stop = running && !self.stop_pending;
        let can_reload = running;

        let mut body = column![
            row![
                self.stat_block(
                    "守护进程",
                    if running { "运行中" } else { "已停止" },
                    if running { TextKind::Green } else { TextKind::Red },
                ),
                Space::with_width(Length::Fixed(p(8.0))),
                self.stat_block(
                    "已处理",
                    &self.status.processed.to_string(),
                    TextKind::Gold,
                ),
                Space::with_width(Length::Fixed(p(8.0))),
                self.stat_block(
                    "命中代理",
                    &self.status.proxied.to_string(),
                    TextKind::Cyan,
                ),
                Space::with_width(Length::Fixed(p(8.0))),
                self.stat_block(
                    "拒绝",
                    &self.status.rejected.to_string(),
                    if self.status.rejected > 0 { TextKind::Red } else { TextKind::Muted },
                ),
            ],
            Space::with_height(Length::Fixed(p(8.0))),
            container(
                column![
                    text("操作").size(p(DEV_TEXT)).style(TextKind::Muted),
                    Space::with_height(Length::Fixed(p(6.0))),
                    row![
                        pixel_button(
                            if self.start_pending.is_some() { "等待授权…" } else { "启动服务" },
                            ButtonKind::Primary,
                            can_start.then_some(Message::StartDaemon),
                            p(DEV_TEXT)
                        ),
                        Space::with_width(Length::Fixed(p(8.0))),
                        pixel_button(
                            if self.stop_pending { "停止中…" } else { "停止服务" },
                            ButtonKind::Danger,
                            can_stop.then_some(Message::StopDaemon),
                            p(DEV_TEXT)
                        ),
                        Space::with_width(Length::Fixed(p(8.0))),
                        pixel_button(
                            "重新载入",
                            ButtonKind::Secondary,
                            can_reload.then_some(Message::ReloadConfig),
                            p(DEV_TEXT)
                        ),
                        Space::with_width(Length::Fixed(p(8.0))),
                        pixel_button(
                            "复制启动命令",
                            ButtonKind::Secondary,
                            self.config_path.clone().map(|path| {
                                Message::CopyText(manual_daemon_command(&path))
                            }),
                            p(DEV_TEXT)
                        ),
                    ],
                ],
            )
            .style(PanelKind::Inset)
            .padding(p(10.0))
            .width(Length::Fill),
        ];

        if let Some((message, kind)) = &self.notice {
            body = body.push(Space::with_height(Length::Fixed(p(8.0))));
            body = body.push(
                container(text(message).size(p(DEV_TEXT)).style(*kind))
                    .style(PanelKind::Inset)
                    .padding(p(10.0))
                    .width(Length::Fill),
            );
        }

        body = body.push(Space::with_height(Length::Fixed(p(8.0))));

        let hint = if self.start_pending.is_some() {
            "正在等待系统密码框：输入密码后守护进程几秒内上线".to_string()
        } else if self.stop_pending {
            "正在通知守护进程退出，防火墙规则会一并清理".to_string()
        } else {
            match (&self.config, running) {
                (None, _) => "$ routetile-cli gen-config   # 先生成配置文件".to_string(),
                (Some(_), false) => {
                    "点「启动服务」会弹出系统密码框；不行就复制命令到终端跑".to_string()
                }
                (Some(_), true) => "● 守护进程在线，规则已在内核层生效".to_string(),
            }
        };
        body = body.push(container(text(hint).size(p(DEV_TEXT)).style(TextKind::Muted)));

        if let Some(path) = &self.config_path {
            if !running {
                body = body.push(Space::with_height(Length::Fixed(p(4.0))));
                body = body.push(container(
                    text(format!("$ {}", manual_daemon_command(path)))
                        .size(p(DEV_TEXT))
                        .style(TextKind::Muted),
                ));
            }
        }

        if let Some(config) = &self.config {
            // 代理清单
            if !config.proxies.is_empty() {
                body = body.push(Space::with_height(Length::Fixed(p(8.0))));

                let mut list = column![
                    text("代理服务器").size(p(DEV_TEXT)).style(TextKind::Muted),
                    Space::with_height(Length::Fixed(p(6.0))),
                ];

                for proxy in &config.proxies {
                    list = list.push(
                        row![
                            text("▸").size(p(DEV_TEXT)).style(TextKind::Gold),
                            text(format!(" {}", proxy.name))
                                .size(p(DEV_TEXT))
                                .style(TextKind::Inherit),
                            Space::with_width(Length::Fixed(p(12.0))),
                            text(format!("{:?}", proxy.proxy_type))
                                .size(p(DEV_TEXT))
                                .style(TextKind::Cyan),
                            Space::with_width(Length::Fixed(p(12.0))),
                            text(proxy.addr.to_string())
                                .size(p(DEV_TEXT))
                                .style(TextKind::Muted),
                        ]
                        .align_items(iced::Alignment::Center),
                    );
                }

                body = body.push(
                    container(list)
                        .style(PanelKind::Inset)
                        .padding(p(10.0))
                        .width(Length::Fill),
                );
            }

            // 汇总信息
            body = body.push(Space::with_height(Length::Fixed(p(8.0))));
            body = body.push(
                container(
                    column![
                        text(format!(
                            "规则 {} 条 · 代理 {} 个 · 直连 {} 次",
                            rule_count, proxy_count, self.status.direct
                        ))
                        .size(p(DEV_TEXT))
                        .style(TextKind::Muted),
                        Space::with_height(Length::Fixed(p(4.0))),
                        text(format!("默认动作：{}", describe_proxy_action(&config.default_action)))
                            .size(p(DEV_TEXT))
                            .style(TextKind::Muted),
                    ],
                )
                .style(PanelKind::Inset)
                .padding(p(10.0))
                .width(Length::Fill),
            );
        }

        column![body, Space::with_height(Length::Fill)].into()
    }

    fn rules_view(&self) -> El<'_> {
        let p = |n: f32| self.dev(n);

        let Some(config) = &self.config else {
            return empty_panel("没有配置", "先用 routetile-cli gen-config 生成配置文件", p(DEV_TEXT), p(DEV_BIG));
        };

        if config.rules.is_empty() {
            return empty_panel("规则为空", "配置文件里一条规则也没有", p(DEV_TEXT), p(DEV_BIG));
        }

        let mut list = column![];
        let mut first = true;

        for (idx, rule) in config.rules.iter().enumerate() {
            if !first {
                list = list.push(Space::with_height(Length::Fixed(p(6.0))));
            }
            first = false;

            let name = rule
                .name
                .clone()
                .unwrap_or_else(|| format!("规则 {}", idx + 1));
            let action = describe_action(&rule.action);
            let patterns = rule
                .matches
                .iter()
                .map(describe_match)
                .collect::<Vec<_>>()
                .join(" + ");

            list = list.push(
                container(
                    column![
                        row![
                            text(format!("{:02}", idx + 1))
                                .size(p(DEV_TEXT))
                                .style(TextKind::Muted),
                            Space::with_width(Length::Fixed(p(10.0))),
                            text(name).size(p(DEV_TEXT)).style(TextKind::Gold),
                            Space::with_width(Length::Fixed(p(10.0))),
                            text(format!("→ {}", action)).size(p(DEV_TEXT)).style(TextKind::Cyan),
                        ],
                        text(patterns).size(p(DEV_TEXT)).style(TextKind::Muted),
                    ],
                )
                .style(PanelKind::Inset)
                .padding(p(8.0))
                .width(Length::Fill),
            );
        }

        scrollable(list).height(Length::Fill).into()
    }

    fn connections_view(&self) -> El<'_> {
        let p = |n: f32| self.dev(n);

        if self.connections.is_empty() {
            return empty_panel(
                "暂无连接",
                if self.status.running {
                    "守护进程在线，还没有连接被重定向到中继"
                } else {
                    "守护进程未运行，采不到连接"
                },
                p(DEV_TEXT),
                p(DEV_BIG),
            );
        }

        let small = p(DEV_TEXT);
        let gap = p(8.0);

        let mut list = column![
            row![
                text("目标").size(small).style(TextKind::Muted),
                Space::with_width(Length::Fill),
                text("命中规则").size(small).style(TextKind::Muted),
                Space::with_width(Length::Fixed(gap)),
                text("动作").size(small).style(TextKind::Muted),
            ],
            Space::with_height(Length::Fixed(p(4.0))),
        ];

        // 最新的排在最上面
        for record in self.connections.iter().rev() {
            let target = format!("{}:{}", record.info.destination, record.info.port);
            let rule = record.rule_name.clone().unwrap_or_else(|| "默认".to_string());
            let action_kind = if record.action.contains("拒绝") {
                TextKind::Red
            } else if record.action.contains("代理") {
                TextKind::Cyan
            } else {
                TextKind::Green
            };

            list = list.push(
                container(
                    row![
                        text(target).size(small).style(TextKind::Gold),
                        Space::with_width(Length::Fill),
                        text(rule).size(small).style(TextKind::Muted),
                        Space::with_width(Length::Fixed(gap)),
                        text(record.action.clone()).size(small).style(action_kind),
                    ]
                    .align_items(iced::Alignment::Center),
                )
                .style(PanelKind::Inset)
                .padding(p(6.0))
                .width(Length::Fill),
            );
            list = list.push(Space::with_height(Length::Fixed(p(4.0))));
        }

        scrollable(list).height(Length::Fill).into()
    }

    fn logs_view(&self) -> El<'_> {
        let p = |n: f32| self.dev(n);
        let mut list = column![];

        for line in &self.logs {
            let kind = if line.contains("失败") || line.contains("拒绝") || line.contains("失去") {
                TextKind::Red
            } else if line.starts_with("[IPC]") {
                TextKind::Cyan
            } else if line.starts_with("[CONF]") {
                TextKind::Gold
            } else {
                TextKind::Muted
            };

            list = list.push(text(line).size(p(DEV_TEXT)).style(kind));
        }

        container(scrollable(list).height(Length::Fill))
            .style(PanelKind::Inset)
            .padding(p(8.0))
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn stat_block(&self, label: &str, value: &str, kind: TextKind) -> El<'static> {
        let label = label.to_string();
        let value = value.to_string();
        let small = self.dev(DEV_TEXT);
        let big = self.dev(DEV_BIG);
        let gap = self.dev(2.0);
        let pad = self.dev(10.0);

        container(
            column![
                text(label).size(small).style(TextKind::Muted),
                Space::with_height(Length::Fixed(gap)),
                text(value).size(big).style(kind),
            ],
        )
        .style(PanelKind::Inset)
        .padding(pad)
        .width(Length::Fill)
        .into()
    }
}

// ---------- 小部件助手 ----------

fn tab_button(tab: Tab, current: Tab, size: f32) -> El<'static> {
    let active = tab == current;
    let kind = if active {
        ButtonKind::TabActive
    } else {
        ButtonKind::TabInactive
    };

    let label = if active {
        format!("▶ {}", tab.label())
    } else {
        format!("  {}", tab.label())
    };

    button(text(label).size(size))
        .padding([size * 0.30, size * 0.50])
        .style(kind)
        .on_press(Message::TabSelected(tab))
        .into()
}

fn pixel_button(
    label: impl Into<String>,
    kind: ButtonKind,
    message: Option<Message>,
    size: f32,
) -> El<'static> {
    let btn = button(text(label.into()).size(size))
        .padding([size * 0.30, size * 0.50])
        .style(kind);

    match message {
        Some(msg) => btn.on_press(msg).into(),
        None => btn.into(),
    }
}

fn empty_panel(title: &'static str, hint: &'static str, small: f32, big: f32) -> El<'static> {
    container(
        column![
            text(title).size(big).style(TextKind::Muted),
            text(hint).size(small).style(TextKind::Muted),
        ],
    )
    .style(PanelKind::Inset)
    .padding(small)
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

// ---------- 描述文本 ----------

fn describe_action(action: &RuleAction) -> String {
    match action {
        RuleAction::Simple(s) if s == "Direct" => "直连".to_string(),
        RuleAction::Simple(s) if s == "Reject" => "拒绝".to_string(),
        RuleAction::Simple(s) => s.clone(),
        RuleAction::Proxy { Proxy } => format!("代理 {}", Proxy),
    }
}

fn describe_proxy_action(action: &ProxyAction) -> String {
    match action {
        ProxyAction::Direct => "直连".to_string(),
        ProxyAction::Reject => "拒绝".to_string(),
        ProxyAction::Proxy(target) => {
            format!("经代理 {} ({:?})", target.addr, target.proxy_type)
        }
    }
}

fn describe_match(pattern: &MatchPattern) -> String {
    match pattern {
        MatchPattern::Domain(d) => format!("域名={}", d),
        MatchPattern::DomainSuffix(d) => format!("后缀={}", d),
        MatchPattern::DomainKeyword(d) => format!("关键词={}", d),
        MatchPattern::IpCidr(net) => format!("网段={}", net),
        MatchPattern::Port(p) => format!("端口={}", p),
        MatchPattern::PortRange(a, b) => format!("端口={}-{}", a, b),
    }
}

/// 初始标签页，可用 `ROUTETILE_TAB=rules|connections|logs` 指定。
fn initial_tab() -> Tab {
    match std::env::var("ROUTETILE_TAB").as_deref() {
        Ok("rules") => Tab::Rules,
        Ok("connections") => Tab::Connections,
        Ok("logs") => Tab::Logs,
        _ => Tab::Dashboard,
    }
}

/// 用户级配置路径。
fn default_config_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join(".config")
        .join("routetile")
        .join("config.toml")
}

/// 依次尝试的配置路径。
fn candidate_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    if let Ok(explicit) = std::env::var("ROUTETILE_CONFIG") {
        paths.push(PathBuf::from(explicit));
    }

    // 当前目录优先：在仓库里开发时不用装到系统目录
    paths.push(PathBuf::from("config.toml"));
    paths.push(default_config_path());
    paths.push(PathBuf::from("/etc/routetile/config.toml"));

    paths
}

async fn load_config() -> Result<(Config, PathBuf), String> {
    let mut tried = Vec::new();

    for path in candidate_paths() {
        if !path.exists() {
            tried.push(format!("{}（不存在）", path.display()));
            continue;
        }

        match Config::from_file(&path) {
            // 转成绝对路径：启动守护进程时 cwd 已不是界面进程的 cwd
            Ok(config) => {
                let absolute = std::fs::canonicalize(&path).unwrap_or(path);
                return Ok((config, absolute));
            }
            Err(e) => tried.push(format!("{}（{}）", path.display(), e)),
        }
    }

    Err(format!("找不到可用的配置文件，试过：{}", tried.join("；")))
}

/// 守护进程可执行文件的位置：优先找界面旁边的同目录文件。
fn daemon_binary() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let sibling = exe.with_file_name("routetile-daemon");
        if sibling.exists() {
            return sibling;
        }
    }
    PathBuf::from("routetile-daemon")
}

/// 守护进程的日志文件：自动启动失败时靠它看原因。
fn daemon_log_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join(".cache")
        .join("routetile")
        .join("daemon.log")
}

/// 手动启动守护进程的命令。
fn manual_daemon_command(config_path: &Path) -> String {
    format!(
        "sudo {} --config {}",
        daemon_binary().display(),
        config_path.display()
    )
}

/// 通过系统授权窗口（pkexec）启动守护进程。
async fn start_daemon(config_path: PathBuf) -> Result<(), String> {
    let binary = daemon_binary();
    if !binary.exists() {
        return Err(format!("找不到守护进程程序 {}", binary.display()));
    }

    let log_path = daemon_log_path();
    if let Some(dir) = log_path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("建不了日志目录: {}", e))?;
    }

    let open_log = || {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| format!("打不开日志 {}: {}", log_path.display(), e))
    };

    let stdout = open_log()?;
    let stderr = open_log()?;

    // 不要把 stdin 交给子进程，否则密码提示可能抢走界面
    std::process::Command::new("pkexec")
        .arg(&binary)
        .arg("--config")
        .arg(&config_path)
        .stdin(std::process::Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map(|_child| ())
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("系统里没有 pkexec（缺少提权工具），日志 {}", log_path.display())
            } else {
                format!("调用 pkexec 失败: {}", e)
            }
        })
}