mod dpi;
mod ipc;
mod theme;

use iced::widget::{button, column, container, row, scrollable, text, Space};
use iced::{
    Application, Command, Element, Font, Length, Pixels, Settings, Size, Subscription,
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
    ConfigLoaded(Result<Config, String>),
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
                Ok(config) => {
                    // 配置文件说了算：socket 路径可能不是默认值
                    self.socket_path = config.socket_path.clone();
                    self.ipc = IpcClient::new(self.socket_path.clone());
                    self.log(
                        "CONF",
                        &format!(
                            "配置读取成功：{} 个代理 / {} 条规则",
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
                self.log("WM", "启动请求被拒绝：图形界面无法提权");
                self.notice = Some((
                    "启动需要 root 权限，请在终端执行 sudo routetile-daemon".to_string(),
                    TextKind::Gold,
                ));
            }
            Message::StopDaemon => {
                self.log("WM", "停止请求被拒绝：图形界面无法提权");
                self.notice = Some((
                    "停止守护进程请在终端执行 sudo systemctl stop routetile".to_string(),
                    TextKind::Gold,
                ));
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
                            self.log("IPC", "已连接到守护进程");
                        }
                        self.status = status;
                    }
                    Err(_) => {
                        if self.status.running {
                            self.log("IPC", "与守护进程失去联系");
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
                            "启动服务",
                            ButtonKind::Primary,
                            Some(Message::StartDaemon),
                            p(DEV_TEXT)
                        ),
                        Space::with_width(Length::Fixed(p(8.0))),
                        pixel_button(
                            "停止服务",
                            ButtonKind::Danger,
                            Some(Message::StopDaemon),
                            p(DEV_TEXT)
                        ),
                        Space::with_width(Length::Fixed(p(8.0))),
                        pixel_button(
                            "重新载入",
                            ButtonKind::Secondary,
                            Some(Message::ReloadConfig),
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
        body = body.push(container(
            text(match (&self.config, running) {
                (None, _) => "$ routetile-cli gen-config   # 先生成配置文件",
                (Some(_), false) => "$ sudo routetile-daemon --config config.toml",
                (Some(_), true) => "● 守护进程在线，规则已在内核层生效",
            })
            .size(p(DEV_TEXT))
            .style(TextKind::Muted),
        ));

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
    label: &'static str,
    kind: ButtonKind,
    message: Option<Message>,
    size: f32,
) -> El<'static> {
    let btn = button(text(label).size(size))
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

async fn load_config() -> Result<Config, String> {
    Config::from_file("config.toml")
        .or_else(|_| Config::from_file("/etc/routetile/config.toml"))
        .map_err(|e| e.to_string())
}