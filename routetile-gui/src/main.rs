mod ipc;
mod theme;

use iced::{
    widget::{button, column, container, row, scrollable, text, Button},
    Application, Command, Element, Length, Settings, Theme, Size, Font,
};
use routetile_core::Config;
use ipc::{IpcClient, IpcMessage};

// 使用系统等宽字体（暂时用这个，真正的像素字体需要额外下载）
const PIXEL_FONT: Font = Font::MONOSPACE;

pub fn main() -> iced::Result {
    RouteTileGui::run(Settings {
        window: iced::window::Settings {
            size: Size::new(1024.0, 768.0),
            ..Default::default()
        },
        default_font: PIXEL_FONT,
        ..Default::default()
    })
}

#[derive(Debug, Clone)]
enum Message {
    TabSelected(Tab),
    ConfigLoaded(Result<Config, String>),
    StartDaemon,
    StopDaemon,
    StatusUpdate(Result<(bool, usize, usize), String>),
    Tick,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Rules,
    Connections,
    Logs,
}

struct RouteTileGui {
    current_tab: Tab,
    daemon_running: bool,
    config: Option<Config>,
    connections_count: usize,
    processed_count: usize,
    ipc_client: IpcClient,
    error_message: Option<String>,
}

impl Application for RouteTileGui {
    type Executor = iced::executor::Default;
    type Message = Message;
    type Theme = Theme;
    type Flags = ();

    fn new(_flags: ()) -> (Self, Command<Message>) {
        let ipc_client = IpcClient::new("/var/run/routetile.sock".to_string());
        
        (
            Self {
                current_tab: Tab::Dashboard,
                daemon_running: false,
                config: None,
                connections_count: 0,
                processed_count: 0,
                ipc_client,
                error_message: None,
            },
            Command::batch(vec![
                Command::perform(load_config(), Message::ConfigLoaded),
                Command::perform(async { }, |_| Message::Tick),
            ]),
        )
    }

    fn title(&self) -> String {
        String::from("RouteTile - 进程级网络代理")
    }

    fn update(&mut self, message: Message) -> Command<Message> {
        match message {
            Message::TabSelected(tab) => {
                self.current_tab = tab;
            }
            Message::ConfigLoaded(result) => {
                match result {
                    Ok(config) => {
                        self.config = Some(config);
                        self.error_message = None;
                    }
                    Err(e) => {
                        self.error_message = Some(format!("加载配置失败: {}", e));
                    }
                }
            }
            Message::StartDaemon => {
                // TODO: 启动 daemon 进程
                self.daemon_running = true;
            }
            Message::StopDaemon => {
                // TODO: 停止 daemon 进程
                self.daemon_running = false;
            }
            Message::StatusUpdate(result) => {
                match result {
                    Ok((running, connections, processed)) => {
                        self.daemon_running = running;
                        self.connections_count = connections;
                        self.processed_count = processed;
                        self.error_message = None;
                    }
                    Err(_) => {
                        // daemon 未运行或连接失败
                        self.daemon_running = false;
                    }
                }
                // 1 秒后再次更新
                return Command::perform(
                    async {
                        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
                    },
                    |_| Message::Tick,
                );
            }
            Message::Tick => {
                let client = self.ipc_client.clone();
                return Command::perform(
                    async move { client.get_status().await.map_err(|e| e.to_string()) },
                    Message::StatusUpdate,
                );
            }
        }
        Command::none()
    }

    fn view(&self) -> Element<'_, Message> {
        let tab_bar = row![
            tab_button("仪表盘", Tab::Dashboard, self.current_tab),
            tab_button("规则管理", Tab::Rules, self.current_tab),
            tab_button("实时连接", Tab::Connections, self.current_tab),
            tab_button("日志", Tab::Logs, self.current_tab),
        ]
        .spacing(10);

        let content = match self.current_tab {
            Tab::Dashboard => self.dashboard_view(),
            Tab::Rules => self.rules_view(),
            Tab::Connections => self.connections_view(),
            Tab::Logs => self.logs_view(),
        };

        let layout = column![tab_bar, content]
            .spacing(20)
            .padding(20);

        container(layout)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn theme(&self) -> Theme {
        theme::pixel_theme()
    }
}

impl RouteTileGui {
    fn dashboard_view(&self) -> Element<Message> {
        let status_text = if self.daemon_running {
            "运行中"
        } else {
            "已停止"
        };

        let control_button = if self.daemon_running {
            button(text("[STOP]").size(14))
                .on_press(Message::StopDaemon)
                .padding(8)
                .style(|theme, status| theme::pixel_button_style(theme, status))
        } else {
            button(text("[START]").size(14))
                .on_press(Message::StartDaemon)
                .padding(8)
                .style(|theme, status| theme::pixel_button_style(theme, status))
        };

        let proxy_count = self.config.as_ref().map(|c| c.proxies.len()).unwrap_or(0);
        let rule_count = self.config.as_ref().map(|c| c.rules.len()).unwrap_or(0);

        let mut content = column![
            text("RouteTile 守护进程").size(32),
            text(format!("状态：{}", status_text)).size(20),
            control_button,
            text("").size(10),
            text(format!("配置代理数：{}", proxy_count)).size(16),
            text(format!("配置规则数：{}", rule_count)).size(16),
            text(format!("活跃连接：{}", self.connections_count)).size(16),
            text(format!("已处理：{} 个连接", self.processed_count)).size(16),
        ]
        .spacing(15);

        if let Some(err) = &self.error_message {
            content = content.push(text(err).size(14));
        }

        content.into()
    }

    fn rules_view(&self) -> Element<Message> {
        let rules_list = if let Some(config) = &self.config {
            let mut col = column![].spacing(10);
            
            for (idx, rule) in config.rules.iter().enumerate() {
                let rule_name = rule.name.clone().unwrap_or_else(|| format!("规则 {}", idx + 1));
                let matches_count = rule.matches.len();
                
                col = col.push(
                    container(
                        column![
                            text(&rule_name).size(18),
                            text(format!("匹配条件：{} 个", matches_count)).size(14),
                        ]
                        .spacing(5)
                    )
                    .padding(10)
                    .width(Length::Fill)
                );
            }
            
            scrollable(col)
        } else {
            scrollable(text("未加载配置文件").size(16))
        };

        column![
            text("规则管理").size(24),
            text("当前配置的转发规则").size(16),
            rules_list,
        ]
        .spacing(15)
        .into()
    }

    fn connections_view(&self) -> Element<Message> {
        column![
            text("实时连接").size(24),
            text(format!("当前活跃：{} 个连接", self.connections_count)).size(16),
            text("连接列表将在 daemon 运行后显示").size(14),
        ]
        .spacing(15)
        .into()
    }

    fn logs_view(&self) -> Element<Message> {
        column![
            text("系统日志").size(24),
            text("日志流将在这里实时显示").size(14),
        ]
        .spacing(15)
        .into()
    }
}

fn tab_button<'a>(label: &'a str, tab: Tab, current: Tab) -> Element<'a, Message> {
    let is_active = tab == current;
    
    let btn = button(text(label).size(14))
        .on_press(Message::TabSelected(tab))
        .padding(8)
        .style(move |theme, status| {
            theme::pixel_button_style(theme, status)
        });

    btn.into()
}

async fn load_config() -> Result<Config, String> {
    Config::from_file("config.toml")
        .or_else(|_| Config::from_file("/etc/routetile/config.toml"))
        .map_err(|e| e.to_string())
}
