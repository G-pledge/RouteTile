mod dpi;
mod ipc;
mod logo;
mod theme;
mod tray;

use iced::widget::{
    button, column, container, pick_list, row, scrollable, text, text_input, tooltip, Space,
};
use std::path::{Path, PathBuf};
use iced::{
    Application, Command, Element, Font, Length, Pixels, Settings, Size, Subscription,
};
use routetile_core::config::{InterceptScope, NamedProxy, Rule, RuleAction};
use routetile_core::types::{
    ConnectionRecord, ConnectionStatus, MatchPattern, Protocol, ProxyAction, ProxyAuth,
    ProxyTarget, ProxyType,
};
use routetile_core::Config;
use std::net::SocketAddr;

use ipc::{IpcClient, Status};
use theme::{ButtonKind, PanelKind, PickKind, Pixel, TextKind};

/// 像素字体（12px 点阵；只在 12 的整数倍字号下锐利）
const PIXEL: Font = Font::with_name("Ark Pixel 12px Mono zh-Hans");

/// 正文基准：2 倍点阵 → 24 个设备像素
const DEV_TEXT: f32 = 24.0;
/// 大号数字：3 倍点阵 → 36 个设备像素
const DEV_BIG: f32 = 36.0;

type El<'a> = Element<'a, Message, Pixel>;

pub fn main() -> iced::Result {
    tray::ensure_desktop_integration();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let direct_window = args.iter().any(|a| a == "--window")
        || std::env::var_os("ROUTETILE_NO_TRAY").is_some()
        || std::env::var_os("ROUTETILE_AUTOSTART_MS").is_some()
        || std::env::var_os("ROUTETILE_AUTOSTOP_MS").is_some()
        || std::env::var_os("ROUTETILE_AUTOSUBMIT_MS").is_some();
    let start_minimized = args.iter().any(|a| a == "--minimized" || a == "--tray");

    if !direct_window {
        // 已有托盘在跑时直接请它呼出主界面，避免重复多开
        if tray::try_show_existing() {
            return Ok(());
        }
        // 启动常驻系统托盘；若当前环境不支持 D-Bus 托盘则自动降级为直接开窗
        if tray::run_tray_host(start_minimized).is_ok() {
            return Ok(());
        }
    }

    let display = dpi::detect_display();
    let scale = display.scale;
    let (init_w, init_h) = display.initial_logical_size();
    let (min_w, min_h) = display.min_logical_size();

    App::run(Settings {
        fonts: vec![std::borrow::Cow::Borrowed(include_bytes!(
            "../assets/fonts/ark-pixel-12px-monospaced-zh_hans.ttf"
        ))],
        default_font: PIXEL,
        default_text_size: Pixels(DEV_TEXT / scale),
        window: iced::window::Settings {
            size: Size::new(init_w, init_h),
            min_size: Some(Size::new(min_w, min_h)),
            icon: logo::window_icon(),
            platform_specific: iced::window::settings::PlatformSpecific {
                application_id: "routetile".to_string(),
            },
            ..Default::default()
        },
        flags: (scale, init_w * scale, init_h * scale),
        ..Default::default()
    })
}

#[derive(Debug, Clone)]
enum Message {
    TabSelected(Tab),
    ConfigLoaded(Result<(Config, PathBuf, bool), String>),
    StartFinished(Result<(), String>),
    StopFinished(Result<String, String>),
    LogOpen,
    LogClose,
    StartDaemon,
    StopDaemon,
    ReloadConfig,
    StatusUpdate(Result<Status, String>),
    ConnectionsUpdate(Result<Vec<ConnectionRecord>, String>),
    ReloadFinished(Result<String, String>),
    Tick,

    // 代理服务器增删改
    ProxyNew,
    ProxyEdit(usize),
    ProxyDelete(usize),
    ProxyFormName(String),
    ProxyFormHost(String),
    ProxyFormPort(String),
    ProxyFormKindSet(ProxyKind),
    ProxyFormUser(String),
    ProxyFormPass(String),
    ProxyFormSubmit,
    ProxyFormCancel,

    // 规则增删改
    RuleNew,
    RuleEdit(usize),
    RuleDelete(usize),
    RuleMove(usize, i32),
    RuleFormName(String),
    RuleFormActionSet(ActionKind),
    RuleFormProxySet(usize),
    RuleFormRowKindSet(usize, MatchKind),
    RuleFormRowValue(usize, String),
    RuleFormRowAdded,
    RuleFormRowRemoved(usize),
    RuleFormSubmit,
    RuleFormCancel,
    DefaultActionPicked(ActionChoice),

    // 写盘结果
    SaveDone(Result<String, String>),


    // 把程序放进路由组
    PidInputChanged(String),
    AddToCgroup,
    AddToCgroupDone(Result<String, String>),

    // 连接记录表筛选与清空
    ConnSearchChanged(String),
    ConnFilterSet(ConnFilter),
    ClearConnections,
    ClearConnectionsDone(Result<String, String>),

    // 窗口实时缩放（逻辑宽高）
    WindowResized(u32, u32),
}

/// 连接记录表快捷筛选。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ConnFilter {
    #[default]
    All,
    Tcp,
    Udp,
    Failed,
}

/// 代理类型（表单里用，点一下切换）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyKind {
    Http,
    Socks5,
}

impl ProxyKind {
    fn label(self) -> &'static str {
        match self {
            ProxyKind::Http => "Http",
            ProxyKind::Socks5 => "Socks5",
        }
    }

    fn to_type(self) -> ProxyType {
        match self {
            ProxyKind::Http => ProxyType::Http,
            ProxyKind::Socks5 => ProxyType::Socks5,
        }
    }

    fn from_type(proxy_type: ProxyType) -> Self {
        match proxy_type {
            ProxyType::Http => ProxyKind::Http,
            ProxyType::Socks5 => ProxyKind::Socks5,
        }
    }
}

/// 新增/编辑代理服务器的表单。
#[derive(Debug, Clone)]
struct ProxyForm {
    /// Some(下标) 表示在改已有的，None 表示新增
    editing: Option<usize>,
    name: String,
    /// 代理服务器 IP（只填 IP，端口单独一格）
    host: String,
    /// 端口
    port: String,
    kind: ProxyKind,
    user: String,
    pass: String,
    error: Option<String>,
}

impl ProxyForm {
    fn blank() -> Self {
        Self {
            editing: None,
            name: String::new(),
            host: String::new(),
            port: String::new(),
            kind: ProxyKind::Http,
            user: String::new(),
            pass: String::new(),
            error: None,
        }
    }

    fn from_proxy(index: usize, proxy: &NamedProxy) -> Self {
        Self {
            editing: Some(index),
            name: proxy.name.clone(),
            host: proxy.addr.ip().to_string(),
            port: proxy.addr.port().to_string(),
            kind: ProxyKind::from_type(proxy.proxy_type),
            user: proxy.auth.as_ref().map(|a| a.username.clone()).unwrap_or_default(),
            pass: proxy.auth.as_ref().map(|a| a.password.clone()).unwrap_or_default(),
            error: None,
        }
    }

    /// 校验并组装成配置里的代理条目。
    fn build(&self) -> Result<NamedProxy, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("名字不能空着，界面上要按名字引用它".to_string());
        }

        // IPv6 的方括号是 URL 的写法，这儿只要 IP 本身
        let host = self.host.trim().trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err("地址空着：填代理服务器的 IP，比如 127.0.0.1".to_string());
        }

        let ip: std::net::IpAddr = host
            .parse()
            .map_err(|_| format!("地址「{}」不是 IP：要写成 127.0.0.1 这种", host))?;

        let port_text = self.port.trim();
        if port_text.is_empty() {
            return Err("端口空着：填代理服务器的端口，比如 7897".to_string());
        }

        let port: u16 = port_text
            .parse()
            .map_err(|_| format!("端口「{}」不对：要填 1-65535 的数字", port_text))?;

        if port == 0 {
            return Err("端口不能是 0".to_string());
        }

        let addr = SocketAddr::new(ip, port);

        let auth = if self.user.trim().is_empty() && self.pass.trim().is_empty() {
            None
        } else {
            Some(ProxyAuth {
                username: self.user.trim().to_string(),
                password: self.pass.trim().to_string(),
            })
        };

        Ok(NamedProxy {
            name: name.to_string(),
            addr,
            proxy_type: self.kind.to_type(),
            auth,
        })
    }
}

impl std::fmt::Display for MatchKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.label())
    }
}

/// 「其它」行和规则表单里能选的动作：直连 / 拒绝 / 某个代理。
///
/// 名称一起带着，因为配置里只存地址和类型，光靠地址分不清两个同名地址的代理。
#[derive(Debug, Clone, PartialEq, Eq)]
enum ActionChoice {
    Direct,
    Reject,
    Proxy { index: usize, name: String },
}

impl std::fmt::Display for ActionChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActionChoice::Direct => write!(f, "直连"),
            ActionChoice::Reject => write!(f, "拒绝"),
            ActionChoice::Proxy { name, .. } => write!(f, "{}", name),
        }
    }
}

/// 「其它」行的下拉选项：直连、拒绝，然后每个代理一行。
fn action_choices(config: &Config) -> Vec<ActionChoice> {
    let mut choices = vec![ActionChoice::Direct, ActionChoice::Reject];

    for (index, proxy) in config.proxies.iter().enumerate() {
        choices.push(ActionChoice::Proxy {
            index,
            name: proxy.name.clone(),
        });
    }

    choices
}

/// 现在的默认动作对应哪个选项。
fn current_action_choice(config: &Config) -> Option<ActionChoice> {
    match &config.default_action {
        ProxyAction::Direct => Some(ActionChoice::Direct),
        ProxyAction::Reject => Some(ActionChoice::Reject),
        ProxyAction::Proxy(_) => selected_proxy_index(&config.default_action, &config.proxies)
            .and_then(|index| config.proxies.get(index))
            .map(|proxy| ActionChoice::Proxy {
                index: config
                    .proxies
                    .iter()
                    .position(|p| p.name == proxy.name)
                    .unwrap_or(0),
                name: proxy.name.clone(),
            }),
    }
}

/// 匹配条件的类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchKind {
    Process,
    Domain,
    DomainSuffix,
    DomainKeyword,
    HostGlob,
    IpCidr,
    Port,
    PortRange,
}

impl MatchKind {
    /// 界面上按这个顺序摆开，选中那个高亮。
    const ALL: [MatchKind; 8] = [
        MatchKind::Process,
        MatchKind::Domain,
        MatchKind::DomainSuffix,
        MatchKind::DomainKeyword,
        MatchKind::HostGlob,
        MatchKind::IpCidr,
        MatchKind::Port,
        MatchKind::PortRange,
    ];

    fn label(self) -> &'static str {
        match self {
            MatchKind::Process => "程序/命令",
            MatchKind::Domain => "精确域名",
            MatchKind::DomainSuffix => "域名后缀",
            MatchKind::DomainKeyword => "域名关键词",
            MatchKind::HostGlob => "主机通配",
            MatchKind::IpCidr => "IP 网段",
            MatchKind::Port => "端口",
            MatchKind::PortRange => "端口段",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            MatchKind::Process => "chrome、curl、git、konsole（含子命令）",
            MatchKind::Domain => "example.com",
            MatchKind::DomainSuffix => "github.com",
            MatchKind::DomainKeyword => "ads",
            MatchKind::HostGlob => "192.168.* 或 *.example.com",
            MatchKind::IpCidr => "10.0.0.0/8 或 1.2.3.4",
            MatchKind::Port => "443",
            MatchKind::PortRange => "80-90",
        }
    }

    /// 把界面上的文字变成配置里的匹配条件。
    fn build(self, raw: &str) -> Result<MatchPattern, String> {
        let value = raw.trim();
        if value.is_empty() {
            return Err(format!("{} 这一行的值空着", self.label()));
        }

        match self {
            MatchKind::Process => Ok(MatchPattern::Process(value.to_string())),
            MatchKind::HostGlob => Ok(MatchPattern::HostGlob(value.to_string())),
            MatchKind::Domain => Ok(MatchPattern::Domain(value.to_string())),
            MatchKind::DomainSuffix => Ok(MatchPattern::DomainSuffix(value.to_string())),
            MatchKind::DomainKeyword => Ok(MatchPattern::DomainKeyword(value.to_string())),
            // 直接写单个 IP 也认（当成 /32、/128），省得让人非得记住写网段
            MatchKind::IpCidr => value
                .parse::<ipnet::IpNet>()
                .or_else(|_| {
                    value.parse::<std::net::IpAddr>().map(|ip| {
                        match ip {
                            std::net::IpAddr::V4(v4) => ipnet::IpNet::new(v4.into(), 32),
                            std::net::IpAddr::V6(v6) => ipnet::IpNet::new(v6.into(), 128),
                        }
                        .expect("单个地址一定是合法网段")
                    })
                })
                .map(MatchPattern::IpCidr)
                .map_err(|_| {
                    format!("地址「{}」不对,要写成 10.0.0.0/8 或 1.2.3.4 这种", value)
                }),
            MatchKind::Port => value
                .parse::<u16>()
                .map(MatchPattern::Port)
                .map_err(|_| format!("端口「{}」不对，要写 1-65535 的数字", value)),
            MatchKind::PortRange => {
                let (start, end) = value
                    .split_once('-')
                    .ok_or_else(|| format!("端口段「{}」不对，要写成 80-90", value))?;
                let start = start
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("端口段起点「{}」不对", start.trim()))?;
                let end = end
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("端口段终点「{}」不对", end.trim()))?;
                if start > end {
                    return Err(format!("端口段「{}」起点比终点大", value));
                }
                Ok(MatchPattern::PortRange(start, end))
            }
        }
    }
}

/// 一行匹配条件（界面表单）。
#[derive(Debug, Clone)]
struct MatchRow {
    kind: MatchKind,
    value: String,
}

/// 规则命中后的动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionKind {
    Direct,
    Reject,
    Proxy,
}

impl ActionKind {
    fn label(self) -> &'static str {
        match self {
            ActionKind::Direct => "直连",
            ActionKind::Reject => "拒绝",
            ActionKind::Proxy => "走代理",
        }
    }

}

/// 新增/编辑规则的表单。
#[derive(Debug, Clone)]
struct RuleForm {
    editing: Option<usize>,
    name: String,
    rows: Vec<MatchRow>,
    action: ActionKind,
    /// 「走代理」时选中的代理下标
    proxy: usize,
    /// 自测预填时按名字指定代理，提交前会换成下标
    proxy_name: Option<String>,
    error: Option<String>,
}

impl RuleForm {
    fn blank() -> Self {
        Self {
            editing: None,
            name: String::new(),
            rows: vec![MatchRow {
                kind: MatchKind::DomainSuffix,
                value: String::new(),
            }],
            action: ActionKind::Proxy,
            proxy: 0,
            proxy_name: None,
            error: None,
        }
    }

    fn from_rule(index: usize, rule: &Rule, proxies: &[NamedProxy]) -> Self {
        let (action, proxy) = match &rule.action {
            RuleAction::Simple(s) if s == "Reject" => (ActionKind::Reject, 0),
            RuleAction::Simple(_) => (ActionKind::Direct, 0),
            RuleAction::Proxy { Proxy } => {
                let idx = proxies.iter().position(|p| p.name == *Proxy).unwrap_or(0);
                (ActionKind::Proxy, idx)
            }
        };

        Self {
            editing: Some(index),
            name: rule.name.clone().unwrap_or_default(),
            rows: rule
                .matches
                .iter()
                .map(|pattern| match pattern {
                    MatchPattern::Process(v) => MatchRow { kind: MatchKind::Process, value: v.clone() },
                    MatchPattern::HostGlob(v) => MatchRow { kind: MatchKind::HostGlob, value: v.clone() },
                    MatchPattern::Domain(v) => MatchRow { kind: MatchKind::Domain, value: v.clone() },
                    MatchPattern::DomainSuffix(v) => MatchRow { kind: MatchKind::DomainSuffix, value: v.clone() },
                    MatchPattern::DomainKeyword(v) => MatchRow { kind: MatchKind::DomainKeyword, value: v.clone() },
                    MatchPattern::IpCidr(v) => MatchRow { kind: MatchKind::IpCidr, value: v.to_string() },
                    MatchPattern::Port(v) => MatchRow { kind: MatchKind::Port, value: v.to_string() },
                    MatchPattern::PortRange(a, b) => MatchRow { kind: MatchKind::PortRange, value: format!("{}-{}", a, b) },
                })
                .collect(),
            action,
            proxy,
            proxy_name: None,
            error: None,
        }
    }

    fn build(&self, proxies: &[NamedProxy]) -> Result<Rule, String> {
        if self.rows.is_empty() {
            return Err("至少要有一条匹配条件".to_string());
        }

        let mut matches = Vec::with_capacity(self.rows.len());
        for row in &self.rows {
            matches.push(row.kind.build(&row.value)?);
        }

        let action = match self.action {
            ActionKind::Direct => RuleAction::Simple("Direct".to_string()),
            ActionKind::Reject => RuleAction::Simple("Reject".to_string()),
            ActionKind::Proxy => {
                let chosen = self.proxy_name.as_ref().and_then(|name| {
                    proxies.iter().position(|proxy| proxy.name == *name)
                });
                let index = chosen.unwrap_or(self.proxy);
                let proxy = proxies
                    .get(index)
                    .ok_or_else(|| "还没有代理服务器可选，先去「代理」页加一个".to_string())?;
                RuleAction::Proxy {
                    Proxy: proxy.name.clone(),
                }
            }
        };

        let name = self.name.trim();
        Ok(Rule {
            name: if name.is_empty() { None } else { Some(name.to_string()) },
            matches,
            action,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Proxies,
    Rules,
}

impl Tab {
    fn label(self) -> &'static str {
        match self {
            Tab::Dashboard => "仪表盘",
            Tab::Proxies => "代理",
            Tab::Rules => "规则表",
        }
    }
}

struct App {
    scale: f32,
    /// 当前窗口实时宽高（设备像素），驱动响应式折行与弹窗自适应
    win_width: f32,
    win_height: f32,
    tab: Tab,
    status: Status,
    config: Option<Config>,
    /// 配置文件实际路径（启动守护进程时要用）
    config_path: Option<PathBuf>,
    /// 点了「启动服务」后开始计时，超时还没上线就提示手动命令
    start_pending: Option<std::time::Instant>,
    /// 点「启动服务」时 daemon.log 的字节偏移，只扫描这之后新增的日志行，防止抓到历史旧错
    start_log_offset: Option<u64>,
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
    /// 自测用的自动提交已经触发过
    auto_submit_done: bool,
    /// 正在编辑的代理表单（None 表示没打开）
    proxy_form: Option<ProxyForm>,
    /// 正在编辑的规则表单
    rule_form: Option<RuleForm>,
    /// 路由组里当前的进程号（每秒刷新）
    cgroup_procs: Vec<u32>,
    /// 「把程序放进路由组」输入框内容
    pid_input: String,
    /// 正在运行的程序名（规则表单里点一下就填上）
    process_names: Vec<String>,
    connections: Vec<ConnectionRecord>,
    /// 连接记录表关键词筛选（匹配程序名、目标地址或规则名）
    conn_search: String,
    /// 连接记录表快捷筛选（全部 / TCP / UDP / 仅失败）
    conn_filter: ConnFilter,
    /// 全量日志弹窗开着没有
    logs_open: bool,
    /// 已经提醒过「守护进程是旧版本」了
    stale_daemon_noted: bool,
    ipc: IpcClient,
    socket_path: String,
    notice: Option<(String, TextKind)>,
    logs: Vec<String>,
}

impl Application for App {
    type Executor = iced::executor::Default;
    type Message = Message;
    type Theme = Pixel;
    type Flags = (f32, f32, f32);

    fn new((scale, win_width, win_height): Self::Flags) -> (Self, Command<Message>) {
        (
            Self {
                scale,
                win_width,
                win_height,
                tab: initial_tab(),
                status: Status::default(),
                config: None,
                config_path: None,
                start_pending: None,
                start_log_offset: None,
                stop_pending: false,
                stop_requested: false,
                started_at: std::time::Instant::now(),
                auto_stop_done: false,
                auto_start_done: false,
                auto_submit_done: false,
                proxy_form: prefilled_proxy_form().or_else(|| {
                    (initial_form() == Some(Tab::Proxies)).then(ProxyForm::blank)
                }),
                rule_form: prefilled_rule_form()
                    .or_else(|| (initial_form() == Some(Tab::Rules)).then(RuleForm::blank)),
                cgroup_procs: Vec::new(),
                pid_input: String::new(),
                process_names: Vec::new(),
                connections: Vec::new(),
                conn_search: String::new(),
                conn_filter: ConnFilter::All,
                // 自测用：ROUTETILE_LOG=1 一进来就把日志弹窗打开，方便看排版
                logs_open: std::env::var("ROUTETILE_LOG").is_ok(),
                stale_daemon_noted: false,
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
                Ok((config, path, created)) => {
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
                    let proxy_count = config.proxies.len();
                    self.config = Some(config);

                    // 没有 pkexec 就没法从界面提权，只能让用户自己去终端跑；
                    // 完整命令放进日志，界面上的提示才有地方兑现。
                    if !pkexec_available() {
                        self.log(
                            "WM",
                            &format!("手动启动命令：{}", manual_daemon_command(&path)),
                        );
                    }

                    if created {
                        self.log("CONF", "第一次运行：已自动建好配置文件");
                        self.notice = Some((
                            format!(
                                "已经替你建好配置文件：{}。现在去「代理」页加一个代理服务器就能用了",
                                path.display()
                            ),
                            TextKind::Green,
                        ));
                    } else if proxy_count == 0 {
                        self.notice = Some((
                            "配置里还没有代理服务器，去「代理」页加一个".to_string(),
                            TextKind::Gold,
                        ));
                    } else {
                        self.notice = None;
                    }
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
                self.start_log_offset = Some(current_daemon_log_len());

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
                        "已弹出密码框，输完自动上线".to_string(),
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
                    // 命令本身够长，别塞进提示行里；放进「日志」页备查
                    self.log("WM", &format!("手动启动命令：{}", manual));
                    self.notice = Some((
                        format!("自动启动失败：{}。手动命令记在 ▤ 日志里", why),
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
            // ---------- 代理服务器增删改 ----------
            Message::ProxyNew => {
                self.proxy_form = Some(ProxyForm::blank());
                self.tab = Tab::Proxies;
            }
            Message::ProxyEdit(index) => {
                if let Some(proxy) = self.config.as_ref().and_then(|c| c.proxies.get(index)) {
                    self.proxy_form = Some(ProxyForm::from_proxy(index, proxy));
                    self.tab = Tab::Proxies;
                }
            }
            Message::ProxyDelete(index) => {
                let Some(config) = self.config.as_ref() else {
                    return Command::none();
                };
                let Some(proxy) = config.proxies.get(index) else {
                    return Command::none();
                };

                // 规则里还在引用它就不能删，否则配置会直接不合法
                let name = proxy.name.clone();
                let used_by: Vec<String> = config
                    .rules
                    .iter()
                    .filter(|rule| matches!(&rule.action, RuleAction::Proxy { Proxy } if *Proxy == name))
                    .map(|rule| rule.name.clone().unwrap_or_else(|| "未命名规则".to_string()))
                    .collect();

                if !used_by.is_empty() {
                    self.notice = Some((
                        format!("「{}」还被这些规则用着，先改规则：{}", name, used_by.join("、")),
                        TextKind::Red,
                    ));
                    return Command::none();
                }

                if let Some(config) = self.config.as_mut() {
                    config.proxies.remove(index);
                }
                self.log("CONF", &format!("已删除代理 {}", name));
                return self.save_config_now();
            }
            Message::ProxyFormName(value) => {
                if let Some(form) = self.proxy_form.as_mut() {
                    form.name = value;
                }
            }
            Message::ProxyFormHost(value) => {
                if let Some(form) = self.proxy_form.as_mut() {
                    form.host = value;
                }
            }
            Message::ProxyFormPort(value) => {
                if let Some(form) = self.proxy_form.as_mut() {
                    form.port = value;
                }
            }
            Message::ProxyFormKindSet(kind) => {
                if let Some(form) = self.proxy_form.as_mut() {
                    form.kind = kind;
                }
            }
            Message::ProxyFormUser(value) => {
                if let Some(form) = self.proxy_form.as_mut() {
                    form.user = value;
                }
            }
            Message::ProxyFormPass(value) => {
                if let Some(form) = self.proxy_form.as_mut() {
                    form.pass = value;
                }
            }
            Message::ProxyFormSubmit => {
                let Some(form) = self.proxy_form.clone() else {
                    return Command::none();
                };
                let proxy = match form.build() {
                    Ok(proxy) => proxy,
                    Err(e) => {
                        if let Some(current) = self.proxy_form.as_mut() {
                            current.error = Some(e);
                        }
                        return Command::none();
                    }
                };

                let Some(config) = self.config.as_mut() else {
                    return Command::none();
                };

                // 改名字要检查是否撞名（规则靠名字找代理）
                let editing = form.editing;
                let clash = config
                    .proxies
                    .iter()
                    .enumerate()
                    .any(|(idx, existing)| Some(idx) != editing && existing.name == proxy.name);
                if clash {
                    if let Some(current) = self.proxy_form.as_mut() {
                        current.error = Some(format!("已经有叫「{}」的代理了", proxy.name));
                    }
                    return Command::none();
                }

                let was_renamed = editing
                    .and_then(|idx| config.proxies.get(idx))
                    .map(|old| old.name.clone())
                    .filter(|old| *old != proxy.name);

                match editing {
                    Some(idx) => config.proxies[idx] = proxy.clone(),
                    None => config.proxies.push(proxy.clone()),
                }

                // 改名后把规则里的引用一起改掉，别留下悬空引用
                if let Some(old_name) = was_renamed {
                    for rule in config.rules.iter_mut() {
                        if let RuleAction::Proxy { Proxy } = &mut rule.action {
                            if *Proxy == old_name {
                                *Proxy = proxy.name.clone();
                            }
                        }
                    }
                }

                self.proxy_form = None;
                self.log("CONF", &format!("已保存代理 {}", proxy.name));
                return self.save_config_now();
            }
            Message::ProxyFormCancel => {
                self.proxy_form = None;
            }

            // ---------- 规则增删改 ----------
            Message::RuleNew => {
                if self.config.as_ref().map_or(true, |c| c.proxies.is_empty()) {
                    self.notice = Some((
                        "先在「代理」页加一个代理服务器，规则才有得选".to_string(),
                        TextKind::Gold,
                    ));
                    self.tab = Tab::Proxies;
                    return Command::none();
                }
                self.rule_form = Some(RuleForm::blank());
                self.tab = Tab::Rules;
            }
            Message::RuleEdit(index) => {
                let proxies = self
                    .config
                    .as_ref()
                    .map(|c| c.proxies.clone())
                    .unwrap_or_default();
                if let Some(rule) = self.config.as_ref().and_then(|c| c.rules.get(index)) {
                    self.rule_form = Some(RuleForm::from_rule(index, rule, &proxies));
                    self.tab = Tab::Rules;
                }
            }
            Message::RuleDelete(index) => {
                let removed = self
                    .config
                    .as_mut()
                    .and_then(|config| (index < config.rules.len()).then(|| config.rules.remove(index)));

                if let Some(removed) = removed {
                    let label = removed
                        .name
                        .unwrap_or_else(|| format!("第 {} 条", index + 1));
                    self.log("CONF", &format!("已删除规则 {}", label));
                }
                self.rule_form = None;
                return self.save_config_now();
            }
            Message::RuleMove(index, delta) => {
                let Some(config) = self.config.as_mut() else {
                    return Command::none();
                };
                let target = index as isize + delta as isize;
                if target < 0 || target as usize >= config.rules.len() {
                    return Command::none();
                }
                config.rules.swap(index, target as usize);
                self.log("CONF", "规则顺序已调整（顺序决定谁先生效）");
                return self.save_config_now();
            }
            Message::RuleFormName(value) => {
                if let Some(form) = self.rule_form.as_mut() {
                    form.name = value;
                }
            }
            Message::RuleFormActionSet(kind) => {
                if let Some(form) = self.rule_form.as_mut() {
                    form.action = kind;
                }
            }
            Message::RuleFormProxySet(index) => {
                if let Some(form) = self.rule_form.as_mut() {
                    form.proxy = index;
                }
            }
            Message::RuleFormRowKindSet(row, kind) => {
                if let Some(form) = self.rule_form.as_mut() {
                    if let Some(row) = form.rows.get_mut(row) {
                        // 换了类型，旧的值多半不再适用（端口换成域名之类），清掉
                        if row.kind != kind {
                            row.kind = kind;
                            row.value.clear();
                        }
                    }
                }
            }
            Message::RuleFormRowValue(row, value) => {
                if let Some(form) = self.rule_form.as_mut() {
                    if let Some(row) = form.rows.get_mut(row) {
                        row.value = value;
                    }
                }
            }
            Message::RuleFormRowAdded => {
                if let Some(form) = self.rule_form.as_mut() {
                    form.rows.push(MatchRow {
                        kind: MatchKind::DomainSuffix,
                        value: String::new(),
                    });
                }
            }
            Message::RuleFormRowRemoved(row) => {
                if let Some(form) = self.rule_form.as_mut() {
                    if form.rows.len() > 1 {
                        form.rows.remove(row);
                    }
                }
            }
            Message::RuleFormSubmit => {
                let Some(form) = self.rule_form.clone() else {
                    return Command::none();
                };
                let proxies = self
                    .config
                    .as_ref()
                    .map(|c| c.proxies.clone())
                    .unwrap_or_default();

                let rule = match form.build(&proxies) {
                    Ok(rule) => rule,
                    Err(e) => {
                        if let Some(current) = self.rule_form.as_mut() {
                            current.error = Some(e);
                        }
                        return Command::none();
                    }
                };

                let Some(config) = self.config.as_mut() else {
                    return Command::none();
                };
                match form.editing {
                    Some(idx) if idx < config.rules.len() => config.rules[idx] = rule,
                    _ => config.rules.push(rule),
                }

                self.rule_form = None;
                self.log("CONF", "规则已保存");
                return self.save_config_now();
            }
            Message::RuleFormCancel => {
                self.rule_form = None;
            }
            Message::DefaultActionPicked(choice) => {
                let Some(config) = self.config.as_mut() else {
                    return Command::none();
                };

                let next = match choice {
                    ActionChoice::Direct => ProxyAction::Direct,
                    ActionChoice::Reject => ProxyAction::Reject,
                    ActionChoice::Proxy { index, .. } => match config.proxies.get(index) {
                        Some(proxy) => proxy_action_of(proxy),
                        None => return Command::none(),
                    },
                };

                // 点的就是当前这个，不用写盘也不用记日志
                if config.default_action == next {
                    return Command::none();
                }

                config.default_action = next;
                let description = describe_proxy_action(&config.default_action);
                self.log("CONF", &format!("默认动作改成 {}", description));
                return self.save_config_now();
            }

            Message::SaveDone(result) => match result {
                Ok(path) => {
                    self.log("CONF", &format!("配置已写入 {}", path));
                    // 写成功了立刻让守护进程重读，规则马上生效
                    if self.status.running {
                        return self.update(Message::ReloadConfig);
                    }
                    self.notice = Some((format!("配置已保存：{}", path), TextKind::Green));
                }
                Err(e) => {
                    self.log("CONF", &format!("写配置失败：{}", e));
                    self.notice = Some((
                        format!("配置没写进去：{}。这次改动只在界面的内存里，重启就没了", e),
                        TextKind::Red,
                    ));
                }
            },
            Message::PidInputChanged(value) => {
                self.pid_input = value;
            }
            Message::AddToCgroup => {
                let input = self.pid_input.trim().to_string();
                if input.is_empty() {
                    self.notice = Some((
                        "先填一个进程号，或者进程名（比如 chrome）".to_string(),
                        TextKind::Gold,
                    ));
                    return Command::none();
                }

                let cgroup = self.cgroup_path();
                return Command::perform(
                    add_processes_to_cgroup(cgroup, input),
                    Message::AddToCgroupDone,
                );
            }
            Message::AddToCgroupDone(result) => match result {
                Ok(message) => {
                    self.log("CGRP", &message);
                    self.notice = Some((message, TextKind::Green));
                    self.cgroup_procs = read_cgroup_pids(&self.cgroup_path());
                    self.pid_input.clear();
                }
                Err(e) => {
                    self.log("CGRP", &format!("放进路由组失败：{}", e));
                    self.notice = Some((format!("放进路由组失败：{}", e), TextKind::Red));
                }
            },
            Message::LogOpen => {
                self.logs_open = true;
            }
            Message::LogClose => {
                self.logs_open = false;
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
                            self.start_log_offset = None;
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
                            // 只扫描本次点「启动服务」之后新写进 daemon.log 的内容，
                            // 避免把以前残留的旧 Error 误报成这次失败。
                            if started.elapsed().as_secs() >= 2 {
                                if let Some(reason) = last_failure_since_offset(self.start_log_offset) {
                                    self.start_pending = None;
                                    self.start_log_offset = None;
                                    self.log("WM", &format!("守护进程启动失败：{}", reason));
                                    self.notice = Some((
                                        format!(
                                            "启动失败：{}。完整日志：{}",
                                            reason,
                                            daemon_log_path().display()
                                        ),
                                        TextKind::Red,
                                    ));
                                }
                            }

                            if started.elapsed().as_secs() >= 30 {
                                self.start_pending = None;
                                self.start_log_offset = None;
                                self.log("WM", "等了 30 秒仍未上线，可能授权被取消");
                                self.notice = Some((
                                    format!(
                                        "等了 30 秒还没上线：可能取消了密码框，也可能启动报错。原因看 {}",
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
                if self.rule_form.is_some() {
                    self.process_names = running_process_names(8);
                }

                if self.status.running {
                    self.cgroup_procs = read_cgroup_pids(&self.cgroup_path());
                } else {
                    self.cgroup_procs.clear();
                }

                // 自测用：ROUTETILE_AUTOSUBMIT_MS=2000 时自动点一次表单上的「保存并生效」
                if let Ok(ms) = std::env::var("ROUTETILE_AUTOSUBMIT_MS") {
                    if let Ok(ms) = ms.parse::<u64>() {
                        if !self.auto_submit_done
                            && self.started_at.elapsed().as_millis() as u64 >= ms
                        {
                            let pending = if self.proxy_form.is_some() {
                                Some(Message::ProxyFormSubmit)
                            } else if self.rule_form.is_some() {
                                Some(Message::RuleFormSubmit)
                            } else {
                                None
                            };

                            if let Some(pending) = pending {
                                self.auto_submit_done = true;
                                self.log("TEST", "自测：自动提交表单");

                                let submit = self.update(pending);
                                let next_tick = Command::perform(
                                    async {
                                        tokio::time::sleep(tokio::time::Duration::from_secs(1))
                                            .await;
                                    },
                                    |_| Message::Tick,
                                );
                                return Command::batch(vec![submit, next_tick]);
                            }
                        }
                    }
                }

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
                    // 旧守护进程缺少字段时保留未知状态，并提示重启加载新版本。
                    if !self.stale_daemon_noted
                        && conns.iter().any(|c| {
                            c.time.is_empty() || c.status == ConnectionStatus::Unknown
                        })
                    {
                        self.stale_daemon_noted = true;
                        self.log("WM", "守护进程还是旧版本：连接记录缺少时间或状态，停止后重新启动服务");
                    }
                    self.connections = conns;
                }
            }
            Message::ConnSearchChanged(text) => {
                self.conn_search = text;
            }
            Message::ConnFilterSet(filter) => {
                self.conn_filter = filter;
            }
            Message::ClearConnections => {
                self.connections.clear();
                if self.status.running {
                    let ipc = self.ipc.clone();
                    return Command::perform(
                        async move {
                            ipc.clear_connections()
                                .await
                                .map_err(|e| format!("{}", e))
                        },
                        Message::ClearConnectionsDone,
                    );
                }
            }
            Message::ClearConnectionsDone(result) => match result {
                Ok(msg) => {
                    self.notice = Some((msg, TextKind::Green));
                }
                Err(err) => {
                    self.notice = Some((format!("清空连接记录失败：{}", err), TextKind::Red));
                }
            },
            Message::WindowResized(width, height) => {
                self.win_width = width as f32 * self.scale;
                self.win_height = height as f32 * self.scale;
            }
        }

        Command::none()
    }

    fn subscription(&self) -> Subscription<Message> {
        iced::event::listen_with(|event, _status| match event {
            iced::Event::Window(_, iced::window::Event::Resized { width, height }) => {
                Some(Message::WindowResized(width, height))
            }
            _ => None,
        })
    }

    fn view(&self) -> El<'_> {
        let p = |n: f32| self.dev(n);

        let mut header_row = row![
            iced::widget::Image::new(logo::header_image_handle())
                .width(Length::Fixed(p(36.0)))
                .height(Length::Fixed(p(36.0)))
                .filter_method(iced::widget::image::FilterMethod::Nearest),
            Space::with_width(Length::Fixed(p(10.0))),
            text("ROUTETILE").size(p(DEV_BIG)).style(TextKind::Gold),
        ]
        .align_items(iced::Alignment::Center);
        if self.win_width >= 920.0 {
            header_row = header_row
                .push(Space::with_width(Length::Fixed(p(16.0))))
                .push(text("进程级网络代理").size(p(DEV_TEXT)).style(TextKind::Muted));
        }
        header_row = header_row
            .push(Space::with_width(Length::Fill))
            .push(self.status_lamp());

        let header = container(header_row)
            .style(PanelKind::Header)
            .padding([p(8.0), p(12.0)])
            .width(Length::Fill);

        // 操作按钮挪到菜单栏右边：图标 + 悬浮提示
        let actions = row![
            icon_action(
                "▶",
                if self.start_pending.is_some() {
                    "等待授权…"
                } else {
                    "启动服务"
                },
                ButtonKind::Primary,
                self.can_start().then_some(Message::StartDaemon),
                p(DEV_TEXT)
            ),
            Space::with_width(Length::Fixed(p(4.0))),
            icon_action(
                "■",
                if self.stop_pending { "停止中…" } else { "停止服务" },
                ButtonKind::Danger,
                self.can_stop().then_some(Message::StopDaemon),
                p(DEV_TEXT)
            ),
            Space::with_width(Length::Fixed(p(4.0))),
            icon_action(
                "↻",
                "重新载入配置",
                ButtonKind::Secondary,
                self.status.running.then_some(Message::ReloadConfig),
                p(DEV_TEXT)
            ),
            Space::with_width(Length::Fixed(p(4.0))),
            icon_action(
                "▤",
                "日志",
                ButtonKind::Secondary,
                Some(Message::LogOpen),
                p(DEV_TEXT)
            ),
            Space::with_width(Length::Fixed(p(12.0))),
        ]
        .align_items(iced::Alignment::Center);

        let tabs = row![
            Space::with_width(Length::Fixed(p(12.0))),
            tab_button(Tab::Dashboard, self.tab, p(DEV_TEXT)),
            Space::with_width(Length::Fixed(p(6.0))),
            tab_button(Tab::Proxies, self.tab, p(DEV_TEXT)),
            Space::with_width(Length::Fixed(p(6.0))),
            tab_button(Tab::Rules, self.tab, p(DEV_TEXT)),
            Space::with_width(Length::Fixed(p(6.0))),
            Space::with_width(Length::Fill),
            actions,
        ]
        .align_items(iced::Alignment::Center);

        // 有表单在编辑时，正文整块换成「遮罩 + 弹窗」，背后的列表不再渲染，
        // 就不会出现点了列表却改到表单的情况
        let body: El = if self.logs_open {
            self.modal(self.log_modal_view())
        } else if let Some(form) = &self.proxy_form {
            self.modal(proxy_form_view(form, self.dev(DEV_TEXT)))
        } else if let Some(form) = &self.rule_form {
            let proxies = self
                .config
                .as_ref()
                .map(|c| c.proxies.as_slice())
                .unwrap_or(&[]);
            self.modal(rule_form_view(
                form,
                proxies,
                &self.process_names,
                self.dev(DEV_TEXT),
            ))
        } else {
            container(match self.tab {
                Tab::Dashboard => self.dashboard_view(),
                Tab::Proxies => self.proxies_view(),
                Tab::Rules => self.rules_view(),
            })
            .style(PanelKind::Panel)
            .padding(p(12.0))
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
        };

        let mut footer_row = row![
            text(format!("v{}", env!("CARGO_PKG_VERSION")))
                .size(p(DEV_TEXT))
                .style(TextKind::Muted),
        ]
        .align_items(iced::Alignment::Center);
        if self.win_width >= 820.0 {
            footer_row = footer_row
                .push(Space::with_width(Length::Fixed(p(8.0))))
                .push(text("·").size(p(DEV_TEXT)).style(TextKind::Muted))
                .push(Space::with_width(Length::Fixed(p(8.0))))
                .push(text(self.socket_path.clone()).size(p(DEV_TEXT)).style(TextKind::Muted));
        }
        footer_row = footer_row.push(Space::with_width(Length::Fill));

        let footer = container(footer_row)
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
    /// 守护进程正在接管的 cgroup 路径。
    fn cgroup_path(&self) -> String {
        if self.status.cgroup.is_empty() {
            "/sys/fs/cgroup/routetile".to_string()
        } else {
            self.status.cgroup.clone()
        }
    }

    /// 「启动服务」能不能点。
    fn can_start(&self) -> bool {
        !self.status.running && self.config.is_some() && self.start_pending.is_none()
    }

    /// 「停止服务」能不能点。
    fn can_stop(&self) -> bool {
        self.status.running && !self.stop_pending
    }

    /// 设备像素 → 逻辑像素。
    fn dev(&self, n: f32) -> f32 {
        n / self.scale
    }

    /// 把表单包成弹窗：背后一层遮罩，中间一个带投影的对话框（随窗口大小自适应）。
    fn modal<'a>(&'a self, card: El<'a>) -> El<'a> {
        let size = self.dev(DEV_TEXT);
        let max_modal_w = (self.win_width - 48.0).max(360.0);
        let modal_w = (self.win_width * 0.80).clamp(480.0, 1120.0).min(max_modal_w);
        let modal_h = (self.win_height * 0.80).clamp(360.0, 920.0);

        container(
            container(scrollable(card).height(Length::Shrink))
                .style(PanelKind::Modal)
                .padding(size * 0.8)
                .width(Length::Fixed(self.dev(modal_w)))
                .max_height(self.dev(modal_h)),
        )
        .style(PanelKind::Backdrop)
        .width(Length::Fill)
        .height(Length::Fill)
        .center_x()
        .center_y()
        .into()
    }

    fn log(&mut self, level: &str, message: &str) {
        let line = format!("[{}] {}", level, message);
        self.logs.push(line);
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


        let stats_section: El = if self.win_width >= 1160.0 {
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
                self.stat_block("直连", &self.status.direct.to_string(), TextKind::Green),
                Space::with_width(Length::Fixed(p(8.0))),
                self.stat_block(
                    "拒绝",
                    &self.status.rejected.to_string(),
                    if self.status.rejected > 0 { TextKind::Red } else { TextKind::Muted },
                ),
                Space::with_width(Length::Fixed(p(8.0))),
                self.stat_block("规则数", &rule_count.to_string(), TextKind::Muted),
                Space::with_width(Length::Fixed(p(8.0))),
                self.stat_block("代理数", &proxy_count.to_string(), TextKind::Muted),
            ]
            .into()
        } else {
            column![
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
                    self.stat_block("直连", &self.status.direct.to_string(), TextKind::Green),
                ],
                Space::with_height(Length::Fixed(p(8.0))),
                row![
                    self.stat_block(
                        "拒绝",
                        &self.status.rejected.to_string(),
                        if self.status.rejected > 0 { TextKind::Red } else { TextKind::Muted },
                    ),
                    Space::with_width(Length::Fixed(p(8.0))),
                    self.stat_block("规则数", &rule_count.to_string(), TextKind::Muted),
                    Space::with_width(Length::Fixed(p(8.0))),
                    self.stat_block("代理数", &proxy_count.to_string(), TextKind::Muted),
                ],
            ]
            .into()
        };

        let mut body = column![
            stats_section,
            Space::with_height(Length::Fixed(p(8.0))),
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
            "等待密码框".to_string()
        } else if self.stop_pending {
            "正在停止".to_string()
        } else {
            match (&self.config, running) {
                (None, _) => "$ routetile-cli gen-config   # 先生成配置文件".to_string(),
                (Some(config), false) if config.proxies.is_empty() => {
                    "配置里还没有代理服务器：先去「代理」页加一个".to_string()
                }
                (Some(_), false) if !pkexec_available() => {
                    "这台机器没有 pkexec：在终端里 sudo 跑 routetile-daemon，命令在 ▤ 日志里".to_string()
                }
                (Some(_), false) => "还没启动".to_string(),
                (Some(_), true) => "● 守护进程在线".to_string(),
            }
        };
        body = body.push(container(text(hint).size(p(DEV_TEXT)).style(TextKind::Muted)));

        // 管谁。默认就是「全部程序」，不需要天天看，所以只用一行灰字说清；
        // 「只几个程序」是配置文件里的开关（intercept = "Cgroup"），
        // 那种情况下才把名单框露出来。
        let scope = self
            .config
            .as_ref()
            .map(|config| config.intercept)
            .unwrap_or_default();

        body = body.push(Space::with_height(Length::Fixed(p(8.0))));

        match scope {
            InterceptScope::All => {}
            InterceptScope::Cgroup => {
                let mut group = column![
                    text("只接管下面名单里的程序".to_string())
                        .size(p(DEV_TEXT))
                        .style(TextKind::Muted),
                    Space::with_height(Length::Fixed(p(6.0))),
                    row![
                        text_input("填进程号（如 2481）或程序名（如 chrome）", &self.pid_input)
                            .size(p(DEV_TEXT))
                            .padding(p(DEV_TEXT) * 0.35)
                            .width(Length::Fill)
                            .on_input(Message::PidInputChanged),
                        Space::with_width(Length::Fixed(p(8.0))),
                        pixel_button(
                            "放进去",
                            ButtonKind::Primary,
                            running.then_some(Message::AddToCgroup),
                            p(DEV_TEXT)
                        ),
                    ]
                    .align_items(iced::Alignment::Center),
                    Space::with_height(Length::Fixed(p(6.0))),
                    text(format!(
                        "已经在管：{} 个 · {}",
                        self.cgroup_procs.len(),
                        self.cgroup_path()
                    ))
                    .size(p(DEV_TEXT))
                    .style(TextKind::Muted),
                ];

                if running && self.cgroup_procs.is_empty() {
                    group = group.push(Space::with_height(Length::Fixed(p(4.0))));
                    group = group.push(
                        text("名单是空的：现在什么都没被接管".to_string())
                            .size(p(DEV_TEXT))
                            .style(TextKind::Red),
                    );
                }

                body = body.push(
                    container(group)
                        .style(PanelKind::Inset)
                        .padding(p(10.0))
                        .width(Length::Fill),
                );
            }
        }

        // 代理与规则分别在自己的页面管理；仪表盘下半区始终留给连接记录表。
        body = body.push(Space::with_height(Length::Fixed(p(8.0))));
        body = body.push(self.dashboard_conn_panel(Length::Fill));

        body.into()
    }

    /// 全量日志弹窗，通过右上角日志按钮打开。
    fn log_modal_view(&self) -> El<'_> {
        let p = |n: f32| self.dev(n);
        let size = p(DEV_TEXT);

        let mut lines = column![];
        if self.logs.is_empty() {
            lines = lines.push(
                text("暂无记录".to_string())
                    .size(size)
                    .style(TextKind::Muted),
            );
        } else {
            for line in self.logs.iter().rev() {
                lines = lines.push(text(line.clone()).size(size).style(log_line_kind(line)));
            }
        }

        // 表单自己有金框，日志没有，所以这儿得自己画一圈，不然弹窗没边
        container(column![
            row![
                text("日志".to_string()).size(size).style(TextKind::Gold),
                Space::with_width(Length::Fill),
                pixel_button(
                    "关闭",
                    ButtonKind::Secondary,
                    Some(Message::LogClose),
                    size
                ),
            ]
            .align_items(iced::Alignment::Center),
            Space::with_height(Length::Fixed(p(8.0))),
            // 高度随当前窗口自适应，既不会缩成 0，也不在小屏上顶出窗口
            scrollable(lines).height(Length::Fixed(p((self.win_height * 0.56).clamp(240.0, 740.0)))),
        ])
        .style(PanelKind::Accent)
        .padding(size * 0.8)
        .into()
    }

    /// 仪表盘下半块：连接记录表，显示路由选择及实际连接状态（支持上下+左右完整滚动，不截断字段）。
    fn dashboard_conn_panel(&self, height: Length) -> El<'_> {
        let p = |n: f32| self.dev(n);
        let size = p(DEV_TEXT);
        let gap = p(10.0);

        let filtered: Vec<&ConnectionRecord> = self
            .connections
            .iter()
            .rev()
            .filter(|r| record_matches_filter(r, self.conn_filter, &self.conn_search))
            .collect();

        // 等宽点阵字体下按当前展示内容动态算列宽，保证目标、程序名、规则名全量显示不被截断，
        // 超出窗口宽度时自动出现底部横向滚动条，左右滑动表头和内容同步移动。
        let mut target_dev = 360.0_f32;
        let mut process_dev = 160.0_f32;
        let mut rule_dev = 140.0_f32;
        for record in &filtered {
            let target_str = format!("{}:{}", record.info.destination, record.info.port);
            target_dev = target_dev.max(mono_width_dev(&target_str, DEV_TEXT) + 18.0);
            let proc_str = record.info.process.as_deref().unwrap_or("?");
            process_dev = process_dev.max(mono_width_dev(proc_str, DEV_TEXT) + 18.0);
            let rule_str = record.rule_name.as_deref().unwrap_or("默认");
            rule_dev = rule_dev.max(mono_width_dev(rule_str, DEV_TEXT) + 18.0);
        }

        // 宽屏下让「目标」列自然铺满剩余空间，避免右边留大片空白；内容更宽时照常触发横向滚动
        let other_cols_dev = 110.0 + 56.0 + process_dev + rule_dev + 72.0 + 110.0 + 18.0 + 6.0 * 10.0 + 64.0;
        let available_target_dev = (self.win_width - other_cols_dev).max(360.0);
        target_dev = target_dev.max(available_target_dev);

        let time_col = p(110.0);
        let proto_col = p(56.0);
        let target_col = p(target_dev);
        let process_col = p(process_dev);
        let rule_col = p(rule_dev);
        let action_col = p(72.0);
        let status_col = p(110.0);
        // 尾部留出纵向滚动条余量，防止最右侧状态列被滚动条压住
        let right_pad = p(18.0);

        // 表头与数据行放进同一个双向滚动容器，左右滑动时列头与内容严格对齐
        let header = row![
            container(text("时间").size(size).style(TextKind::Muted))
                .width(Length::Fixed(time_col)),
            Space::with_width(Length::Fixed(gap)),
            container(text("协议").size(size).style(TextKind::Muted))
                .width(Length::Fixed(proto_col)),
            Space::with_width(Length::Fixed(gap)),
            container(text("目标").size(size).style(TextKind::Muted))
                .width(Length::Fixed(target_col)),
            Space::with_width(Length::Fixed(gap)),
            container(text("程序").size(size).style(TextKind::Muted))
                .width(Length::Fixed(process_col)),
            Space::with_width(Length::Fixed(gap)),
            container(text("命中规则").size(size).style(TextKind::Muted))
                .width(Length::Fixed(rule_col)),
            Space::with_width(Length::Fixed(gap)),
            container(text("动作").size(size).style(TextKind::Muted))
                .width(Length::Fixed(action_col)),
            Space::with_width(Length::Fixed(gap)),
            container(text("状态").size(size).style(TextKind::Muted))
                .width(Length::Fixed(status_col)),
            Space::with_width(Length::Fixed(right_pad)),
        ]
        .align_items(iced::Alignment::Center);

        let mut rows = column![];

        if self.connections.is_empty() {
            rows = rows.push(
                text(if self.status.running {
                    "暂无连接记录".to_string()
                } else {
                    "守护进程没运行，采不到连接".to_string()
                })
                .size(size)
                .style(TextKind::Muted),
            );
        } else if filtered.is_empty() {
            rows = rows.push(
                text("当前筛选条件下没有匹配的连接记录".to_string())
                    .size(size)
                    .style(TextKind::Muted),
            );
        } else {
            for record in &filtered {
                let target = format!("{}:{}", record.info.destination, record.info.port);
                let process = record
                    .info
                    .process
                    .clone()
                    .unwrap_or_else(|| "?".to_string());
                let kind = if record.action.contains("拒绝") {
                    TextKind::Red
                } else if record.action.contains("代理") {
                    TextKind::Cyan
                } else {
                    TextKind::Green
                };

                let time = if record.time.is_empty() {
                    "--:--:--".to_string()
                } else {
                    record.time.clone()
                };

                // 命中的是哪条规则（没命中就走默认动作）
                let rule = record
                    .rule_name
                    .clone()
                    .unwrap_or_else(|| "默认".to_string());

                let monitor_offline = !self.status.running
                    && matches!(record.status, ConnectionStatus::Connecting | ConnectionStatus::Connected);
                let current_status = if monitor_offline {
                    ConnectionStatus::Unknown
                } else {
                    record.status
                };
                let (status_label, status_kind) = connection_status_label(current_status);
                let status_cell: El<'_> = container(
                    text(status_label).size(size).style(status_kind),
                )
                .width(Length::Fixed(status_col))
                .into();
                let hint = if monitor_offline {
                    Some("守护进程已离线，无法获取连接当前状态".to_string())
                } else {
                    record.error.clone().or_else(|| {
                        (record.status == ConnectionStatus::Unknown)
                            .then(|| "守护进程未提供状态，停止后重新启动服务".to_string())
                    })
                };
                let status_cell: El<'_> = match hint {
                    Some(reason) => tooltip(
                        status_cell,
                        container(text(reason).size(size).style(TextKind::Inherit))
                            .max_width(p(520.0)),
                        tooltip::Position::Left,
                    )
                    .gap(p(4.0))
                    .padding(p(8.0))
                    .style(PanelKind::Accent)
                    .into(),
                    None => status_cell,
                };

                let (proto_label, proto_kind) = match record.info.protocol {
                    Protocol::Tcp => ("TCP", TextKind::Muted),
                    Protocol::Udp => ("UDP", TextKind::Cyan),
                };

                rows = rows.push(
                    row![
                        container(text(time).size(size).style(TextKind::Muted))
                            .width(Length::Fixed(time_col)),
                        Space::with_width(Length::Fixed(gap)),
                        container(text(proto_label).size(size).style(proto_kind))
                            .width(Length::Fixed(proto_col)),
                        Space::with_width(Length::Fixed(gap)),
                        container(text(target).size(size).style(TextKind::Gold))
                            .width(Length::Fixed(target_col)),
                        Space::with_width(Length::Fixed(gap)),
                        container(text(process).size(size).style(TextKind::Muted))
                            .width(Length::Fixed(process_col)),
                        Space::with_width(Length::Fixed(gap)),
                        container(text(rule).size(size).style(TextKind::Muted))
                            .width(Length::Fixed(rule_col)),
                        Space::with_width(Length::Fixed(gap)),
                        container(
                            text(short_action(&record.action).to_string())
                                .size(size)
                                .style(kind)
                        )
                        .width(Length::Fixed(action_col)),
                        Space::with_width(Length::Fixed(gap)),
                        status_cell,
                        Space::with_width(Length::Fixed(right_pad)),
                    ]
                    .align_items(iced::Alignment::Center),
                );
            }
        }

        let filter_btn = |label: &'static str, kind: ConnFilter| {
            let style = if self.conn_filter == kind {
                ButtonKind::Primary
            } else {
                ButtonKind::Secondary
            };
            pixel_button(label, style, Some(Message::ConnFilterSet(kind)), size)
        };

        let title = if self.conn_filter == ConnFilter::All && self.conn_search.trim().is_empty() {
            format!("连接记录表（{}）", self.connections.len())
        } else {
            format!("连接记录表（{}/{}）", filtered.len(), self.connections.len())
        };

        let toolbar: El = if self.win_width >= 1180.0 {
            row![
                text(title).size(size).style(TextKind::Muted),
                Space::with_width(Length::Fixed(p(10.0))),
                text_input("筛选：程序 / 目标 / 规则", &self.conn_search)
                    .on_input(Message::ConnSearchChanged)
                    .size(size)
                    .padding([p(4.0), p(8.0)])
                    .width(Length::Fill),
                Space::with_width(Length::Fixed(p(8.0))),
                filter_btn("全部", ConnFilter::All),
                Space::with_width(Length::Fixed(p(4.0))),
                filter_btn("TCP", ConnFilter::Tcp),
                Space::with_width(Length::Fixed(p(4.0))),
                filter_btn("UDP", ConnFilter::Udp),
                Space::with_width(Length::Fixed(p(4.0))),
                filter_btn("仅失败", ConnFilter::Failed),
                Space::with_width(Length::Fixed(p(8.0))),
                pixel_button(
                    "清空",
                    ButtonKind::Danger,
                    (!self.connections.is_empty()).then_some(Message::ClearConnections),
                    size,
                ),
            ]
            .align_items(iced::Alignment::Center)
            .into()
        } else {
            column![
                row![
                    text(title).size(size).style(TextKind::Muted),
                    Space::with_width(Length::Fixed(p(10.0))),
                    text_input("筛选：程序 / 目标 / 规则", &self.conn_search)
                        .on_input(Message::ConnSearchChanged)
                        .size(size)
                        .padding([p(4.0), p(8.0)])
                        .width(Length::Fill),
                ]
                .align_items(iced::Alignment::Center),
                Space::with_height(Length::Fixed(p(6.0))),
                row![
                    filter_btn("全部", ConnFilter::All),
                    Space::with_width(Length::Fixed(p(4.0))),
                    filter_btn("TCP", ConnFilter::Tcp),
                    Space::with_width(Length::Fixed(p(4.0))),
                    filter_btn("UDP", ConnFilter::Udp),
                    Space::with_width(Length::Fixed(p(4.0))),
                    filter_btn("仅失败", ConnFilter::Failed),
                    Space::with_width(Length::Fill),
                    pixel_button(
                        "清空",
                        ButtonKind::Danger,
                        (!self.connections.is_empty()).then_some(Message::ClearConnections),
                        size,
                    ),
                ]
                .align_items(iced::Alignment::Center),
            ]
            .into()
        };

        let table = scrollable(column![
            header,
            Space::with_height(Length::Fixed(p(4.0))),
            rows,
            Space::with_height(Length::Fixed(p(14.0))),
        ])
        .direction(iced::widget::scrollable::Direction::Both {
            vertical: iced::widget::scrollable::Properties::new(),
            horizontal: iced::widget::scrollable::Properties::new(),
        })
        .width(Length::Fill)
        .height(Length::Fill);

        container(column![
            toolbar,
            Space::with_height(Length::Fixed(p(6.0))),
            table,
        ])
        .style(PanelKind::Inset)
        .padding(p(10.0))
        .width(Length::Fill)
        .height(height)
        .into()
    }

    /// 把内存里的配置写回文件（成功后由 Message::SaveDone 触发热重载）。
    fn save_config_now(&mut self) -> Command<Message> {
        let (Some(config), Some(path)) = (self.config.as_ref(), self.config_path.clone()) else {
            self.notice = Some(("还没有配置文件，先在上面生成一个".to_string(), TextKind::Red));
            return Command::none();
        };

        let text = config.to_document();
        Command::perform(write_config(path, text), Message::SaveDone)
    }

    fn proxies_view(&self) -> El<'_> {
        let size = self.dev(DEV_TEXT);
        let gap = self.dev(8.0);

        let Some(config) = &self.config else {
            return empty_panel(
                "没有配置",
                "先在上面生成或指定一个配置文件",
                self.dev(DEV_TEXT),
                self.dev(DEV_BIG),
            );
        };

        let mut list = column![
            container(
                text("应用请直接连接目标，不要启用 Clash 系统代理或应用内代理；RouteTile 接管 TCP 和 UDP（含 QUIC / DNS）后按规则转发。UDP 走代理需使用 SOCKS5 代理；root 程序和本机回环连接暂不接管。")
                    .size(size)
                    .style(TextKind::Muted)
                    .width(Length::Fill),
            )
            .style(PanelKind::Inset)
            .padding(self.dev(10.0))
            .width(Length::Fill),
            Space::with_height(Length::Fixed(gap)),
            row![
                text("代理服务器")
                    .size(size)
                    .style(TextKind::Muted),
                Space::with_width(Length::Fill),
                pixel_button(
                    "+ 新增代理",
                    ButtonKind::Primary,
                    Some(Message::ProxyNew),
                    size
                ),
                Space::with_width(Length::Fixed(self.dev(10.0))),
            ]
            .align_items(iced::Alignment::Center),
            Space::with_height(Length::Fixed(gap)),
        ];

        if config.proxies.is_empty() {
            list = list.push(
                container(
                    text("还没有代理服务器：点右上角 + 新增")
                        .size(size)
                        .style(TextKind::Muted),
                )
                .style(PanelKind::Inset)
                .padding(self.dev(10.0))
                .width(Length::Fill),
            );
        }

        let mut first = true;
        for (idx, proxy) in config.proxies.iter().enumerate() {
            if !first {
                list = list.push(Space::with_height(Length::Fixed(self.dev(6.0))));
            }
            first = false;

            let mut facts = row![
                text(format!("▸ {}", proxy.name))
                    .size(size)
                    .style(TextKind::Gold),
                Space::with_width(Length::Fixed(self.dev(12.0))),
                text(format!("{:?}", proxy.proxy_type))
                    .size(size)
                    .style(TextKind::Cyan),
                Space::with_width(Length::Fixed(self.dev(12.0))),
                text(proxy.addr.to_string())
                    .size(size)
                    .style(TextKind::Muted),
            ]
            .align_items(iced::Alignment::Center);

            if let Some(auth) = &proxy.auth {
                facts = facts.push(Space::with_width(Length::Fixed(self.dev(12.0))));
                facts = facts.push(
                    text(format!("用户 {}", auth.username))
                        .size(size)
                        .style(TextKind::Muted),
                );
            }

            let card = row![
                facts.width(Length::Fill),
                pixel_button("编辑", ButtonKind::Secondary, Some(Message::ProxyEdit(idx)), size),
                Space::with_width(Length::Fixed(self.dev(6.0))),
                pixel_button("删除", ButtonKind::Danger, Some(Message::ProxyDelete(idx)), size),
            ]
            .align_items(iced::Alignment::Center);

            list = list.push(
                container(card)
                    .style(PanelKind::Inset)
                    .padding(self.dev(8.0))
                    .width(Length::Fill),
            );
        }

        scrollable(list).height(Length::Fill).into()
    }

    fn rules_view(&self) -> El<'_> {
        let size = self.dev(DEV_TEXT);
        let gap = self.dev(8.0);

        let Some(config) = &self.config else {
            return empty_panel(
                "没有配置",
                "先在上面生成或指定一个配置文件",
                self.dev(DEV_TEXT),
                self.dev(DEV_BIG),
            );
        };

        let mut list = column![
            row![
                Space::with_width(Length::Fill),
                pixel_button(
                    "+ 新增规则",
                    ButtonKind::Primary,
                    Some(Message::RuleNew),
                    size
                ),
                Space::with_width(Length::Fixed(self.dev(10.0))),
            ]
            .align_items(iced::Alignment::Center),
            Space::with_height(Length::Fixed(gap)),
        ];

        if config.rules.is_empty() {
            list = list.push(
                container(
                    text("还没有规则，都按默认动作处理")
                        .size(size)
                        .style(TextKind::Muted),
                )
                .style(PanelKind::Inset)
                .padding(self.dev(10.0))
                .width(Length::Fill),
            );
        }

        let total = config.rules.len();
        let mut first = true;

        for (idx, rule) in config.rules.iter().enumerate() {
            if !first {
                list = list.push(Space::with_height(Length::Fixed(self.dev(6.0))));
            }
            first = false;

            let name = rule
                .name
                .clone()
                .unwrap_or_else(|| format!("规则 {}", idx + 1));
            let patterns = rule
                .matches
                .iter()
                .map(describe_match)
                .collect::<Vec<_>>()
                .join(" + ");

            let left = column![
                row![
                    text(format!("{:02}", idx + 1)).size(size).style(TextKind::Muted),
                    Space::with_width(Length::Fixed(self.dev(10.0))),
                    text(name).size(size).style(TextKind::Gold),
                    Space::with_width(Length::Fixed(self.dev(10.0))),
                    text(format!("→ {}", describe_action(&rule.action)))
                        .size(size)
                        .style(TextKind::Cyan),
                ]
                .align_items(iced::Alignment::Center),
                text(patterns).size(size).style(TextKind::Muted),
            ]
            .spacing(self.dev(4.0))
            .width(Length::Fill);

            let card = row![
                left,
                pixel_button(
                    "↑",
                    ButtonKind::Secondary,
                    (idx > 0).then_some(Message::RuleMove(idx, -1)),
                    size
                ),
                Space::with_width(Length::Fixed(self.dev(4.0))),
                pixel_button(
                    "↓",
                    ButtonKind::Secondary,
                    (idx + 1 < total).then_some(Message::RuleMove(idx, 1)),
                    size
                ),
                Space::with_width(Length::Fixed(self.dev(6.0))),
                pixel_button("编辑", ButtonKind::Secondary, Some(Message::RuleEdit(idx)), size),
                Space::with_width(Length::Fixed(self.dev(6.0))),
                pixel_button("删除", ButtonKind::Danger, Some(Message::RuleDelete(idx)), size),
            ]
            .align_items(iced::Alignment::Center);

            list = list.push(
                container(card)
                    .style(PanelKind::Inset)
                    .padding(self.dev(8.0))
                    .width(Length::Fill),
            );
        }

        // 兜底行排在最下面、编号接着往下排：顺序和「都不命中时」一眼就懂，不用写字解释。
        //
        // 动作用下拉列表选。以前是「点一下换一个」，代理一多就得数着点几下；
        // 更糟的是显示文字只有地址和类型，两个地址一样的代理看着一模一样，像卡住了。
        list = list.push(Space::with_height(Length::Fixed(self.dev(6.0))));
        list = list.push(
            container(
                row![
                    text(format!("{:02}", total + 1)).size(size).style(TextKind::Muted),
                    Space::with_width(Length::Fixed(self.dev(10.0))),
                    text("其它".to_string()).size(size).style(TextKind::Gold),
                    Space::with_width(Length::Fixed(self.dev(10.0))),
                    pick_list(
                        action_choices(config),
                        current_action_choice(config),
                        Message::DefaultActionPicked,
                    )
                    .text_size(size)
                    .padding([size * 0.25, size * 0.5])
                    .width(Length::Fixed(self.dev(320.0)))
                    .style(PickKind::Default),
                ]
                .align_items(iced::Alignment::Center),
            )
            .style(PanelKind::Inset)
            .padding(self.dev(8.0))
            .width(Length::Fill),
        );

        scrollable(list).height(Length::Fill).into()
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

    // 只有当前页签带 ▶。不要为了「宽度一致」而给其它页签加占位：
    // 按钮宽度是跟着内容撑开的，前面多一个东西就会把文字整体推右。
    let label = if active {
        format!("▶ {}", tab.label())
    } else {
        tab.label().to_string()
    };

    button(text(label).size(size))
        .padding([size * 0.30, size * 0.50])
        .style(kind)
        .on_press(Message::TabSelected(tab))
        .into()
}

/// 一行「标题 + 输入框」。
fn labeled_input(
    label: &str,
    placeholder: &str,
    value: &str,
    size: f32,
    make: impl Fn(String) -> Message + 'static,
) -> El<'static> {
    column![
        text(label.to_string()).size(size).style(TextKind::Muted),
        text_input(placeholder, value)
            .size(size)
            .padding(size * 0.35)
            .width(Length::Fill)
            .on_input(make),
    ]
    .spacing(size * 0.2)
    .into()
}

fn proxy_form_view(form: &ProxyForm, size: f32) -> El<'static> {
    let title = if form.editing.is_some() {
        "编辑代理服务器"
    } else {
        "新增代理服务器"
    };

    // 保存 / 取消放在标题行右边：表单再长按钮也不会被挤到看不见的地方
    let mut body = column![
        row![
            text(title.to_string()).size(size).style(TextKind::Gold),
            Space::with_width(Length::Fill),
            pixel_button(
                "保存并生效",
                ButtonKind::Primary,
                Some(Message::ProxyFormSubmit),
                size
            ),
            Space::with_width(Length::Fixed(size * 0.4)),
            pixel_button(
                "取消",
                ButtonKind::Secondary,
                Some(Message::ProxyFormCancel),
                size
            ),
        ]
        .align_items(iced::Alignment::Center),
        labeled_input(
            "名字",
            "local-proxy",
            &form.name,
            size,
            Message::ProxyFormName
        ),
        // 地址拆成两格：IP 和端口各填各的，不用记「中间要加冒号」这种规矩
        column![
            text("地址".to_string()).size(size).style(TextKind::Muted),
            row![
                text_input("127.0.0.1", &form.host)
                    .size(size)
                    .padding(size * 0.35)
                    .width(Length::Fill)
                    .on_input(Message::ProxyFormHost),
                Space::with_width(Length::Fixed(size * 0.4)),
                text_input("7897", &form.port)
                    .size(size)
                    .padding(size * 0.35)
                    .width(Length::Fixed(size * 5.0))
                    .on_input(Message::ProxyFormPort),
            ]
            .align_items(iced::Alignment::Center),
        ]
        .spacing(size * 0.2),
        // 两个选项都摆出来，选中那个高亮，不用写「点一下换」
        row![
            text("类型").size(size).style(TextKind::Muted),
            Space::with_width(Length::Fixed(size * 0.6)),
            {
                let mut kinds = row![].align_items(iced::Alignment::Center);
                for kind in [ProxyKind::Http, ProxyKind::Socks5] {
                    let style = if form.kind == kind {
                        ButtonKind::Primary
                    } else {
                        ButtonKind::Secondary
                    };
                    kinds = kinds.push(pixel_button(
                        kind.label(),
                        style,
                        Some(Message::ProxyFormKindSet(kind)),
                        size,
                    ));
                    kinds = kinds.push(Space::with_width(Length::Fixed(size * 0.3)));
                }
                kinds
            },
        ]
        .align_items(iced::Alignment::Center),
        labeled_input(
            "用户名",
            "user",
            &form.user,
            size,
            Message::ProxyFormUser
        ),
        labeled_input(
            "密码",
            "password",
            &form.pass,
            size,
            Message::ProxyFormPass
        ),
    ]
    .spacing(size * 0.4);

    if let Some(error) = &form.error {
        body = body.push(text(error.clone()).size(size).style(TextKind::Red));
    }

    container(body)
        .style(PanelKind::Accent)
        .padding(size * 0.8)
        .width(Length::Fill)
        .into()
}

fn rule_form_view(
    form: &RuleForm,
    proxies: &[NamedProxy],
    processes: &[String],
    size: f32,
) -> El<'static> {
    let title = if form.editing.is_some() {
        "编辑规则"
    } else {
        "新增规则"
    };

    // 保存 / 取消放在标题行右边，长表单也不会把按钮滚到看不见
    let mut body = column![
        row![
            text(title.to_string()).size(size).style(TextKind::Gold),
            Space::with_width(Length::Fill),
            pixel_button(
                "保存并生效",
                ButtonKind::Primary,
                Some(Message::RuleFormSubmit),
                size
            ),
            Space::with_width(Length::Fixed(size * 0.4)),
            pixel_button(
                "取消",
                ButtonKind::Secondary,
                Some(Message::RuleFormCancel),
                size
            ),
        ]
        .align_items(iced::Alignment::Center),
        labeled_input(
            "规则名",
            "GitHub 走代理",
            &form.name,
            size,
            Message::RuleFormName
        ),
    ]
    .spacing(size * 0.4);

    for (idx, row) in form.rows.iter().enumerate() {
        let can_remove = form.rows.len() > 1;
        // 条件类型用下拉列表选。以前是「点一下换一个」，想切到最后一个得点七下；
        // 后来改成八个按钮全摆出来，行是清楚了，但一条条件就占掉两行高度。
        // 下拉一格里全是选项，行高也回到一行。
        body = body.push(
            row![
                pick_list(
                    MatchKind::ALL,
                    Some(row.kind),
                    move |kind| Message::RuleFormRowKindSet(idx, kind),
                )
                .text_size(size)
                .padding([size * 0.25, size * 0.5])
                .width(Length::Fixed(size * 8.0))
                .style(PickKind::Default),
                Space::with_width(Length::Fixed(size * 0.4)),
                text_input(row.kind.hint(), &row.value)
                    .size(size)
                    .padding(size * 0.35)
                    .width(Length::Fill)
                    .on_input(move |value| Message::RuleFormRowValue(idx, value)),
                Space::with_width(Length::Fixed(size * 0.4)),
                pixel_button(
                    "删",
                    ButtonKind::Danger,
                    can_remove.then_some(Message::RuleFormRowRemoved(idx)),
                    size
                ),
            ]
            .align_items(iced::Alignment::Center),
        );

        // 填「程序」这一行时，直接把正在跑的程序列出来点选，省得去打名字
        if row.kind == MatchKind::Process && !processes.is_empty() {
            // 一行最多放四个，放不下就换行，免得横向撑破面板
            for chunk in processes.chunks(4) {
                let mut chips = row![].align_items(iced::Alignment::Center);

                for (position, name) in chunk.iter().enumerate() {
                    if position > 0 {
                        chips = chips.push(Space::with_width(Length::Fixed(size * 0.3)));
                    }

                    chips = chips.push(pixel_button(
                        name.clone(),
                        ButtonKind::Secondary,
                        Some(Message::RuleFormRowValue(idx, name.clone())),
                        size,
                    ));
                }

                body = body.push(chips);
            }
        }
    }

    body = body.push(pixel_button(
        "+ 再加一条条件",
        ButtonKind::Secondary,
        Some(Message::RuleFormRowAdded),
        size,
    ));

    let mut action_row = row![
        text("命中后".to_string()).size(size).style(TextKind::Muted),
        Space::with_width(Length::Fixed(size * 0.5)),
    ]
    .align_items(iced::Alignment::Center);

    for kind in [ActionKind::Proxy, ActionKind::Direct, ActionKind::Reject] {
        let style = if form.action == kind {
            ButtonKind::Primary
        } else {
            ButtonKind::Secondary
        };
        action_row = action_row.push(pixel_button(
            kind.label(),
            style,
            Some(Message::RuleFormActionSet(kind)),
            size,
        ));
        action_row = action_row.push(Space::with_width(Length::Fixed(size * 0.3)));
    }

    // 走代理时还要选具体哪个代理：下拉列表，一格里全是名字
    if form.action == ActionKind::Proxy {
        action_row = action_row.push(Space::with_width(Length::Fixed(size * 0.5)));

        if proxies.len() > 1 {
            let choices: Vec<ActionChoice> = proxies
                .iter()
                .enumerate()
                .map(|(index, proxy)| ActionChoice::Proxy {
                    index,
                    name: proxy.name.clone(),
                })
                .collect();

            let selected = proxies.get(form.proxy).map(|proxy| ActionChoice::Proxy {
                index: form.proxy,
                name: proxy.name.clone(),
            });

            action_row = action_row.push(
                pick_list(choices, selected, |choice| match choice {
                    ActionChoice::Proxy { index, .. } => Message::RuleFormProxySet(index),
                    _ => Message::RuleFormProxySet(0),
                })
                .text_size(size)
                .padding([size * 0.25, size * 0.5])
                .width(Length::Fixed(size * 8.0))
                .style(PickKind::Default),
            );
        } else if let Some(proxy) = proxies.first() {
            // 只有一个代理，它就是唯一的去处，写成正文就行
            action_row = action_row.push(
                text(proxy.name.clone()).size(size).style(TextKind::Cyan),
            );
        } else {
            action_row = action_row.push(
                text("（还没有代理）").size(size).style(TextKind::Red),
            );
        }
    }

    body = body.push(action_row);

    if let Some(error) = &form.error {
        body = body.push(text(error.clone()).size(size).style(TextKind::Red));
    }

    container(body)
        .style(PanelKind::Accent)
        .padding(size * 0.8)
        .width(Length::Fill)
        .into()
}

/// 把一个代理服务器变成「经它转发」这个动作。
fn proxy_action_of(proxy: &NamedProxy) -> ProxyAction {
    ProxyAction::Proxy(ProxyTarget {
        addr: proxy.addr,
        proxy_type: proxy.proxy_type,
        auth: proxy.auth.clone(),
    })
}

/// 默认动作落在第几个代理上。
///
/// 配置里只存地址和类型、不存名字，两个地址一样的代理都会匹配；
/// 这种情况下取最靠前的那个，界面上只高亮它一个（不然两个都亮着，看着像坏了）。
fn selected_proxy_index(action: &ProxyAction, proxies: &[NamedProxy]) -> Option<usize> {
    let ProxyAction::Proxy(target) = action else {
        return None;
    };

    proxies
        .iter()
        .position(|p| p.addr == target.addr && p.proxy_type == target.proxy_type)
}

/// 日志行怎么上色：出错红、IPC 青、配置金，其它灰。
fn log_line_kind(line: &str) -> TextKind {
    if line.contains("失败") || line.contains("失去") || line.contains("拒绝") {
        TextKind::Red
    } else if line.starts_with("[IPC]") {
        TextKind::Cyan
    } else if line.starts_with("[CONF]") {
        TextKind::Gold
    } else {
        TextKind::Muted
    }
}

/// 成功建立连接与连接正常结束分开显示，不把网页是否可用混进来。
fn connection_status_label(status: ConnectionStatus) -> (&'static str, TextKind) {
    match status {
        ConnectionStatus::Unknown => ("未知", TextKind::Muted),
        ConnectionStatus::Connecting => ("连接中", TextKind::Gold),
        ConnectionStatus::Connected => ("已连接", TextKind::Green),
        ConnectionStatus::Closed => ("已结束", TextKind::Muted),
        ConnectionStatus::Failed => ("失败", TextKind::Red),
        ConnectionStatus::Rejected => ("已拒绝", TextKind::Red),
    }
}

/// 动作只留两个字：「经代理 ceshi」这种留给日志看，列表里对齐最重要。
fn short_action(action: &str) -> &'static str {
    if action.contains("拒绝") {
        "拒绝"
    } else if action.contains("代理") {
        "代理"
    } else {
        "直连"
    }
}

/// 估算点阵等宽字体下的显示宽度（设备像素）：ASCII 半宽、中文等宽字符全宽。
fn mono_width_dev(text: &str, font_dev: f32) -> f32 {
    text.chars()
        .map(|c| if c.is_ascii() { font_dev * 0.5 } else { font_dev })
        .sum()
}

/// 正在运行的程序名，给规则表单点选用。
///
/// 只挑当前用户跑着的（内核线程和系统服务列出来也没法配），
/// 并且按「同名进程有几个」排序 —— 浏览器这种多进程程序会自己冒到前面。
fn running_process_names(limit: usize) -> Vec<String> {
    use std::collections::HashMap;

    let mut counts: HashMap<String, usize> = HashMap::new();

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };

    let my_uid = unsafe { libc::geteuid() };

    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_str()
            .and_then(|text| text.parse::<u32>().ok())
            .is_none()
        {
            continue;
        }

        // 没有 exe 的多半是内核线程
        if std::fs::read_link(entry.path().join("exe")).is_err() {
            continue;
        }

        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };

        let uid = status
            .lines()
            .find(|line| line.starts_with("Uid:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|text| text.parse::<u32>().ok());

        if uid != Some(my_uid) {
            continue;
        }

        let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };

        let name = comm.trim().to_string();
        if name.is_empty() {
            continue;
        }

        *counts.entry(name).or_insert(0) += 1;
    }

    let mut names: Vec<(String, usize)> = counts.into_iter().collect();
    names.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    names
        .into_iter()
        .take(limit)
        .map(|(name, _)| name)
        .collect()
}

/// 读路由组里的进程号。
fn read_cgroup_pids(cgroup: &str) -> Vec<u32> {
    let path = format!("{}/cgroup.procs", cgroup.trim_end_matches('/'));
    std::fs::read_to_string(path)
        .map(|text| {
            text.lines()
                .filter_map(|line| line.trim().parse::<u32>().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// 把进程（按进程号或进程名）放进路由组。
async fn add_processes_to_cgroup(cgroup: String, input: String) -> Result<String, String> {
    // 把找到的进程连同它们的子进程一起搬：浏览器这种多进程程序，
    // 真正建连接的是子进程（网络服务进程），只搬父进程等于没搬
    let pids = with_descendants(resolve_pids(&input)?);
    let procs_path = format!("{}/cgroup.procs", cgroup.trim_end_matches('/'));

    let mut added = 0usize;
    let mut failures = Vec::new();

    for pid in &pids {
        // 注意不能 truncate：cgroup.procs 是一个「写入即移交」的控制文件，
        // 每次 write 移交一个进程，跟普通文件语义不同
        match std::fs::OpenOptions::new()
            .write(true)
            .open(&procs_path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, format!("{}\n", pid).as_bytes()))
        {
            Ok(()) => added += 1,
            Err(e) => failures.push(format!("{}（{}）", pid, describe_io(&e))),
        }
    }

    if added == 0 {
        return Err(format!(
            "一个都没放进去：{}",
            failures.into_iter().take(3).collect::<Vec<_>>().join("、")
        ));
    }

    let mut message = format!("已把 {} 个进程放进路由组（新连接才生效，记得刷新页面）", added);
    if !failures.is_empty() {
        message.push_str(&format!("；失败的：{}", failures.join("、")));
    }
    Ok(message)
}

/// 收集这些进程的所有子孙进程（父进程在 cgroup 里，已有子进程不会自己跟过去）。
fn with_descendants(roots: Vec<u32>) -> Vec<u32> {
    let tree = process_tree();

    let mut all = Vec::new();
    let mut queue = roots;

    while let Some(pid) = queue.pop() {
        if all.contains(&pid) {
            continue;
        }
        all.push(pid);

        for (child, parent) in &tree {
            if *parent == pid && !all.contains(child) {
                queue.push(*child);
            }
        }
    }

    all
}

/// 扫 /proc 得到 (子进程, 父进程) 对照表。
fn process_tree() -> Vec<(u32, u32)> {
    let mut pairs = Vec::new();

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return pairs;
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|text| text.parse::<u32>().ok()) else {
            continue;
        };

        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };

        let parent = status
            .lines()
            .find(|line| line.starts_with("PPid:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|text| text.parse::<u32>().ok());

        if let Some(parent) = parent {
            pairs.push((pid, parent));
        }
    }

    pairs
}

/// 输入是数字就当进程号，否则用 pgrep 按名字找。
fn resolve_pids(input: &str) -> Result<Vec<u32>, String> {
    let input = input.trim();

    if let Ok(pid) = input.parse::<u32>() {
        return Ok(vec![pid]);
    }

    let output = std::process::Command::new("pgrep")
        .arg("-f")
        .arg(input)
        .output()
        .map_err(|e| format!("调用 pgrep 失败: {}", e))?;

    let me = std::process::id();
    let pids: Vec<u32> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .filter(|pid| *pid != me)
        .collect();

    if pids.is_empty() {
        return Err(format!("没找到命令行里带「{}」的进程", input));
    }

    Ok(pids)
}

fn describe_io(error: &std::io::Error) -> String {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => "权限不足，路由组还是 root 的".to_string(),
        std::io::ErrorKind::NotFound => "进程不存在".to_string(),
        _ => error.to_string(),
    }
}

/// 写配置文件：先写临时文件再改名，避免写到一半留下半个文件。
async fn write_config(path: PathBuf, text: String) -> Result<String, String> {
    write_config_sync(&path, &text)?;
    Ok(path.display().to_string())
}

fn write_config_sync(path: &Path, text: &str) -> Result<(), String> {
    let temp = path.with_extension("toml.tmp");

    std::fs::write(&temp, text).map_err(|e| describe_write_error(path, &e))?;
    std::fs::rename(&temp, path).map_err(|e| describe_write_error(path, &e))?;

    Ok(())
}

fn describe_write_error(path: &Path, error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        format!(
            "{} 属于 root，普通用户改不了；用 sudo 改它，或者把配置放到 ~/.config/routetile/",
            path.display()
        )
    } else {
        format!("写入 {} 失败: {}", path.display(), error)
    }
}

/// 菜单栏右侧的图标按钮：鼠标悬浮才显示名字。
fn icon_action(
    glyph: &'static str,
    hint: &str,
    kind: ButtonKind,
    message: Option<Message>,
    size: f32,
) -> El<'static> {
    let icon = button(text(glyph.to_string()).size(size))
        .padding([size * 0.30, size * 0.45])
        .style(kind);

    let icon: El<'static> = match message {
        Some(message) => icon.on_press(message).into(),
        None => icon.into(),
    };

    tooltip(
        icon,
        text(hint.to_string()).size(size).style(TextKind::Inherit),
        tooltip::Position::Bottom,
    )
    .gap(size * 0.2)
    .padding(size * 0.4)
    .style(PanelKind::Accent)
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
        MatchPattern::Process(p) => format!("程序={}", p),
        MatchPattern::HostGlob(g) => format!("主机={}", g),
        MatchPattern::Domain(d) => format!("域名={}", d),
        MatchPattern::DomainSuffix(d) => format!("后缀={}", d),
        MatchPattern::DomainKeyword(d) => format!("关键词={}", d),
        MatchPattern::IpCidr(net) => format!("网段={}", net),
        MatchPattern::Port(p) => format!("端口={}", p),
        MatchPattern::PortRange(a, b) => format!("端口={}-{}", a, b),
    }
}

/// 初始标签页，可用 `ROUTETILE_TAB=proxies|rules` 指定。
/// 自测用：`ROUTETILE_FORM_PROXY="名字|地址|Http|用户名|密码"` 预填代理表单。
fn prefilled_proxy_form() -> Option<ProxyForm> {
    let raw = std::env::var("ROUTETILE_FORM_PROXY").ok()?;
    let parts: Vec<&str> = raw.split('|').collect();

    let mut form = ProxyForm::blank();
    form.name = parts.first().unwrap_or(&"").to_string();
    // 自测里还是写一整个 "IP:端口"，这儿按最后一个冒号拆开
    let addr = parts.get(1).unwrap_or(&"").to_string();
    if let Some((host, port)) = addr.rsplit_once(':') {
        form.host = host.to_string();
        form.port = port.to_string();
    } else {
        form.host = addr;
    }
    if let Some(kind) = parts.get(2) {
        form.kind = if kind.eq_ignore_ascii_case("socks5") {
            ProxyKind::Socks5
        } else {
            ProxyKind::Http
        };
    }
    form.user = parts.get(3).unwrap_or(&"").to_string();
    form.pass = parts.get(4).unwrap_or(&"").to_string();

    Some(form)
}

/// 自测用：`ROUTETILE_FORM_RULE="名字|域名后缀=github.com;端口=443|Proxy:local-proxy"`
fn prefilled_rule_form() -> Option<RuleForm> {
    let raw = std::env::var("ROUTETILE_FORM_RULE").ok()?;
    let parts: Vec<&str> = raw.split('|').collect();

    let mut form = RuleForm::blank();
    form.name = parts.first().unwrap_or(&"").to_string();

    if let Some(conditions) = parts.get(1) {
        form.rows = conditions
            .split(';')
            .filter(|chunk| !chunk.trim().is_empty())
            .map(|chunk| {
                let (kind, value) = chunk.split_once('=').unwrap_or((chunk, ""));
                let kind = match kind.trim() {
                    "精确域名" | "Domain" => MatchKind::Domain,
                    "域名关键词" | "DomainKeyword" => MatchKind::DomainKeyword,
                    "程序" | "程序/命令" | "命令" | "Process" => MatchKind::Process,
                    "主机通配" | "HostGlob" => MatchKind::HostGlob,
                    "网段" | "IpCidr" => MatchKind::IpCidr,
                    "端口" | "Port" => MatchKind::Port,
                    "端口段" | "PortRange" => MatchKind::PortRange,
                    _ => MatchKind::DomainSuffix,
                };
                MatchRow {
                    kind,
                    value: value.trim().to_string(),
                }
            })
            .collect();
    }

    if let Some(action) = parts.get(2) {
        let action = action.trim();
        if action.eq_ignore_ascii_case("direct") {
            form.action = ActionKind::Direct;
        } else if action.eq_ignore_ascii_case("reject") {
            form.action = ActionKind::Reject;
        } else {
            form.action = ActionKind::Proxy;
            form.proxy_name = action.split_once(':').map(|(_, name)| name.trim().to_string());
        }
    }

    Some(form)
}

/// 自测用：`ROUTETILE_FORM=proxy|rule` 时一进来就把对应表单打开，方便看排版。
fn initial_form() -> Option<Tab> {
    match std::env::var("ROUTETILE_FORM").as_deref() {
        Ok("proxy") => Some(Tab::Proxies),
        Ok("rule") => Some(Tab::Rules),
        _ => None,
    }
}

fn initial_tab() -> Tab {
    match std::env::var("ROUTETILE_TAB").as_deref() {
        Ok("proxies") => Tab::Proxies,
        Ok("rules") => Tab::Rules,
        // 连接表已经并进仪表盘，老脚本里传 connections 就直接落在仪表盘
        Ok("connections") => Tab::Dashboard,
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

/// 找到第一个已存在的配置文件（并转成绝对路径），供托盘直接启停服务时使用。
pub(crate) fn find_existing_config_path() -> Option<PathBuf> {
    for path in candidate_paths() {
        if path.exists() {
            return Some(std::fs::canonicalize(&path).unwrap_or(path));
        }
    }
    None
}

async fn load_config() -> Result<(Config, PathBuf, bool), String> {
    let mut tried = Vec::new();

    for path in candidate_paths() {
        if !path.exists() {
            tried.push(path.display().to_string());
            continue;
        }

        match Config::from_file(&path) {
            // 转成绝对路径：启动守护进程时 cwd 已不是界面进程的 cwd
            Ok(config) => {
                let absolute = std::fs::canonicalize(&path).unwrap_or(path);
                return Ok((config, absolute, false));
            }
            Err(e) => {
                // 文件存在但读不懂：不能用「自动新建」把它悄悄覆盖掉
                return Err(format!("{} 读不懂（{}）。它可能是手改出错，修一下再打开", path.display(), e));
            }
        }
    }

    let _ = tried;
    // 一个都没找到：自己建一份空配置，别让用户先去敲命令
    let path = default_config_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("建不了目录 {}: {}", dir.display(), e))?;
    }
    write_config_sync(&path, &Config::default().to_document())?;

    let config = Config::from_file(&path).map_err(|e| format!("新建的配置读不回来: {}", e))?;
    let absolute = std::fs::canonicalize(&path).unwrap_or(path);
    Ok((config, absolute, true))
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

/// 当前守护进程日志文件长度（字节），用于只读取本次启动之后新增的日志。
fn current_daemon_log_len() -> u64 {
    std::fs::metadata(daemon_log_path())
        .map(|m| m.len())
        .unwrap_or(0)
}

/// 从守护进程日志里找「这次启动」新写下的错误说明（只看 `offset` 之后的字节）。
fn last_failure_since_offset(offset: Option<u64>) -> Option<String> {
    failure_reason_in_log(&daemon_log_path(), offset?)
}

/// 守护进程日志轮转阈值（2 MB）：启动时超过该体积自动归档为 `daemon.log.1`。
const MAX_DAEMON_LOG_BYTES: u64 = 2 * 1024 * 1024;

/// 日志超过上限时轮转为 `<path>.1`（覆盖旧备份），防止长期使用无限膨胀。
fn rotate_log_if_needed(path: &Path, max_bytes: u64) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() <= max_bytes {
        return;
    }
    let backup = PathBuf::from(format!("{}.1", path.display()));
    let _ = std::fs::remove_file(&backup);
    let _ = std::fs::rename(path, &backup);
}

/// 判断连接记录是否命中当前界面筛选栏（协议/状态快捷项 + 关键词）。
fn record_matches_filter(record: &ConnectionRecord, filter: ConnFilter, query: &str) -> bool {
    let kind_ok = match filter {
        ConnFilter::All => true,
        ConnFilter::Tcp => record.info.protocol == Protocol::Tcp,
        ConnFilter::Udp => record.info.protocol == Protocol::Udp,
        ConnFilter::Failed => record.status == ConnectionStatus::Failed,
    };
    if !kind_ok {
        return false;
    }

    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }

    let dest = format!("{}:{}", record.info.destination, record.info.port).to_ascii_lowercase();
    let proc_name = record
        .info
        .process
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let rule_name = record
        .rule_name
        .as_deref()
        .unwrap_or("默认")
        .to_ascii_lowercase();

    let ancestor_hit = record
        .info
        .ancestors
        .iter()
        .any(|a| a.to_ascii_lowercase().contains(&q));

    dest.contains(&q) || proc_name.contains(&q) || rule_name.contains(&q) || ancestor_hit
}

/// 同上，但路径可指定（便于测试）。
fn failure_reason_in_log(path: &Path, offset: u64) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    let offset_usize = usize::try_from(offset).ok()?;
    // 若启动前刚触发了日志轮转，新文件长度会小于旧偏移，此时从头扫描新文件即可
    let start_pos = if bytes.len() < offset_usize {
        0
    } else if bytes.len() == offset_usize {
        return None;
    } else {
        offset_usize
    };

    let text = String::from_utf8_lossy(&bytes[start_pos..]);
    let plain = strip_ansi(&text);

    let lines: Vec<&str> = plain.lines().map(|line| line.trim()).collect();
    let start = lines.iter().rposition(|line| line.starts_with("Error"))?;

    if lines[start].contains("Not authorized") || lines[start].contains("Request dismissed") {
        return Some("未通过管理员密码授权".to_string());
    }

    let mut parts = Vec::new();
    for line in lines[start..].iter().filter(|line| !line.is_empty()) {
        // 遇到后续新的正常 INFO 启动日志就停止，别把无关行拼进报错里
        if !parts.is_empty() && line.contains(" INFO ") {
            break;
        }
        parts.push((*line).to_string());
        if parts.len() >= 5 {
            break;
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" / "))
    }
}

/// 去掉日志里的终端颜色码。
fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();

    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            if let Some('[') = chars.next() {
                for c in chars.by_ref() {
                    if c.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }

    out
}

/// 手动启动守护进程的命令。
fn manual_daemon_command(config_path: &Path) -> String {
    format!(
        "sudo {} --config {}",
        shorten_home(&daemon_binary()),
        shorten_home(config_path)
    )
}

/// 把家目录缩成 `~`，复制出去的命令短一点。
fn shorten_home(path: &Path) -> String {
    let text = path.display().to_string();

    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() && text.starts_with(&home) {
            return format!("~{}", &text[home.len()..]);
        }
    }

    text
}

/// 机器上有没有 pkexec（弹系统密码框用的提权工具）。
fn pkexec_available() -> bool {
    ["/usr/bin/pkexec", "/bin/pkexec", "/usr/local/bin/pkexec"]
        .iter()
        .any(|path| Path::new(path).exists())
        || std::env::var("PATH")
            .map(|paths| {
                paths
                    .split(':')
                    .any(|dir| !dir.is_empty() && Path::new(dir).join("pkexec").exists())
            })
            .unwrap_or(false)
}

/// 通过系统授权窗口（pkexec）启动守护进程（同步拉起，窗口和系统托盘共用）。
pub(crate) fn start_daemon_process(config_path: PathBuf) -> Result<(), String> {
    let binary = daemon_binary();
    if !binary.exists() {
        return Err(format!("找不到守护进程程序 {}", binary.display()));
    }

    let log_path = daemon_log_path();
    if let Some(dir) = log_path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("建不了日志目录: {}", e))?;
    }
    rotate_log_if_needed(&log_path, MAX_DAEMON_LOG_BYTES);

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

async fn start_daemon(config_path: PathBuf) -> Result<(), String> {
    start_daemon_process(config_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(name: &str, addr: &str, kind: ProxyKind) -> NamedProxy {
        NamedProxy {
            name: name.to_string(),
            addr: addr.parse().unwrap(),
            proxy_type: kind.to_type(),
            auth: None,
        }
    }

    #[test]
    fn 代理表单会挡住写错的地址() {
        let mut form = ProxyForm::blank();
        form.name = "p".into();

        form.host = "127.0.0.1".into();
        form.port.clear();
        assert!(form.build().is_err(), "端口空着应该报错");

        form.host.clear();
        form.port = "7897".into();
        assert!(form.build().is_err(), "地址空着应该报错");

        form.host = "local-proxy".into();
        form.port = "7897".into();
        assert!(form.build().is_err(), "地址必须是 IP，域名不行");

        form.host = "127.0.0.1".into();
        form.port = "70000".into();
        assert!(form.build().is_err(), "端口超出范围应该报错");

        form.port = "0".into();
        assert!(form.build().is_err(), "端口 0 应该报错");

        form.port = "7897".into();
        assert!(form.build().is_ok());

        form.name = "  ".into();
        assert!(form.build().is_err(), "名字空着应该报错");
    }

    #[test]
    fn 代理表单认_ipv6_地址() {
        let mut form = ProxyForm::blank();
        form.name = "p".into();
        form.host = "[::1]".into();
        form.port = "1080".into();

        let built = form.build().unwrap();
        assert_eq!(built.addr.to_string(), "[::1]:1080");
    }

    #[test]
    fn 代理表单会带上可选认证() {
        let mut form = ProxyForm::blank();
        form.name = "p".into();
        form.host = "127.0.0.1".into();
        form.port = "1080".into();
        form.user = "u".into();
        form.pass = "p".into();

        let built = form.build().unwrap();
        assert_eq!(built.auth.as_ref().unwrap().username, "u");

        form.user.clear();
        form.pass.clear();
        assert!(form.build().unwrap().auth.is_none());
    }

    #[test]
    fn 规则表单能把各种条件写对() {
        let proxies = vec![proxy("local", "127.0.0.1:7897", ProxyKind::Http)];

        let mut form = RuleForm::blank();
        form.name = "测试".into();
        form.action = ActionKind::Proxy;
        form.proxy = 0;
        form.rows = vec![
            MatchRow { kind: MatchKind::DomainSuffix, value: "github.com".into() },
            MatchRow { kind: MatchKind::PortRange, value: "80-90".into() },
            MatchRow { kind: MatchKind::IpCidr, value: "10.0.0.0/8".into() },
        ];

        let rule = form.build(&proxies).unwrap();
        assert_eq!(rule.matches.len(), 3);
        assert!(matches!(rule.action, RuleAction::Proxy { .. }));
        assert_eq!(rule.name.as_deref(), Some("测试"));
    }

    #[test]
    fn 规则表单会挡住坏条件() {
        let proxies = vec![proxy("local", "127.0.0.1:7897", ProxyKind::Http)];

        let mut form = RuleForm::blank();

        form.rows = vec![MatchRow { kind: MatchKind::IpCidr, value: "10.0.0/8".into() }];
        assert!(form.build(&proxies).is_err(), "网段写错应该报错");

        form.rows = vec![MatchRow { kind: MatchKind::Port, value: "70000".into() }];
        assert!(form.build(&proxies).is_err(), "端口越界应该报错");

        form.rows = vec![MatchRow { kind: MatchKind::PortRange, value: "90-80".into() }];
        assert!(form.build(&proxies).is_err(), "端口段起点比终点大应该报错");

        form.rows = vec![MatchRow { kind: MatchKind::Domain, value: "  ".into() }];
        assert!(form.build(&proxies).is_err(), "空值应该报错");

        form.rows = vec![];
        form.rows.push(MatchRow { kind: MatchKind::Domain, value: "a.com".into() });
        form.rows.clear();
        assert!(form.build(&proxies).is_err(), "没有条件应该报错");
    }

    #[test]
    fn 走代理但一个代理都没有时要报错() {
        let mut form = RuleForm::blank();
        form.rows = vec![MatchRow { kind: MatchKind::Domain, value: "a.com".into() }];
        form.action = ActionKind::Proxy;
        assert!(form.build(&[]).is_err());
    }

    #[test]
    fn 默认动作能认出落在哪个代理上() {
        let a = proxy("a", "127.0.0.1:7897", ProxyKind::Http);
        let b = proxy("b", "127.0.0.1:1080", ProxyKind::Socks5);
        let list = vec![a.clone(), b.clone()];

        // 选了「走代理 a」，只有 0 号高亮
        let action = proxy_action_of(&a);
        assert_eq!(selected_proxy_index(&action, &list), Some(0));

        // 选 b 就轮到 1 号
        assert_eq!(selected_proxy_index(&proxy_action_of(&b), &list), Some(1));

        // 直连 / 拒绝时哪个代理都不亮
        assert_eq!(selected_proxy_index(&ProxyAction::Direct, &list), None);
        assert_eq!(selected_proxy_index(&ProxyAction::Reject, &list), None);

        // 两个地址一样的代理：只算最靠前那个，不会两个一起亮
        let same = proxy("same", "127.0.0.1:7897", ProxyKind::Http);
        let dup = vec![a.clone(), same];
        assert_eq!(selected_proxy_index(&proxy_action_of(&a), &dup), Some(0));

        // 动作里带着地址、类型和认证，守护进程照着连
        assert_eq!(action, ProxyAction::Proxy(ProxyTarget {
            addr: "127.0.0.1:7897".parse().unwrap(),
            proxy_type: ProxyType::Http,
            auth: None,
        }));
    }

    #[test]
    fn 网段行也能写单个_ip() {
        assert_eq!(
            format!("{:?}", MatchKind::IpCidr.build("1.2.3.4").unwrap()),
            "IpCidr(1.2.3.4/32)"
        );
        assert_eq!(
            format!("{:?}", MatchKind::IpCidr.build("10.0.0.0/8").unwrap()),
            "IpCidr(10.0.0.0/8)"
        );
        assert!(MatchKind::IpCidr.build("不是地址").is_err());
    }

    #[test]
    fn 进程号直接认_名字要能搜到() {
        assert_eq!(resolve_pids("1234").unwrap(), vec![1234]);

        // 名字里带上运行时的 pid，保证不会碰巧命中别的进程
        let pattern = format!("routetile-nomatch-{}", std::process::id());
        assert!(
            resolve_pids(&pattern).is_err(),
            "搜不到应该报错，而不是默默返回空"
        );
    }

    #[test]
    fn 子进程会跟着父进程一起搬() {
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .expect("起不了 sleep");

        let all = with_descendants(vec![std::process::id()]);
        assert!(
            all.contains(&child.id()),
            "父进程在列表里时，子进程也应该在，实际: {:?}",
            all
        );

        let _ = child.kill();
        let _ = child.wait();
    }

    #[tokio::test]
    async fn 能把进程写进路由组文件() {
        let dir = std::env::temp_dir().join(format!("routetile-cgrp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cgroup.procs"), "").unwrap();

        let cgroup = dir.display().to_string();
        let me = std::process::id();

        let message = add_processes_to_cgroup(cgroup.clone(), me.to_string())
            .await
            .expect("写入应该成功");

        // 具体几个进程随环境变化（子进程数量不定），只确认格式和结果
        assert!(message.starts_with("已把 "), "实际: {message}");
        assert!(message.contains("个进程放进路由组"), "实际: {message}");
        // 普通临时文件没有 cgroup.procs 的「写入追加」语义，这里只确认写成功了
        assert!(!read_cgroup_pids(&cgroup).is_empty(), "一个都没写进去");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn 日志里的颜色码会被去掉() {
        let raw = "\u{1b}[2m2026-11-26\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m 启动";
        assert_eq!(strip_ansi(raw), "2026-11-26  INFO 启动");
    }

    #[test]
    fn 能从守护进程日志里抓到启动失败的原因() {
        let dir = std::env::temp_dir().join(format!("routetile-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("daemon.log");

        // 先写入一条历史旧错
        let old = "Error executing command as another user: Not authorized\n";
        std::fs::write(&path, old).unwrap();
        let offset_after_old = old.len() as u64;

        // 本次启动只追加了正常 INFO 日志：绝不能把历史旧错误报成这次失败
        let ok_append = format!("{old}2026-12-03T04:00:00Z  INFO RouteTile daemon 启动中...\n");
        std::fs::write(&path, &ok_append).unwrap();
        assert!(failure_reason_in_log(&path, offset_after_old).is_none());

        // 本次启动后真的写入了新 Error：应该抓到真实原因
        let offset_before_err = ok_append.len() as u64;
        let with_err = format!(
            "{ok_append}\u{1b}[32m INFO\u{1b}[0m RouteTile daemon 启动中...\nError: 初始化 BPF 管理器失败\n\n\
             Caused by:\n    0: 加载 BPF 程序失败\n    1: map error: Invalid argument\n"
        );
        std::fs::write(&path, &with_err).unwrap();
        let reason = failure_reason_in_log(&path, offset_before_err).expect("应该找到原因");
        assert!(reason.contains("初始化 BPF 管理器失败"), "实际: {reason}");
        assert!(reason.contains("加载 BPF 程序失败"), "实际: {reason}");

        // 本次新写下的授权拒绝应翻译成简明中文
        let offset_before_auth = with_err.len() as u64;
        let with_auth_err = format!(
            "{with_err}Error executing command as another user: Not authorized\nThis incident has been reported.\n"
        );
        std::fs::write(&path, &with_auth_err).unwrap();
        assert_eq!(
            failure_reason_in_log(&path, offset_before_auth).as_deref(),
            Some("未通过管理员密码授权")
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn 写盘能把配置原样读回来() {
        let dir = std::env::temp_dir().join(format!("routetile-write-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");

        let mut config: Config = toml::from_str("default_action = \"Direct\"").unwrap();
        config.socket_path = "/tmp/rt.sock".into();
        config.proxies.push(proxy("local", "127.0.0.1:7897", ProxyKind::Http));
        config.rules.push(Rule {
            name: Some("测试".into()),
            matches: vec![
                MatchPattern::DomainSuffix("github.com".into()),
                MatchPattern::Process("*firefox*".into()),
            ],
            action: RuleAction::Proxy { Proxy: "local".into() },
        });

        write_config_sync(&path, &config.to_document()).expect("写盘失败");

        let read_back = Config::from_file(&path).expect("读回来失败");
        assert_eq!(read_back.proxies.len(), 1);
        assert_eq!(read_back.rules.len(), 1);
        assert_eq!(read_back.socket_path, "/tmp/rt.sock");
        assert!(!path.with_extension("toml.tmp").exists(), "临时文件应该被改名掉");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn 超过阈值的日志会自动轮转为备份文件() {
        let dir = std::env::temp_dir().join(format!("routetile-rot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("daemon.log");
        let backup = dir.join("daemon.log.1");

        // 未超阈值：不动
        std::fs::write(&path, "small").unwrap();
        rotate_log_if_needed(&path, 16);
        assert!(path.exists());
        assert!(!backup.exists());

        // 超过阈值：轮转为 .1
        std::fs::write(&path, "0123456789abcdef_extra").unwrap();
        rotate_log_if_needed(&path, 16);
        assert!(!path.exists());
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), "0123456789abcdef_extra");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn 连接记录筛选按协议状态和关键词生效() {
        let make = |proto: Protocol, dest: &str, proc_name: &str, rule: Option<&str>, st: ConnectionStatus| {
            ConnectionRecord {
                info: routetile_core::ConnectionInfo {
                    destination: dest.into(),
                    ip: None,
                    port: 443,
                    pid: 1,
                    process: Some(proc_name.into()),
                    exe: None,
                    ancestors: Vec::new(),
                    protocol: proto,
                },
                rule_name: rule.map(str::to_string),
                action: "代理 Socks5".into(),
                time: "12:00:00".into(),
                status: st,
                error: None,
            }
        };

        let tcp_ok = make(Protocol::Tcp, "github.com", "chrome", Some("ceshi"), ConnectionStatus::Connected);
        let udp_fail = make(Protocol::Udp, "8.8.8.8", "brave", None, ConnectionStatus::Failed);

        assert!(record_matches_filter(&tcp_ok, ConnFilter::All, ""));
        assert!(record_matches_filter(&tcp_ok, ConnFilter::Tcp, "chrome"));
        assert!(!record_matches_filter(&tcp_ok, ConnFilter::Udp, ""));
        assert!(!record_matches_filter(&tcp_ok, ConnFilter::Failed, ""));
        assert!(record_matches_filter(&tcp_ok, ConnFilter::All, "ceshi"));

        assert!(record_matches_filter(&udp_fail, ConnFilter::Udp, "brave"));
        assert!(record_matches_filter(&udp_fail, ConnFilter::Failed, "8.8.8.8"));
        assert!(record_matches_filter(&udp_fail, ConnFilter::All, "默认"));
    }

}
