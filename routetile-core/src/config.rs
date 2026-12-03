use crate::types::{MatchPattern, ProxyAction, ProxyAuth, ProxyTarget, ProxyType};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;

/// 全局配置
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// 代理服务器列表（允许为空）
    #[serde(default)]
    pub proxies: Vec<NamedProxy>,
    /// 规则列表（按顺序匹配，允许为空）
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// 默认动作（规则都不匹配时）
    pub default_action: ProxyAction,
    /// IPC socket 路径
    #[serde(default = "default_socket_path")]
    pub socket_path: String,
    /// 日志级别
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// 接管范围（哪些进程的网络要被拦下来）
    #[serde(default)]
    pub intercept: InterceptScope,
}

/// 接管范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum InterceptScope {
    /// 接管整台机器上所有进程（root 进程除外）—— 对标 Proxifier 的做法，
    /// 由规则来决定「谁走代理、谁直连」
    #[default]
    All,
    /// 只接管被放进路由组（cgroup）的那些进程
    Cgroup,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            proxies: Vec::new(),
            rules: Vec::new(),
            default_action: ProxyAction::Direct,
            socket_path: default_socket_path(),
            log_level: default_log_level(),
            intercept: InterceptScope::default(),
        }
    }
}

fn default_socket_path() -> String {
    "/var/run/routetile.sock".to_string()
}

fn default_log_level() -> String {
    "info".to_string()
}

/// 命名代理
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamedProxy {
    pub name: String,
    pub addr: SocketAddr,
    #[serde(rename = "type")]
    pub proxy_type: ProxyType,
    pub auth: Option<ProxyAuth>,
}

/// 规则
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    /// 规则名称（可选，用于调试）
    pub name: Option<String>,
    /// 匹配模式列表（AND 关系）
    pub matches: Vec<MatchPattern>,
    /// 匹配后的动作
    pub action: RuleAction,
}

/// 规则动作（可以引用命名代理）
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
#[allow(non_snake_case)]
pub enum RuleAction {
    Simple(String),  // "Direct" 或 "Reject"
    Proxy { Proxy: String },  // { Proxy = "proxy-name" }
}

impl RuleAction {
    pub fn to_action(&self, proxies: &[NamedProxy]) -> ProxyAction {
        match self {
            RuleAction::Simple(s) if s == "Direct" => ProxyAction::Direct,
            RuleAction::Simple(s) if s == "Reject" => ProxyAction::Reject,
            RuleAction::Proxy { Proxy: name } => {
                proxies
                    .iter()
                    .find(|p| p.name == *name)
                    .map(|p| ProxyAction::Proxy(ProxyTarget {
                        addr: p.addr,
                        proxy_type: p.proxy_type,
                        auth: p.auth.clone(),
                    }))
                    .unwrap_or(ProxyAction::Direct)
            }
            _ => ProxyAction::Direct,
        }
    }
}

impl Config {
    /// 从文件加载配置
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())
            .context("读取配置文件失败")?;
        let config: Config = toml::from_str(&content)
            .context("解析配置文件失败")?;
        config.validate()?;
        Ok(config)
    }

    /// 验证配置有效性
    fn validate(&self) -> Result<()> {
        // 检查规则中引用的代理是否存在
        let proxy_names: std::collections::HashSet<_> = 
            self.proxies.iter().map(|p| p.name.as_str()).collect();
        
        for rule in &self.rules {
            if let RuleAction::Proxy { Proxy: name } = &rule.action {
                anyhow::ensure!(
                    proxy_names.contains(name.as_str()),
                    "规则引用了不存在的代理: {}",
                    name
                );
            }
        }
        
        Ok(())
    }

    /// 解析规则动作为具体的 ProxyAction
    pub fn resolve_action(&self, action: &RuleAction) -> ProxyAction {
        action.to_action(&self.proxies)
    }

    /// 把配置写成一份带注释的 TOML 文本（图形界面保存时用）。
    ///
    /// 手写而不是 `toml::to_string`，就是为了保住注释和分组，
    /// 让这个文件对人依然可读、可手改。
    pub fn to_document(&self) -> String {
        let mut out = String::new();

        out.push_str("# RouteTile 配置文件\n");
        out.push_str("# 由图形界面维护；手工改这个文件同样生效，改完点「重新载入」即可\n\n");

        out.push_str("# 界面和守护进程接头用的本地 socket\n");
        out.push_str(&format!("socket_path = \"{}\"\n", escape_str(&self.socket_path)));
        out.push_str("# 日志级别：trace / debug / info / warn / error\n");
        out.push_str(&format!("log_level = \"{}\"\n\n", escape_str(&self.log_level)));

        out.push_str("# 接管范围：All = 整台机器的程序都管（root 进程除外，规则决定谁走代理）\n");
        out.push_str("#           Cgroup = 只管被放进路由组的程序\n");
        out.push_str(&format!("intercept = \"{}\"\n\n", match self.intercept {
            InterceptScope::All => "All",
            InterceptScope::Cgroup => "Cgroup",
        }));

        out.push_str("# 默认动作：所有规则都没命中时怎么办\n");
        out.push_str(&format!(
            "default_action = {}\n\n",
            proxy_action_toml(&self.default_action)
        ));

        out.push_str("# 代理服务器 --------------------------------------------------\n");
        if self.proxies.is_empty() {
            out.push_str("# （还没有代理服务器：界面上「代理」页可以加）\n");
        }
        for proxy in &self.proxies {
            out.push_str("\n[[proxies]]\n");
            out.push_str(&format!("name = \"{}\"\n", escape_str(&proxy.name)));
            out.push_str(&format!("addr = \"{}\"\n", proxy.addr));
            out.push_str(&format!(
                "type = \"{}\"\n",
                proxy_type_name(proxy.proxy_type)
            ));
            if let Some(auth) = &proxy.auth {
                out.push_str(&format!(
                    "auth = {{ username = \"{}\", password = \"{}\" }}\n",
                    escape_str(&auth.username),
                    escape_str(&auth.password)
                ));
            }
        }

        out.push_str("\n# 规则（从上到下匹配，第一个命中的生效）-------------------------\n");
        if self.rules.is_empty() {
            out.push_str("# （还没有规则：所有流量都走上面的默认动作）\n");
        }
        for rule in &self.rules {
            out.push_str("\n[[rules]]\n");
            if let Some(name) = &rule.name {
                out.push_str(&format!("name = \"{}\"\n", escape_str(name)));
            }
            out.push_str("matches = [\n");
            for pattern in &rule.matches {
                out.push_str(&format!("    {},\n", match_pattern_toml(pattern)));
            }
            out.push_str("]\n");
            out.push_str(&format!("action = {}\n", rule_action_toml(&rule.action)));
        }

        out
    }
}

/// TOML 字符串里的转义。
fn escape_str(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

fn proxy_type_name(proxy_type: ProxyType) -> &'static str {
    match proxy_type {
        ProxyType::Http => "Http",
        ProxyType::Socks5 => "Socks5",
    }
}

fn proxy_target_toml(target: &ProxyTarget) -> String {
    let mut out = format!(
        "{{ addr = \"{}\", proxy_type = \"{}\"",
        target.addr,
        proxy_type_name(target.proxy_type)
    );
    if let Some(auth) = &target.auth {
        out.push_str(&format!(
            ", auth = {{ username = \"{}\", password = \"{}\" }}",
            escape_str(&auth.username),
            escape_str(&auth.password)
        ));
    }
    out.push_str(" }");
    out
}

fn proxy_action_toml(action: &ProxyAction) -> String {
    match action {
        ProxyAction::Direct => "\"Direct\"".to_string(),
        ProxyAction::Reject => "\"Reject\"".to_string(),
        ProxyAction::Proxy(target) => format!("{{ Proxy = {} }}", proxy_target_toml(target)),
    }
}

fn rule_action_toml(action: &RuleAction) -> String {
    match action {
        RuleAction::Simple(name) => format!("\"{}\"", escape_str(name)),
        RuleAction::Proxy { Proxy } => format!("{{ Proxy = \"{}\" }}", escape_str(Proxy)),
    }
}

fn match_pattern_toml(pattern: &MatchPattern) -> String {
    match pattern {
        MatchPattern::Domain(domain) => format!("{{ Domain = \"{}\" }}", escape_str(domain)),
        MatchPattern::DomainSuffix(domain) => {
            format!("{{ DomainSuffix = \"{}\" }}", escape_str(domain))
        }
        MatchPattern::DomainKeyword(keyword) => {
            format!("{{ DomainKeyword = \"{}\" }}", escape_str(keyword))
        }
        MatchPattern::IpCidr(net) => format!("{{ IpCidr = \"{}\" }}", net),
        MatchPattern::Port(port) => format!("{{ Port = {} }}", port),
        MatchPattern::PortRange(start, end) => {
            format!("{{ PortRange = [{}, {}] }}", start, end)
        }
        MatchPattern::Process(name) => format!("{{ Process = \"{}\" }}", escape_str(name)),
        MatchPattern::HostGlob(pattern) => {
            format!("{{ HostGlob = \"{}\" }}", escape_str(pattern))
        }
    }
}

/// 生成示例配置
pub fn example_config() -> String {
    r##"# RouteTile 配置文件

# IPC socket 路径
socket_path = "/var/run/routetile.sock"

# 日志级别: trace, debug, info, warn, error
log_level = "info"

# 默认动作（所有规则都不匹配时）
default_action = "Direct"

# 代理服务器定义
[[proxies]]
name = "local-proxy"
addr = "127.0.0.1:7897"
type = "Http"

[[proxies]]
name = "socks-proxy"
addr = "127.0.0.1:1080"
type = "Socks5"

# 规则列表（从上到下匹配，第一个匹配的规则生效）
[[rules]]
name = "内网直连"
matches = [
    { IpCidr = "10.0.0.0/8" },
]
action = "Direct"

[[rules]]
name = "本地直连"
matches = [
    { IpCidr = "127.0.0.0/8" },
    { IpCidr = "192.168.0.0/16" },
]
action = "Direct"

[[rules]]
name = "GitHub 走代理"
matches = [
    { DomainSuffix = "github.com" },
]
action = { Proxy = "local-proxy" }

[[rules]]
name = "Google 走代理"
matches = [
    { DomainSuffix = "google.com" },
    { DomainSuffix = "googleapis.com" },
]
action = { Proxy = "local-proxy" }

[[rules]]
name = "拒绝广告"
matches = [
    { DomainKeyword = "ads" },
    { DomainKeyword = "tracker" },
]
action = "Reject"
"##.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_example_config() {
        let config_str = example_config();
        let config: Config = toml::from_str(&config_str).expect("解析示例配置失败");
        assert!(config.validate().is_ok());
        assert!(!config.proxies.is_empty());
        assert!(!config.rules.is_empty());
    }

    #[test]
    fn test_empty_config_round_trip() {
        // 首次运行自动建出来的就是这种空配置，必须能读回来
        let document = Config::default().to_document();
        let parsed: Config = toml::from_str(&document).expect("空配置回读失败");
        assert!(parsed.proxies.is_empty());
        assert!(parsed.rules.is_empty());
        assert_eq!(parsed.default_action, ProxyAction::Direct);
        assert!(parsed.validate().is_ok());
    }

    #[test]
    fn 接管范围能原样写回去() {
        let mut config = Config::default();
        assert_eq!(config.intercept, InterceptScope::All, "默认应该是接管全部");

        let document = config.to_document();
        assert!(document.contains("intercept = \"All\""), "写出来没有接管范围:\n{document}");

        config.intercept = InterceptScope::Cgroup;
        let document = config.to_document();
        let parsed: Config = toml::from_str(&document).expect("回读失败");
        assert_eq!(parsed.intercept, InterceptScope::Cgroup);
    }

    #[test]
    fn 老配置没有接管范围时按全部接管() {
        // 之前的配置文件里没有 intercept 这一行，升级后不能读不动
        let parsed: Config = toml::from_str(
            r#"
                socket_path = "/tmp/x.sock"
                default_action = "Direct"
            "#,
        )
        .expect("老配置读不动了");
        assert_eq!(parsed.intercept, InterceptScope::All);
    }

    #[test]
    fn 程序和主机通配条件也能原样写回去() {
        let mut config = Config::default();
        config.rules.push(Rule {
            name: Some("浏览器".into()),
            matches: vec![
                MatchPattern::Process("chrome".into()),
                MatchPattern::HostGlob("*.example.com".into()),
            ],
            action: RuleAction::Simple("Direct".into()),
        });

        let document = config.to_document();
        assert!(document.contains("Process = \"chrome\""), "写出来的文件里没有程序条件:\n{document}");
        assert!(document.contains("HostGlob = \"*.example.com\""));

        let parsed: Config = toml::from_str(&document).expect("回读失败");
        assert_eq!(
            format!("{:?}", config.rules[0].matches),
            format!("{:?}", parsed.rules[0].matches)
        );
    }

    #[test]
    fn test_document_round_trip() {
        let original: Config = toml::from_str(&example_config()).expect("解析示例配置失败");
        let document = original.to_document();
        let parsed: Config = toml::from_str(&document).expect("回读自己写的配置失败");

        assert_eq!(original.proxies.len(), parsed.proxies.len());
        assert_eq!(original.rules.len(), parsed.rules.len());
        assert_eq!(original.socket_path, parsed.socket_path);
        assert_eq!(original.log_level, parsed.log_level);
        assert_eq!(original.default_action, parsed.default_action);

        for (a, b) in original.rules.iter().zip(parsed.rules.iter()) {
            assert_eq!(a.name, b.name);
            assert_eq!(
                format!("{:?}", a.matches),
                format!("{:?}", b.matches),
                "规则 {} 的匹配条件没写对",
                a.name.clone().unwrap_or_default()
            );
            assert_eq!(format!("{:?}", a.action), format!("{:?}", b.action));
        }
    }

    #[test]
    fn test_document_keeps_proxy_auth_and_default_action() {
        let text = r#"
socket_path = "/tmp/rt.sock"
log_level = "info"
default_action = { Proxy = { addr = "127.0.0.1:7897", proxy_type = "Http" } }

[[proxies]]
name = "带密码的代理"
addr = "10.1.2.3:1080"
type = "Socks5"
auth = { username = "u", password = "p,q" }
"#;
        let config: Config = toml::from_str(text).expect("解析失败");
        assert!(config.validate().is_ok());
        assert_eq!(config.proxies[0].auth.as_ref().unwrap().password, "p,q");

        let document = config.to_document();
        let parsed: Config = toml::from_str(&document).expect("回读失败");
        assert_eq!(parsed.default_action, config.default_action);
        assert_eq!(parsed.proxies[0].auth, config.proxies[0].auth);
    }
}
