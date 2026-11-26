use crate::types::{MatchPattern, ProxyAction, ProxyAuth, ProxyTarget, ProxyType};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;

/// 全局配置
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// 代理服务器列表
    pub proxies: Vec<NamedProxy>,
    /// 规则列表（按顺序匹配）
    pub rules: Vec<Rule>,
    /// 默认动作（规则都不匹配时）
    pub default_action: ProxyAction,
    /// IPC socket 路径
    #[serde(default = "default_socket_path")]
    pub socket_path: String,
    /// 日志级别
    #[serde(default = "default_log_level")]
    pub log_level: String,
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
}