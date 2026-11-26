use anyhow::Result;
use clap::{Parser, Subcommand};
use routetile_core::config;

#[derive(Parser)]
#[command(name = "routetile")]
#[command(about = "RouteTile 命令行工具")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 启动 daemon（需要 root 权限）
    Start {
        /// 配置文件路径
        #[arg(short, long, default_value = "/etc/routetile/config.toml")]
        config: String,
    },
    /// 停止 daemon
    Stop,
    /// 查看运行状态
    Status,
    /// 重新加载配置
    Reload,
    /// 生成示例配置文件
    GenConfig {
        /// 输出路径
        #[arg(short, long, default_value = "config.toml")]
        output: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Start { config } => {
            println!("启动 daemon...");
            println!("配置文件: {}", config);
            println!();
            println!("请使用 systemd 或直接运行 routetile-daemon:");
            println!("  sudo routetile-daemon --config {}", config);
        }
        Commands::Stop => {
            println!("停止 daemon（TODO: 实现 IPC 通信）");
        }
        Commands::Status => {
            println!("查询状态（TODO: 实现 IPC 通信）");
        }
        Commands::Reload => {
            println!("重新加载配置（TODO: 实现 IPC 通信）");
        }
        Commands::GenConfig { output } => {
            let config_str = config::example_config();
            std::fs::write(&output, config_str)?;
            println!("示例配置已生成: {}", output);
            println!();
            println!("请根据需要修改配置，然后运行:");
            println!("  sudo routetile-daemon --config {}", output);
        }
    }

    Ok(())
}
