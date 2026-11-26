# RouteTile 运行指南

## 快速启动

### 1. 生成配置文件
```bash
./target/release/routetile-cli gen-config
```

### 2. 编辑配置
编辑生成的 `config.toml`，配置代理和规则。

### 3. 启动 daemon（需要 root）
```bash
sudo ./target/release/routetile-daemon --config config.toml
```

### 4. 启动 GUI
```bash
./target/release/routetile-gui
```

GUI 会自动连接到 daemon 并显示实时状态。

## 功能说明

**daemon**：后台守护进程
- BPF 拦截 IPv4 TCP 连接
- 规则匹配和代理转发
- IPC 服务器（/var/run/routetile.sock）

**cli**：命令行工具
- 生成配置文件
- 控制 daemon 启停（待实现）
- 查看状态

**gui**：图形界面
- 仪表盘：daemon 状态、连接统计
- 规则管理：查看配置的规则
- 实时连接：活跃连接列表（待实现）
- 日志：daemon 日志流（待实现）

## 注意事项

1. daemon 需要 root 权限加载 BPF 程序
2. 需要 Linux 5.10+ 内核
3. cgroup v2 环境
4. GUI 需要能访问 /var/run/routetile.sock

## 图形界面说明

```bash
# 在仓库根目录运行（会读取当前目录的 config.toml）
./target/release/routetile-gui

# 打开指定标签页，便于截图与自测
ROUTETILE_TAB=rules ./target/release/routetile-gui

# 屏幕缩放识别不准时手动指定
ROUTETILE_SCALE=1.25 ./target/release/routetile-gui
```

界面用 12px 点阵字体，所以字号只有 12 的整数倍才锐利；
界面上能看到的数字全部来自守护进程，不连接守护进程时显示「未连接」。

`启动服务` / `停止服务` 两个按钮不会自己提权，点了只会提示该执行的命令；
`重新载入` 会通过 IPC 让守护进程重读配置文件，这个是真动作。
