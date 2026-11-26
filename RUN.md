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

## 真机验证转发（需要 root）

```bash
# 1. 建一个只用于测试的 cgroup
sudo mkdir -p /sys/fs/cgroup/rt-test

# 2. 起守护进程，只作用于这个 cgroup
sudo ./target/release/routetile-daemon \
     --config config.toml \
     --cgroup /sys/fs/cgroup/rt-test \
     --relay-port 12345

# 3. 另开一个终端，把当前 shell 自己塞进这个 cgroup
echo $$ | sudo tee /sys/fs/cgroup/rt-test/cgroup.procs

# 4. 在同一个终端里跑，会被中继接管
curl -sS -m 10 -o /dev/null -w "%{http_code}\n" https://example.com
```

看三处就知道通没通：

1. 守护进程日志里出现 `经代理 Http 127.0.0.1:7897 转发 example.com:443`
2. 上面 curl 打印出 `200`
3. 图形界面「连接」页出现一行，命中规则是「GitHub 走代理」这类域名规则

排查用：

- `--no-redirect` 只跑观测和 IPC，不装重定向规则
- 页脚「内核观测 N · 中继处理 M」：N 涨 M 不涨，说明重定向规则没生效
- `sudo nft list table inet routetile` 看规则在不在
- 退出时守护进程会自动删掉规则；异常退出可手动 `sudo nft delete table inet routetile`
