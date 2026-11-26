# RouteTile 运行指南

## 快速启动

### 1. 配置文件（第一次打开界面会自动建，不用管）

界面首次启动时如果找不到配置，会自动建一份空配置到
`~/.config/routetile/config.toml`，然后引导你去「代理」页加代理服务器。
命令行方式仍然可用：

```bash
./target/release/routetile-cli gen-config
```

### 2. 编辑配置

两种都行，改的是同一个文件：

- **界面里改**（推荐）：打开 GUI → 「代理」页增删代理服务器 → 「规则表」页增删规则、
  调整顺序、切换默认动作。每次点「保存并生效」会直接写回配置文件，守护进程在线时
  立刻热重载，不用重启。
- **手工改**：直接编辑 `config.toml`，改完在界面上点「重新载入」。

界面写文件要求这个文件可写：在仓库里或 `~/.config/routetile/` 下都没问题；
如果配置在 `/etc/routetile/`（root 所有），界面会提示写不进去，改用 `sudo` 手改。

### 3. 启动 daemon（需要 root）
```bash
sudo ./target/release/routetile-daemon --config config.toml
```

默认只接管 `/sys/fs/cgroup/routetile` 这个专用子组（不存在会自动建），
不会把整台机器的流量一起吞掉。要代理哪个程序，就在那个程序的终端里执行：

```bash
echo $$ | sudo tee /sys/fs/cgroup/routetile/cgroup.procs
```

### 4. 启动 GUI
```bash
./target/release/routetile-gui
```

GUI 会自动连接到 daemon 并显示实时状态。界面上的「启动服务」也会用同一个默认
子组去起守护进程，所以按完按钮同样要用上面那条命令把程序放进去。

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

# 自测用：自动点一次「启动服务」/「停止服务」，便于无人值守验证链路
ROUTETILE_AUTOSTART_MS=2000 ./target/release/routetile-gui
ROUTETILE_AUTOSTOP_MS=8000 ./target/release/routetile-gui

# 自测用：预填表单并自动点「保存并生效」，验证「填表 → 写盘 → 热重载」整条链路
ROUTETILE_FORM_PROXY="local-proxy|127.0.0.1:7897|Http" \
ROUTETILE_AUTOSUBMIT_MS=2500 ./target/release/routetile-gui

ROUTETILE_FORM_RULE="GitHub 走代理|域名后缀=github.com;端口=443|Proxy:local-proxy" \
ROUTETILE_AUTOSUBMIT_MS=2500 ./target/release/routetile-gui
```

界面用 12px 点阵字体，所以字号只有 12 的整数倍才锐利；
界面上能看到的数字全部来自守护进程，不连接守护进程时显示「未连接」。

菜单栏（标签页那一行）最右边有四个图标按钮，鼠标悬浮会显示名字。
它们都是真动作，且只在该能用的时候才亮：

| 图标 | 名字 | 干了什么 | 什么时候可点 |
|---|---|---|---|
| ▶ | 启动服务 | 用 `pkexec` 弹系统密码框，输密码后以 root 起守护进程 | 守护进程不在、且已有配置 |
| ■ | 停止服务 | 通过 IPC 让守护进程自己退出，防火墙规则和 socket 一并清掉 | 守护进程在线 |
| ↻ | 重新载入配置 | 通过 IPC 让守护进程重读配置文件，规则立即生效 | 守护进程在线 |
| ▤ | 复制启动命令 | 把一个等价的手动 `sudo ...` 命令复制到剪贴板 | 已有配置 |

自动启动失败（取消密码框、没有 pkexec、守护进程报错）时有两种反馈：
按钮会显示「等待授权…」，10 秒还没上线就给红字提示，并指出日志位置
`~/.cache/routetile/daemon.log`；界面上同步显示手动命令，可直接点「复制启动命令」。

界面启动时会依次尝试这些配置路径：`$ROUTETILE_CONFIG` → `./config.toml`
→ `~/.config/routetile/config.toml` → `/etc/routetile/config.toml`。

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

## 让某个程序走代理（最容易踩的坑）

**只有路由组（cgroup）里的进程才会被接管，其它进程一律直连。** 浏览器不在组里，打开 ip.sb 看到的当然还是本机 IP。

两种做法：

1. **界面里加**：仪表盘往下有一块「把程序放进路由组」，填进程号（如 `2481`）或者进程名（如 `chrome`）点「放进去」。
   程序名会顺带把它的子进程一起搬进来（浏览器这种多进程程序，真正建连接的是子进程）。
   注意：新连接才生效，浏览器要刷新页面或者重开。
2. **命令行**：
   ```bash
   pgrep -f chrome                       # 先看进程号
   echo 2481 | tee /sys/fs/cgroup/routetile/cgroup.procs
   ```
   守护进程经 `pkexec` 启动时会把路由组交给当前用户，所以**这一步不用 sudo**；
   如果是手动 `sudo` 起的守护进程，那一句仍需加 `sudo`。

仪表盘里会显示「组里现在有几个进程」。如果是 0，界面会红字提示：这时任何流量都不会被代理。

## 规则能配哪些条件

规则就是一句话：**谁**（程序），**去哪**（目标主机 + 端口），**怎么走**（动作）。
一条规则里的多个条件是「并且」的关系，从上往下匹配，第一条命中的生效。

| 条件 | 界面上叫 | 例子 | 说明 |
| --- | --- | --- | --- |
| 程序 | 程序 | `chrome`、`*firefox*`、`/usr/bin/curl` | 大小写不敏感，支持 `*` `?` 通配；写文件名就够，写全路径也行 |
| 主机通配 | 主机通配 | `192.168.*`、`*.example.com`、`google.*` | 域名和 IP 都能用通配符 |
| 精确域名 | 精确域名 | `example.com` | 要求完全一致 |
| 域名后缀 | 域名后缀 | `github.com` | 自己和子域名都算 |
| 域名关键词 | 域名关键词 | `ads` | 出现在域名里就算 |
| IP 网段 | IP 网段 | `10.0.0.0/8`、`1.2.3.4` | 单个 IP 也认，按 `/32` 处理 |
| 端口 | 端口 | `443` | |
| 端口段 | 端口段 | `8000-9000` | |

动作有三种：**走某个代理**、**直连**、**拒绝**（拒绝就是直接把连接掐掉）。

### 关于「程序」条件的两个前提

1. 只有**路由组里**的进程才会被接管，所以程序条件只对组里的程序有意义。
2. 判断「这条连接是哪个程序发起的」是这样做的：重定向后连接仍保留原来的源端口，
   于是从 `/proc/net/tcp` 找到这个端口对应的 socket，再看路由组里哪个进程持有它。
   查不到归属时会记一条 debug 日志，界面 `连接` 页那一行的「程序」会显示 `?`，
   此时带程序条件的规则不会命中（宁可不动，也不乱认）。
