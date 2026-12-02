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
  调整顺序、点选「其它」行的默认动作（直连 / 拒绝 / 各个代理都摆出来，选中的高亮）。
  每次点「保存并生效」或选一次默认动作，都会直接写回配置文件，守护进程在线时
  立刻热重载，不用重启。
- **手工改**：直接编辑 `config.toml`，改完在界面上点「重新载入」。

界面写文件要求这个文件可写：在仓库里或 `~/.config/routetile/` 下都没问题；
如果配置在 `/etc/routetile/`（root 所有），界面会提示写不进去，改用 `sudo` 手改。

### 3. 启动 daemon（需要 root）
```bash
sudo ./target/release/routetile-daemon --config config.toml
```

默认 `intercept = "All"`，接管所有非 root 程序的 TCP 和 UDP 连接（含 QUIC / DNS）；回环、组播和广播流量会放行。
需要限制范围时，改成 `intercept = "Cgroup"` 才只接管 `/sys/fs/cgroup/routetile`
子组。使用这个限制模式时，要代理哪个程序，就在那个程序的终端里执行：

```bash
echo $$ | sudo tee /sys/fs/cgroup/routetile/cgroup.procs
```

### 4. 启动 GUI（带系统托盘）
```bash
# 正常启动（打开主界面并驻留系统托盘；关掉窗口后仍留在托盘里）
./target/release/routetile-gui

# 静默启动到系统托盘（不弹主窗口）
./target/release/routetile-gui --minimized
```

GUI 会自动连接到 daemon 并显示实时状态，并在桌面任务栏右下角驻留 8-bit 像素图标（绿点表示守护进程运行中、灰点表示未运行）：
- **左键托盘图标**：显示 / 隐藏主界面（再次运行 `routetile-gui` 也会直接呼出已有实例，不会重复多开）
- **右键托盘菜单**：显示/隐藏主界面、查看运行状态、启动/停止服务、重载配置、退出托盘或停止服务并退出
- 界面上的「启动服务」会读取当前配置：默认 `All` 不需要把程序放进路由组；只有使用 `Cgroup` 限制模式时，才需要用上面的命令加入程序。

## 功能说明

**daemon**：后台守护进程
- BPF 观测连接，nftables 与策略路由将被接管的 TCP（redirect）和 UDP（TPROXY）流量送入本地中继
- 规则匹配和代理转发（TCP 支持 SOCKS5 / HTTP，UDP 支持 SOCKS5 UDP 并维护 DNS 域名缓存）；Clash 等本地代理作为 RouteTile 的上游出口
- IPC 服务器（/var/run/routetile.sock）

**cli**：命令行工具
- 生成配置文件
- 控制 daemon 启停（待实现）
- 查看状态

**gui**：图形界面（三个页签）
- 仪表盘：daemon 状态、计数、连接记录表（时间 / 协议 / 目标 / 程序 / 命中规则 / 动作 / 状态）；不显示日志块，日志从右上角 ▤ 按钮打开
- 代理：增删改代理服务器（表单是弹窗）
- 规则表：增删改规则、调整顺序（表单是弹窗）

## 注意事项

1. daemon 需要 root 权限加载 BPF 程序、安装 nftables 和 `ip rule`/`ip route` 策略路由
2. 需要 Linux 5.10+ 内核
3. cgroup v2 环境
4. GUI 需要能访问 /var/run/routetile.sock
5. 使用 RouteTile 接管时，应用应直接连接目标；不要同时启用 Clash 系统代理或应用内代理，否则应用会绕过 RouteTile 直接连 Clash，RouteTile 无法按原始目标和程序套用规则
6. Clash 可继续运行并作为 RouteTile 的上游代理（例如把 `127.0.0.1:7897` 配成 `Socks5` 即可同时转发 TCP 和 UDP）；RouteTile 自身发往已配置上游代理的连接会绕过重定向，避免循环
7. UDP 走代理时上游必须配置为 SOCKS5 代理（HTTP 代理协议不支持 UDP，命中时连接表会明确提示失败原因）。TCP/UDP 均已包含 IPv6 路径，但目前以 IPv4 为主要验证环境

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
| ▤ | 日志 | 弹出全量界面日志（含手动启动命令） | 一直可点 |

自动启动失败（取消密码框、没有 pkexec、守护进程报错）时有两种反馈：
按钮会显示「等待授权…」，10 秒还没上线就给红字提示，并指出日志位置
`~/.cache/routetile/daemon.log`；界面上同步把手动启动命令记进日志，
点 ▤ 就能看到完整的 `sudo ...` 命令行，自己贴到终端里跑。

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
3. 图形界面「仪表盘」的连接表出现一行，「命中规则」列显示实际匹配的规则名，未匹配规则时显示「默认」

排查用：

- `--no-redirect` 只跑观测和 IPC，不装重定向规则
- 页脚「内核观测 N · 中继处理 M」：N 涨 M 不涨，说明重定向规则没生效
- `sudo nft list table inet routetile` 看规则在不在
- 退出时守护进程会自动删掉规则；异常退出可手动 `sudo nft delete table inet routetile`

## 该管哪些程序

**默认就是「全部程序」**：这台机器上所有程序（以 root 身份跑的不算）的网络都过 RouteTile，
再由规则决定谁走代理、谁直连。所以平时**不需要**做任何名单维护。

界面上只有一行灰字说明这件事，没有开关 —— 没有第二条路可选，就没有要选的东西。

### 只在需要时才动的高级开关：只管几个程序

配置文件里把这一行改成：

```toml
intercept = "Cgroup"     # 默认是 "All"
```

重启服务后生效。这时仪表盘上会出现一个输入框，只有写进去的程序被管，别的程序
**连 RouteTile 这道门都不会经过**（不是「直连」，是根本不过问）。

什么情况下才值得用：怕 RouteTile 万一崩了影响面太大。全部接管时它被强杀会导致整机断网
（见下一节），而只管几个程序时，崩了也只影响那几个程序。

### 全部接管时要知道的一件事

接管全部时，nftables 里那条规则是全机生效的。守护进程正常退出（点 `■`）会自动清掉；
但如果它被**强行杀掉**（`kill -9`、断电、崩溃），规则会留在内核里，
这时所有程序连出去的 TCP 都会打到没人监听的 12345 端口，表现为**整机上不了网**。
救回来的办法：

```bash
sudo nft delete table inet routetile
```

（DNS 走 UDP，不在接管范围内，所以「能解析但不能连」是这个故障的典型表现。）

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

1. 判断「这条连接是哪个程序发起的」是这样做的：重定向后连接保留原来的本地和远端地址，
   于是从 `/proc/net/tcp` 按完整连接地址找到 socket，再看哪个进程持有它。
   - 接管范围是 `Cgroup` 时只扫路由组里的进程，很快
   - 接管范围是 `All` 时整机都可能是发起者，只能扫所有进程的 fd
     （本机 3400 个 fd 约 3~10ms，一条连接查一次，够用）
2. 查不到归属时会记一条 debug 日志，界面那一行的「程序」会显示 `?`，
   此时带程序条件的规则不会命中（宁可不动，也不乱认）。

连接记录里的「时间」是守护进程填的（本地时间 `HH:MM:SS`）。如果界面上整列都是
`--:--:--`，说明跑着的守护进程还是旧版本，停止后重新启动服务（界面会提示）。

连接表的「动作」表示选了直连、代理还是拒绝；「状态」表示这条连接的实际进展：

- 连接中：正在建立直连或代理隧道，超过 15 秒仍未建立就记为失败。
- 已连接：上游连接或代理隧道已建立。
- 已结束：连接正常关闭。
- 失败：建连、代理握手或传输发生错误；鼠标停在状态上能看具体原因。
- 已拒绝：按规则主动拦截，与连接失败分开显示。
- 未知：守护进程没有提供状态；旧版服务需要停止后重新启动。

这些状态只反映传输连接，不代表网页返回成功或应用请求成功。重新载入配置不会更新
正在运行的守护进程程序，升级后需要先停止、再启动服务；旧记录不会被猜成成功。
