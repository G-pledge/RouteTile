# RouteTile

基于 eBPF 和 cgroup 的 Linux 进程级 TCP/UDP 代理工具，可按程序、目标地址和端口匹配规则。

## 特性

- **内核连接观测与透明接管**：使用 eBPF 观测连接，配合 nftables（TCP redirect + UDP TPROXY）将流量送入本地中继
- **细粒度规则**：按域名、IP、CIDR、端口、进程分组配置路由策略
- **TCP + UDP 全接管**：TCP 支持直连、SOCKS5 / HTTP CONNECT 代理或拒绝；UDP（含 QUIC / DNS）支持直连、SOCKS5 UDP 代理或拒绝，并借助 DNS 缓存支持域名规则
- **现代架构**：daemon + CLI + GUI 分离设计，低权限 GUI，高性能 IPC

## 系统要求

- Linux 5.10+ (需要 BPF_PROG_TYPE_CGROUP_SOCK_ADDR 支持)
- x86_64 架构
- root 权限或 CAP_BPF + CAP_NET_ADMIN

## 架构

```
routetile-daemon (root)  ←→  routetile-cli (user)
       ↓                            
   eBPF 程序                  routetile-gui (user)
       ↓
   规则引擎 → 上游代理
```

## 开发状态

- [x] 核心库（规则引擎、配置解析）
- [x] eBPF 拦截程序
- [x] 守护进程（IPC、统计、配置热重载）
- [x] 命令行工具
- [x] GUI（8-bit 像素风格）
- [x] 真正的流量转发（TCP 含 TLS SNI / HTTP Host 嗅探；UDP 透明代理含 SOCKS5 UDP 与 DNS 缓存）
- [x] TCP / UDP 连接的进程归属（中继按本地和远端地址匹配进程 socket）

## 数据面怎么走

```
TCP connect() ──▶ nftables OUTPUT redirect ──┐
                                             ▼
UDP 发包 ──▶ nftables route 打标 → 策略路由 lo → prerouting TPROXY ──▶ 本地中继 127.0.0.1:12345
                                                                              ▲
                                                                       eBPF 连接观测
                                                                              │
                                             ├─ TCP: SO_ORIGINAL_DST / UDP: IP_ORIGDSTADDR 取回原始目标
                                             ├─ 嗅探 TLS SNI / HTTP Host 或 DNS 缓存反查域名
                                             ├─ 规则引擎判定（含进程归属反查）
                                             └─ 直连 / SOCKS5 (TCP+UDP) / HTTP CONNECT (TCP) → 双向搬运
```

为什么要 nftables：eBPF 的 connect 钩子能在内核里改写目标地址，但改写之后
用户态就拿不到「原始目标」了（钩子里没有可靠的关联键可以交给用户态）。
TCP 靠 netfilter NAT 重定向 + `SO_ORIGINAL_DST` 取回原始目标；UDP 靠 nftables TPROXY +
策略路由 + `IP_ORIGDSTADDR` 原样交付并透明伪造源地址回包。

防回环依赖中继出站 socket 的 `SO_MARK` 标记及 nftables 的回环/组播/广播放行。当前 root 用户流量默认放行；UDP 走代理需要上游为 SOCKS5 代理（HTTP 代理协议本身不支持 UDP）。IPv6 已包含处理路径，常规端到端验证仍以 IPv4 为主。

## GUI

图形界面走 8-bit 复古游戏风格：点阵中文字体、直角方块边框、高对比配色。

所有尺寸都按「设备像素」换算，屏幕缩放不是 1.0 也能保持锐利；
缩放因子会自动从 KDE / GNOME 配置里读，也可以用 `ROUTETILE_SCALE=1.25` 手动指定。

字体使用 [方舟像素字体（Ark Pixel Font）](https://github.com/TakWolf/ark-pixel-font)，授权见
`routetile-gui/assets/fonts/OFL.txt`（SIL Open Font License 1.1）。

## License

MIT
