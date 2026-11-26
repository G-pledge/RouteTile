# RouteTile

基于 eBPF 和 cgroup 的 Linux 进程级网络代理工具，支持复杂规则和全协议拦截。

## 特性

- **内核级拦截**：使用 eBPF 在内核网络栈拦截连接，支持静态链接程序
- **细粒度规则**：按域名、IP、CIDR、端口、进程分组配置路由策略
- **协议全覆盖**：支持 TCP/UDP，自动处理 HTTP/HTTPS/SOCKS5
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
- [x] 真正的流量转发（TCP，含 TLS SNI / HTTP Host 嗅探）
- [ ] UDP 转发
- [ ] 进程 PID 归属（内核钩子看得到，中继侧暂未关联）

## 数据面怎么走

```
进程 connect() ──▶ eBPF 钩子（观测，上报 pid/目标）
      │
      ▼
nftables 重定向（按 cgroup 匹配）──▶ 本地中继 127.0.0.1:12345
                                      │
                                      ├─ SO_ORIGINAL_DST 取回原始目标
                                      ├─ 嗅探 TLS SNI / HTTP Host（有域名规则时）
                                      ├─ 规则引擎判定
                                      └─ 直连 / SOCKS5 / HTTP CONNECT → 双向搬运
```

为什么要 nftables：eBPF 的 connect 钩子能在内核里改写目标地址，但改写之后
用户态就拿不到「原始目标」了（钩子里没有可靠的关联键可以交给用户态）。
只有 netfilter 的 NAT 重定向能保留原始目标，用户态再用 `SO_ORIGINAL_DST` 取回来。
所以分工是：eBPF 负责观测和上报，nftables 负责把流量引到中继，中继负责真正转发。

防回环有三道保险：中继自己的 socket 打 `SO_MARK` 标记、root 进程放行、回环地址放行。

## GUI

图形界面走 8-bit 复古游戏风格：点阵中文字体、直角方块边框、高对比配色。

所有尺寸都按「设备像素」换算，屏幕缩放不是 1.0 也能保持锐利；
缩放因子会自动从 KDE / GNOME 配置里读，也可以用 `ROUTETILE_SCALE=1.25` 手动指定。

字体使用 [方舟像素字体（Ark Pixel Font）](https://github.com/TakWolf/ark-pixel-font)，授权见
`routetile-gui/assets/fonts/OFL.txt`（SIL Open Font License 1.1）。

## License

MIT
