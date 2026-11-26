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

🚧 项目初始化中

- [ ] 核心库（规则引擎、配置解析）
- [ ] eBPF 拦截程序
- [ ] 守护进程（代理转发、IPC）
- [ ] 命令行工具
- [ ] GUI（像素风格）

## License

MIT
