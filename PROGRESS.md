# RouteTile 开发进度

## 已完成 ✅

### 第一阶段：项目初始化和核心架构（2024-11-26）

1. **routetile-core** - 核心库
   - ✅ 配置文件解析（TOML 格式）
   - ✅ 规则引擎（域名/IP/CIDR/端口匹配）
   - ✅ 类型定义（连接信息、代理动作、协议）
   - ✅ 单元测试（规则匹配逻辑）

2. **routetile-bpf** - eBPF 程序
   - ✅ cgroup sock_addr hook 框架
   - ✅ connect4 事件捕获
   - ✅ perf event 通信机制
   - ⚠️  待编译（需要 bpf-linker）

3. **routetile-daemon** - 守护进程
   - ✅ BPF 管理器（加载/附加/事件循环）
   - ✅ IPC 服务器（Unix socket）
   - ✅ 命令行参数解析
   - ⚠️  代理转发逻辑（待实现）

4. **routetile-cli** - 命令行工具
   - ✅ start/stop/status/reload 子命令
   - ✅ 配置文件生成器

## 下一步工作 🚧

### 第二阶段：BPF 编译和代理转发（预计 2-3 周）

1. **编译 BPF 程序**
   ```bash
   # 安装工具链
   cargo install bpf-linker
   rustup target add bpfel-unknown-none
   
   # 编译
   ./build-bpf.sh
   ```

2. **实现代理转发**
   - SOCKS5 客户端（tokio-socks）
   - HTTP CONNECT 代理
   - 连接池管理
   - 错误处理和重试

3. **完善 IPC 通信**
   - 定义消息协议（查询状态、修改配置、热重载）
   - 实时推送连接统计
   - CLI 和 daemon 交互

4. **集成测试**
   - 在测试 cgroup 中运行目标程序
   - 验证规则匹配准确性
   - 测试代理转发功能

### 第三阶段：GUI（预计 3-4 周）

1. **routetile-gui** - iced 图形界面
   - 配置编辑器（规则/代理可视化管理）
   - 实时监控面板（连接列表、流量统计）
   - 控制台（启动/停止/日志查看）
   - 像素风格主题

## 技术债务 📝

- [ ] daemon 中的 `include_bytes_aligned!` 路径需要实际的 BPF 编译产物
- [ ] 移除未使用的依赖（regex, trie-rs, serde_json 等）
- [ ] IPv6 支持（当前只实现了 connect4）
- [ ] UDP 代理（需要 recvfrom/sendto hook）
- [ ] DNS 解析时机优化

## 系统要求

- Linux 5.10+（BPF_PROG_TYPE_CGROUP_SOCK_ADDR）
- x86_64
- root 权限或 CAP_BPF + CAP_NET_ADMIN

## 快速开始

```bash
# 生成配置
cargo run --bin routetile-cli gen-config

# 编辑 config.toml 添加规则

# 运行 daemon（需要编译 BPF 后）
sudo cargo run --bin routetile-daemon -- --config config.toml
```
