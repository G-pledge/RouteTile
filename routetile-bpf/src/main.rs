#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_get_current_pid_tgid,
    macros::{cgroup_sock_addr, map},
    programs::SockAddrContext,
};
use aya_log_ebpf::info;

// 连接信息（发送给用户态）
#[repr(C)]
pub struct ConnEvent {
    pub pid: u32,
    pub dst_addr: u32,  // IPv4 地址（网络字节序）
    pub dst_port: u16,  // 端口（网络字节序）
    pub protocol: u8,   // IPPROTO_TCP = 6, IPPROTO_UDP = 17
}

// 存储拦截到的连接事件（perf 事件数组）
//
// 注意：PerfEventArray 的标志位只能是 0。
// BPF_F_NO_PREALLOC 只对哈希表有意义，传给 perf 事件数组会被内核以
// EINVAL 拒掉（表现为「failed to create map EVENTS ... Invalid argument」）。
#[map]
static EVENTS: aya_ebpf::maps::PerfEventArray<ConnEvent> =
    aya_ebpf::maps::PerfEventArray::new(0);

/// Hook connect() 系统调用
/// 在进程调用 connect() 时触发，可以获取目标地址和端口
#[cgroup_sock_addr(connect4)]
pub fn handle_connect4(ctx: SockAddrContext) -> i32 {
    match try_handle_connect4(ctx) {
        Ok(ret) => ret,
        Err(_) => 1, // 允许连接
    }
}

fn try_handle_connect4(ctx: SockAddrContext) -> Result<i32, i32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;

    // 获取目标地址信息（IPv4）
    // bpf_sock_addr 结构体布局复杂，直接按偏移读取
    let sock_addr_ptr = ctx.sock_addr as *const u8;
    
    // user_ip4 在偏移 24 字节处（4 字节 u32）
    // user_port 在偏移 28 字节处（4 字节 u32，实际用 u16）
    let dst_addr = unsafe { *(sock_addr_ptr.add(24) as *const u32) };
    let dst_port = unsafe { *(sock_addr_ptr.add(28) as *const u32) } as u16;

    info!(
        &ctx,
        "connect4: pid={} port={}", 
        pid,
        u16::from_be(dst_port)
    );

    // 发送事件到用户态
    let event = ConnEvent {
        pid,
        dst_addr,
        dst_port,
        protocol: 6, // TCP
    };

    EVENTS.output(&ctx, &event, 0);

    // 返回 1 表示允许连接继续
    Ok(1)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
