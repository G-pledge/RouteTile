#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::BPF_F_NO_PREALLOC,
    helpers::bpf_get_current_pid_tgid,
    macros::{cgroup_sock_addr, map},
    maps::HashMap,
    programs::SockAddrContext,
    BpfContext,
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

// 存储拦截到的连接事件（环形缓冲区）
#[map]
static EVENTS: aya_ebpf::maps::PerfEventArray<ConnEvent> = 
    aya_ebpf::maps::PerfEventArray::with_max_entries(1024, BPF_F_NO_PREALLOC);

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

    // 获取目标地址信息
    let sock_addr = unsafe { ctx.sock_addr.user_ip4 };
    let dst_addr = sock_addr.sin_addr;
    let dst_port = sock_addr.sin_port;

    info!(
        &ctx,
        "connect4: pid={} dst={}:{}", 
        pid,
        dst_addr,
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
    // TODO: 后续可以根据用户态规则决定是否拒绝（返回 0）
    Ok(1)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { core::hint::unreachable_unchecked() }
}
