#!/usr/bin/env bash
# BPF 程序构建脚本

set -e

cd "$(dirname "$0")"

echo "==> 检查 BPF 编译环境..."

# 检查 bpf-linker
if ! command -v bpf-linker &> /dev/null; then
    echo "错误: 需要安装 bpf-linker"
    echo "运行: cargo install bpf-linker"
    exit 1
fi

# 检查 Rust 目标
if ! rustup target list --installed | grep -q "bpfel-unknown-none"; then
    echo "正在安装 Rust BPF 目标..."
    rustup target add bpfel-unknown-none
fi

echo "==> 编译 BPF 程序..."
cd routetile-bpf
cargo build --release

# 创建输出目录
mkdir -p ../target/bpf

# 复制编译产物
cp target/bpfel-unknown-none/release/routetile-bpf ../target/bpf/

echo "==> BPF 程序编译完成: target/bpf/routetile-bpf"
