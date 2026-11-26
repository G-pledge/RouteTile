//! 探测屏幕缩放因子。
//!
//! 像素字体只有在「字号 = 设计尺寸 × 整数倍」时才是锐利的。
//! 所以我们先问清楚屏幕缩放是多少，再把所有尺寸换算成整数设备像素。

use std::process::Command;

/// 探测当前屏幕缩放因子，失败时返回 1.0。
pub fn detect_scale() -> f32 {
    if let Some(scale) = from_env() {
        return scale;
    }

    if let Some(scale) = from_kscreen() {
        return scale;
    }

    if let Some(scale) = from_kwinrc() {
        return scale;
    }

    if let Some(scale) = from_gnome() {
        return scale;
    }

    1.0
}

/// 手动指定：`ROUTETILE_SCALE=1.25`。
fn from_env() -> Option<f32> {
    std::env::var("ROUTETILE_SCALE").ok()?.trim().parse().ok()
}

/// KDE：`kscreen-doctor -j` 的每个输出都带一个 `"scale": 1.25`。
fn from_kscreen() -> Option<f32> {
    let output = Command::new("kscreen-doctor").arg("-j").output().ok()?;
    if !output.status.success() {
        return None;
    }

    let json = String::from_utf8(output.stdout).ok()?;
    let needle = "\"scale\":";

    for line in json.lines() {
        if let Some(rest) = line.trim().strip_prefix(needle) {
            let value = rest.trim().trim_end_matches(',');
            if let Ok(scale) = value.parse::<f32>() {
                return sane(scale);
            }
        }
    }

    None
}

/// KDE 兜底：`~/.config/kwinrc` 里 `[Xwayland] Scale=1.25`。
fn from_kwinrc() -> Option<f32> {
    let home = std::env::var("HOME").ok()?;
    let text = std::fs::read_to_string(format!("{}/.config/kwinrc", home)).ok()?;

    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Scale=") {
            if let Ok(scale) = rest.trim().parse::<f32>() {
                return sane(scale);
            }
        }
    }

    None
}

/// GNOME：`text-scaling-factor`。
fn from_gnome() -> Option<f32> {
    let output = Command::new("gsettings")
        .args(["get", "org.gnome.desktop.interface", "text-scaling-factor"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }

    let text = String::from_utf8(output.stdout).ok()?;
    sane(text.trim().parse::<f32>().ok()?)
}

/// 过滤掉明显不合理的值。
fn sane(scale: f32) -> Option<f32> {
    if (0.5..=4.0).contains(&scale) {
        Some((scale * 100.0).round() / 100.0)
    } else {
        None
    }
}