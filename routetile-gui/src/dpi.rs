//! 探测主屏分辨率与缩放因子。
//!
//! 像素字体只有在「字号 = 设计尺寸 × 整数倍」时才是锐利的，同时初始窗口大小
//! 应该按当前屏幕分辨率自适应（避免大屏显得过小、小屏超出桌面）。

use std::process::Command;

/// 探测到的主屏信息（物理像素宽高 + 缩放因子）。
#[derive(Debug, Clone, Copy)]
pub struct DisplayInfo {
    pub scale: f32,
    pub width_px: u32,
    pub height_px: u32,
}

impl DisplayInfo {
    /// 按当前主屏可用逻辑尺寸算出舒适的初始窗口逻辑宽高（约占屏幕 70% × 74%）。
    pub fn initial_logical_size(self) -> (f32, f32) {
        let scale = if self.scale > 0.0 { self.scale } else { 1.0 };
        let logical_w = self.width_px as f32 / scale;
        let logical_h = self.height_px as f32 / scale;

        let min_w = (960.0 / scale).min(logical_w * 0.9);
        let max_w = 1800.0 / scale;
        let min_h = (660.0 / scale).min(logical_h * 0.88);
        let max_h = 1160.0 / scale;

        let w = (logical_w * 0.72).clamp(min_w, max_w.max(min_w));
        let h = (logical_h * 0.76).clamp(min_h, max_h.max(min_h));
        (w.round(), h.round())
    }

    /// 窗口允许缩小的最小逻辑尺寸，防止拖太窄导致控件不可点。
    pub fn min_logical_size(self) -> (f32, f32) {
        let scale = if self.scale > 0.0 { self.scale } else { 1.0 };
        ((720.0 / scale).round(), (520.0 / scale).round())
    }
}

/// 探测主屏分辨率和缩放因子；任何探测失败时回落到安全默认值。
pub fn detect_display() -> DisplayInfo {
    let env_scale = from_env();

    if let Some((k_scale, w, h)) = from_kscreen() {
        return DisplayInfo {
            scale: env_scale.unwrap_or(k_scale),
            width_px: w,
            height_px: h,
        };
    }

    let scale = env_scale
        .or_else(from_kwinrc)
        .or_else(from_gnome)
        .unwrap_or(1.0);
    let (width_px, height_px) = from_xrandr().unwrap_or((1920, 1080));

    DisplayInfo {
        scale,
        width_px,
        height_px,
    }
}

/// 手动指定：`ROUTETILE_SCALE=1.25`。
fn from_env() -> Option<f32> {
    sane(std::env::var("ROUTETILE_SCALE").ok()?.trim().parse().ok()?)
}

/// KDE：`kscreen-doctor -j` 返回所有启用的屏幕（含主屏分辨率与缩放因子）。
fn from_kscreen() -> Option<(f32, u32, u32)> {
    let output = Command::new("kscreen-doctor").arg("-j").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let json = String::from_utf8(output.stdout).ok()?;
    parse_kscreen_json(&json)
}

fn parse_kscreen_json(json: &str) -> Option<(f32, u32, u32)> {
    let root: serde_json::Value = serde_json::from_str(json).ok()?;
    let outputs = root.get("outputs")?.as_array()?;

    // 优先选已启用且 priority 最小（主屏）的输出
    let mut best: Option<(u64, f32, u32, u32)> = None;
    for out in outputs {
        if !out.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let scale = out
            .get("scale")
            .and_then(|v| v.as_f64())
            .and_then(|v| sane(v as f32))
            .unwrap_or(1.0);
        let width = out
            .get("size")
            .and_then(|s| s.get("width"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let height = out
            .get("size")
            .and_then(|s| s.get("height"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        if width < 640 || height < 480 {
            continue;
        }
        let priority = out
            .get("priority")
            .and_then(|v| v.as_u64())
            .unwrap_or(u64::MAX);
        if best.is_none_or(|(bp, _, _, _)| priority < bp) {
            best = Some((priority, scale, width, height));
        }
    }

    best.map(|(_, scale, w, h)| (scale, w, h))
}

/// X11 / 非 KDE 桌面兜底：从 `xrandr --current` 读当前屏幕分辨率。
fn from_xrandr() -> Option<(u32, u32)> {
    let output = Command::new("xrandr").arg("--current").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    for line in text.lines() {
        if let Some(pos) = line.find("current ") {
            let rest = &line[pos + "current ".len()..];
            let mut parts = rest.split_whitespace();
            let w: u32 = parts.next()?.parse().ok()?;
            let _x = parts.next()?;
            let h: u32 = parts.next()?.trim_end_matches(',').parse().ok()?;
            if w >= 640 && h >= 480 {
                return Some((w, h));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 解析_kscreen_json_优先取主屏() {
        let json = r#"{
            "outputs": [
                {"enabled": true, "priority": 2, "scale": 1.0, "size": {"width": 1920, "height": 1080}},
                {"enabled": true, "priority": 1, "scale": 1.25, "size": {"width": 2560, "height": 1440}},
                {"enabled": false, "priority": 0, "scale": 2.0, "size": {"width": 3840, "height": 2160}}
            ]
        }"#;
        assert_eq!(parse_kscreen_json(json), Some((1.25, 2560, 1440)));
    }

    #[test]
    fn 不同屏幕自动算出合理初始窗口尺寸() {
        let qhd = DisplayInfo {
            scale: 1.25,
            width_px: 2560,
            height_px: 1440,
        };
        let (w, h) = qhd.initial_logical_size();
        assert!((1300.0..=1500.0).contains(&w), "2K 屏宽应在合理区间: {w}");
        assert!((800.0..=950.0).contains(&h), "2K 屏高应在合理区间: {h}");

        let small = DisplayInfo {
            scale: 1.0,
            width_px: 1366,
            height_px: 768,
        };
        let (sw, sh) = small.initial_logical_size();
        assert!(sw < 1366.0 && sh < 768.0, "小屏不能超出屏幕: {sw}x{sh}");
    }
}
