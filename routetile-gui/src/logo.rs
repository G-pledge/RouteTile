//! RouteTile 8-bit 像素风软件 Logo：
//!
//! 16×16 基础像素网格（按整数倍无损放大，永远锐利不糊）：
//! - 复古深紫蓝方砖底座 + 亮紫/金双层高对比边框（呼应 RouteTile 名字里的 Tile）
//! - 左侧金色输入路线进入中央路由菱形节点，向右分叉为两条路径：
//!   上方电光青箭头（代理分流）+ 下方薄荷绿箭头（直连）
//! - 系统托盘版本可在右下角叠加实时状态灯（绿灯运行中 / 灰灯未运行）。

/// 基础像素网格尺寸（16×16）。
pub const GRID: usize = 16;

/// 16×16 像素画（对称双路分流方砖）：
/// - 外框：8-bit 立体紫砖（上/左亮紫高光 `l`，下/右暗紫阴影 `p`，深紫黑描边 `k`）
/// - 左侧金色输入线接入中央发光路由节点（白芯 `w` + 金框 `g`）
/// - 右上电光青箭头（代理分流）+ 右下薄荷绿箭头（直连）
pub const LOGO_GRID: [&str; GRID] = [
    ".kkkkkkkkkkkkkk.",
    "kllllllllllllppk",
    "klbbbbbbbbcbbbpk",
    "klbbbbbbbbccbbpk",
    "klbbbbbccccccbpk",
    "klbbbbccbbccbbpk",
    "klbbbggbbbcbbbpk",
    "klbgggwgbbbbbbpk",
    "klbgggwgbbbbbbpk",
    "klbbbggbbbmbbbpk",
    "klbbbbmmbbmmbbpk",
    "klbbbbbmmmmmmbpk",
    "klbbbbbbbbmmbbpk",
    "klbbbbbbbbmbbbpk",
    "kppppppppppppppk",
    ".kkkkkkkkkkkkkk.",
];

/// 系统托盘右下角状态灯。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayBadge {
    None,
    Running,
    Stopped,
}

fn color_rgba(ch: u8) -> [u8; 4] {
    match ch {
        b'k' => [0x0c, 0x0b, 0x16, 0xff],
        b'b' => [0x16, 0x14, 0x28, 0xff],
        b'd' => [0x0e, 0x0c, 0x1d, 0xff],
        b'p' => [0x5a, 0x49, 0x9e, 0xff],
        b'l' => [0x85, 0x71, 0xd9, 0xff],
        b'g' => [0xff, 0xd7, 0x5e, 0xff],
        b'c' => [0x5e, 0xd4, 0xff, 0xff],
        b'm' => [0x4e, 0xe2, 0xb5, 0xff],
        b'w' => [0xf2, 0xef, 0xff, 0xff],
        _ => [0x00, 0x00, 0x00, 0x00],
    }
}

/// 生成 `16 * scale` 见方的 RGBA8 像素数据（供窗口图标与界面内 Image 使用）。
pub fn render_rgba(scale: usize, badge: TrayBadge) -> (u32, u32, Vec<u8>) {
    let scale = scale.max(1);
    let size = GRID * scale;
    let mut out = vec![0u8; size * size * 4];

    for (gy, row) in LOGO_GRID.iter().enumerate() {
        let bytes = row.as_bytes();
        for (gx, &ch) in bytes.iter().enumerate() {
            let rgba = overlay_badge(gx, gy, color_rgba(ch), badge);
            for dy in 0..scale {
                for dx in 0..scale {
                    let px = gx * scale + dx;
                    let py = gy * scale + dy;
                    let idx = (py * size + px) * 4;
                    out[idx..idx + 4].copy_from_slice(&rgba);
                }
            }
        }
    }

    (size as u32, size as u32, out)
}

/// 生成 `16 * scale` 见方的 ARGB32（大端网络字节序）像素数据，供 KDE StatusNotifierItem 托盘使用。
pub fn render_argb32(scale: usize, badge: TrayBadge) -> (i32, i32, Vec<u8>) {
    let (w, h, rgba) = render_rgba(scale, badge);
    let mut argb = Vec::with_capacity(rgba.len());
    for px in rgba.chunks_exact(4) {
        argb.push(px[3]); // A
        argb.push(px[0]); // R
        argb.push(px[1]); // G
        argb.push(px[2]); // B
    }
    (w as i32, h as i32, argb)
}

/// 在右下角叠加一个带深色描边的 4×4 像素状态点（仅托盘使用）。
fn overlay_badge(gx: usize, gy: usize, base: [u8; 4], badge: TrayBadge) -> [u8; 4] {
    if badge == TrayBadge::None {
        return base;
    }
    if gx >= 11 && gy >= 11 {
        let on_border = gx == 11 || gy == 11 || gx == 15 || gy == 15;
        if on_border {
            return [0x0c, 0x0b, 0x16, 0xff];
        }
        return match badge {
            TrayBadge::Running => [0x4e, 0xe2, 0xb5, 0xff], // 薄荷绿（在线）
            TrayBadge::Stopped => [0x8b, 0x84, 0xb0, 0xff], // 灰紫（未运行）
            TrayBadge::None => base,
        };
    }
    base
}

/// 生成 iced 窗口图标（64×64）。
pub fn window_icon() -> Option<iced::window::Icon> {
    let (w, h, rgba) = render_rgba(4, TrayBadge::None);
    iced::window::icon::from_rgba(rgba, w, h).ok()
}

/// 生成界面标题栏里的像素 Logo 图像句柄（32×32，配合 Nearest 采样永远锐利，全局缓存避免每帧重建）。
pub fn header_image_handle() -> iced::widget::image::Handle {
    static HANDLE: std::sync::OnceLock<iced::widget::image::Handle> = std::sync::OnceLock::new();
    HANDLE
        .get_or_init(|| {
            let (w, h, rgba) = render_rgba(2, TrayBadge::None);
            iced::widget::image::Handle::from_pixels(w, h, rgba)
        })
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 像素画每行都是_16_列() {
        for row in LOGO_GRID {
            assert_eq!(row.len(), GRID);
        }
    }

    #[test]
    fn 渲染尺寸和格式正确() {
        let (w, h, rgba) = render_rgba(4, TrayBadge::None);
        assert_eq!((w, h), (64, 64));
        assert_eq!(rgba.len(), 64 * 64 * 4);

        let (tw, th, argb) = render_argb32(3, TrayBadge::Running);
        assert_eq!((tw, th), (48, 48));
        assert_eq!(argb.len(), 48 * 48 * 4);
        assert!(window_icon().is_some());
    }

    #[test]
    fn 托盘在线与离线徽章颜色不同() {
        let (_, _, run) = render_rgba(1, TrayBadge::Running);
        let (_, _, stop) = render_rgba(1, TrayBadge::Stopped);
        // (13, 13) 位于右下角状态灯中心
        let idx = (13 * GRID + 13) * 4;
        assert_eq!(&run[idx..idx + 4], &[0x4e, 0xe2, 0xb5, 0xff]);
        assert_eq!(&stop[idx..idx + 4], &[0x8b, 0x84, 0xb0, 0xff]);
    }
}
