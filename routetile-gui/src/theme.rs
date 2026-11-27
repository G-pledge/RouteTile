//! 复古游戏（8-bit）像素风格主题。
//!
//! iced 0.12 只允许通过「自定义主题类型」改写控件外观，所以这里定义
//! `Pixel` 主题，并逐一实现各控件的 `StyleSheet`。
//!
//! 主题里带着屏幕缩放因子，所有线宽都按「设备像素」换算，
//! 保证边框永远是整数个物理像素，不会被插值糊掉。

use iced::widget::button;
use iced::widget::container::{self, StyleSheet as _};
use iced::widget::overlay::menu;
use iced::widget::{pick_list, rule, scrollable, text, text_input};
use iced::{Background, Border, Color, Shadow, Vector};

/// 8-bit 复古调色板。
pub mod pal {
    use iced::Color;

    /// 窗口底色（深紫黑）
    pub const BG: Color = Color::from_rgb(0.047, 0.043, 0.086);
    /// 面板底色
    pub const PANEL: Color = Color::from_rgb(0.086, 0.078, 0.157);
    /// 面板浅一档（标题栏、状态栏）
    pub const PANEL_ALT: Color = Color::from_rgb(0.125, 0.110, 0.224);
    /// 凹陷区域
    pub const INSET: Color = Color::from_rgb(0.031, 0.027, 0.063);
    /// 边框紫
    pub const BORDER: Color = Color::from_rgb(0.353, 0.286, 0.620);
    /// 边框暗紫
    pub const BORDER_DIM: Color = Color::from_rgb(0.220, 0.180, 0.400);
    /// 主文字（冷白）
    pub const TEXT: Color = Color::from_rgb(0.949, 0.937, 1.0);
    /// 次要文字（灰紫）
    pub const MUTED: Color = Color::from_rgb(0.545, 0.518, 0.690);
    /// 金币黄（强调色）
    pub const GOLD: Color = Color::from_rgb(1.0, 0.843, 0.369);
    /// 薄荷绿（运行中）
    pub const GREEN: Color = Color::from_rgb(0.306, 0.886, 0.710);
    /// 警示红
    pub const RED: Color = Color::from_rgb(1.0, 0.361, 0.424);
    /// 电光青
    pub const CYAN: Color = Color::from_rgb(0.369, 0.831, 1.0);
}

/// 像素主题。所有控件共用这一个 `Theme` 类型。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pixel {
    /// 屏幕缩放因子，用于把「设备像素」换算成逻辑像素。
    scale: f32,
}

impl Default for Pixel {
    fn default() -> Self {
        Self { scale: 1.0 }
    }
}

impl Pixel {
    pub fn new(scale: f32) -> Self {
        Self {
            scale: if scale > 0.0 { scale } else { 1.0 },
        }
    }

    /// 把设备像素换算成逻辑像素（`n` 是设备像素数）。
    pub fn dev(&self, n: f32) -> f32 {
        n / self.scale
    }

    /// 直角边框，宽度固定为 2 个设备像素。
    fn border(&self, color: Color) -> Border {
        Border {
            color,
            width: self.dev(2.0),
            radius: iced::border::Radius::from(0.0),
        }
    }

    /// 无边框。
    fn no_border(&self) -> Border {
        Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: iced::border::Radius::from(0.0),
        }
    }
}

/// 按钮种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ButtonKind {
    /// 主操作（金色描边）
    #[default]
    Primary,
    /// 次操作（紫色描边）
    Secondary,
    /// 当前选中的标签页
    TabActive,
    /// 未选中的标签页
    TabInactive,
    /// 危险操作（红色描边）
    Danger,
    /// 纯文字按钮样式
    Ghost,
}

/// 容器种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PanelKind {
    /// 透明，继承父级
    #[default]
    Base,
    /// 普通面板：紫框
    Panel,
    /// 凹陷面板：深底 + 暗框
    Inset,
    /// 顶部标题栏
    Header,
    /// 底部状态栏
    Status,
    /// 强调面板：金色框
    Accent,
    /// 弹窗：面板底 + 金色框 + 投影，压在其它内容之上
    Modal,
    /// 弹窗背后的遮罩
    Backdrop,
}

/// 下拉列表的样子。目前只有一种，留着这个枚举是为了以后能区分。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PickKind {
    #[default]
    Default,
}

/// 文字种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextKind {
    /// 跟随父级（默认）
    #[default]
    Inherit,
    /// 次要文字
    Muted,
    /// 金色强调
    Gold,
    /// 绿色（正常 / 运行中）
    Green,
    /// 红色（错误 / 停止）
    Red,
    /// 青色
    Cyan,
}

impl button::StyleSheet for Pixel {
    type Style = ButtonKind;

    fn active(&self, style: &Self::Style) -> button::Appearance {
        let (bg, fg, border_color, has_border) = match style {
            ButtonKind::Primary => (pal::PANEL_ALT, pal::GOLD, pal::GOLD, true),
            ButtonKind::Secondary => (pal::PANEL, pal::TEXT, pal::BORDER, true),
            ButtonKind::TabActive => (pal::GOLD, pal::INSET, pal::GOLD, true),
            ButtonKind::TabInactive => (pal::PANEL_ALT, pal::MUTED, pal::BORDER_DIM, true),
            ButtonKind::Danger => (pal::PANEL_ALT, pal::RED, pal::RED, true),
            ButtonKind::Ghost => (pal::PANEL, pal::CYAN, pal::PANEL, false),
        };

        button::Appearance {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: if has_border {
                self.border(border_color)
            } else {
                self.no_border()
            },
            shadow_offset: Vector::new(0.0, 0.0),
            shadow: Shadow::default(),
        }
    }

    fn hovered(&self, style: &Self::Style) -> button::Appearance {
        let (bg, fg, border_color) = match style {
            ButtonKind::Primary => (pal::GOLD, pal::INSET, pal::GOLD),
            ButtonKind::Secondary => (pal::BORDER_DIM, pal::TEXT, pal::GOLD),
            ButtonKind::TabActive => (pal::GOLD, pal::INSET, pal::GOLD),
            ButtonKind::TabInactive => (pal::BORDER_DIM, pal::TEXT, pal::BORDER),
            ButtonKind::Danger => (pal::RED, pal::INSET, pal::GOLD),
            ButtonKind::Ghost => (pal::PANEL_ALT, pal::GOLD, pal::PANEL),
        };

        button::Appearance {
            background: Some(Background::Color(bg)),
            text_color: fg,
            border: self.border(border_color),
            shadow_offset: Vector::new(0.0, 0.0),
            shadow: Shadow::default(),
        }
    }

    fn pressed(&self, style: &Self::Style) -> button::Appearance {
        button::Appearance {
            background: Some(Background::Color(pal::INSET)),
            text_color: pal::GOLD,
            border: self.border(pal::BORDER),
            // 内容下沉 2 个设备像素，模拟按键被压下去
            shadow_offset: Vector::new(0.0, self.dev(2.0)),
            shadow: Shadow::default(),
            ..self.active(style)
        }
    }

    fn disabled(&self, style: &Self::Style) -> button::Appearance {
        button::Appearance {
            background: Some(Background::Color(pal::INSET)),
            text_color: pal::BORDER_DIM,
            border: self.border(pal::BORDER_DIM),
            ..self.active(style)
        }
    }
}

impl text_input::StyleSheet for Pixel {
    type Style = ();

    fn active(&self, _style: &()) -> text_input::Appearance {
        text_input::Appearance {
            background: Background::Color(pal::INSET),
            border: self.border(pal::BORDER_DIM),
            icon_color: pal::MUTED,
        }
    }

    fn focused(&self, _style: &()) -> text_input::Appearance {
        text_input::Appearance {
            background: Background::Color(pal::INSET),
            border: self.border(pal::GOLD),
            icon_color: pal::GOLD,
        }
    }

    fn placeholder_color(&self, _style: &()) -> Color {
        pal::MUTED
    }

    fn value_color(&self, _style: &()) -> Color {
        pal::TEXT
    }

    fn disabled_color(&self, _style: &()) -> Color {
        pal::BORDER_DIM
    }

    fn selection_color(&self, _style: &()) -> Color {
        pal::BORDER
    }

    fn disabled(&self, style: &()) -> text_input::Appearance {
        let mut appearance = self.active(style);
        appearance.border = self.border(pal::BORDER_DIM);
        appearance
    }
}

impl container::StyleSheet for Pixel {
    type Style = PanelKind;

    fn appearance(&self, style: &Self::Style) -> container::Appearance {
        match style {
            PanelKind::Base => container::Appearance::default(),
            PanelKind::Panel => container::Appearance {
                text_color: Some(pal::TEXT),
                background: Some(Background::Color(pal::PANEL)),
                border: self.border(pal::BORDER),
                shadow: Shadow::default(),
            },
            PanelKind::Inset => container::Appearance {
                text_color: Some(pal::TEXT),
                background: Some(Background::Color(pal::INSET)),
                border: self.border(pal::BORDER_DIM),
                shadow: Shadow::default(),
            },
            PanelKind::Header => container::Appearance {
                text_color: Some(pal::TEXT),
                background: Some(Background::Color(pal::PANEL_ALT)),
                border: self.no_border(),
                shadow: Shadow::default(),
            },
            PanelKind::Status => container::Appearance {
                text_color: Some(pal::MUTED),
                background: Some(Background::Color(pal::PANEL_ALT)),
                border: self.no_border(),
                shadow: Shadow::default(),
            },
            PanelKind::Accent => container::Appearance {
                text_color: Some(pal::TEXT),
                background: Some(Background::Color(pal::PANEL)),
                border: self.border(pal::GOLD),
                shadow: Shadow::default(),
            },
            PanelKind::Modal => container::Appearance {
                text_color: Some(pal::TEXT),
                background: Some(Background::Color(pal::PANEL)),
                // 边框留给表单自己画，这里再加一圈就成了双线框
                border: Border::default(),
                // 像素风投影：硬边、不模糊，往右下错开一档
                shadow: Shadow {
                    color: Color::from_rgba(0.0, 0.0, 0.0, 0.65),
                    offset: Vector::new(0.0, self.dev(6.0)),
                    blur_radius: 0.0,
                },
            },
            PanelKind::Backdrop => container::Appearance {
                text_color: Some(pal::MUTED),
                background: Some(Background::Color(Color::from_rgba(0.0, 0.0, 0.0, 0.72))),
                border: Border::default(),
                shadow: Shadow::default(),
            },
        }
    }
}

impl text::StyleSheet for Pixel {
    type Style = TextKind;

    fn appearance(&self, style: Self::Style) -> text::Appearance {
        let color = match style {
            TextKind::Inherit => None,
            TextKind::Muted => Some(pal::MUTED),
            TextKind::Gold => Some(pal::GOLD),
            TextKind::Green => Some(pal::GREEN),
            TextKind::Red => Some(pal::RED),
            TextKind::Cyan => Some(pal::CYAN),
        };

        text::Appearance { color }
    }
}

impl scrollable::StyleSheet for Pixel {
    type Style = PanelKind;

    fn active(&self, _style: &Self::Style) -> scrollable::Appearance {
        scrollable::Appearance {
            container: container::StyleSheet::appearance(self, &PanelKind::Base),
            scrollbar: scrollable::Scrollbar {
                background: Some(Background::Color(pal::PANEL_ALT)),
                border: Border {
                    color: pal::BORDER_DIM,
                    width: self.dev(1.0),
                    radius: iced::border::Radius::from(0.0),
                },
                scroller: scrollable::Scroller {
                    color: pal::BORDER,
                    border: self.no_border(),
                },
            },
            gap: Some(Background::Color(pal::BG)),
        }
    }

    fn hovered(
        &self,
        _style: &Self::Style,
        _is_mouse_over_scrollbar: bool,
    ) -> scrollable::Appearance {
        scrollable::Appearance {
            container: container::StyleSheet::appearance(self, &PanelKind::Base),
            scrollbar: scrollable::Scrollbar {
                background: Some(Background::Color(pal::PANEL_ALT)),
                border: Border {
                    color: pal::BORDER,
                    width: self.dev(1.0),
                    radius: iced::border::Radius::from(0.0),
                },
                scroller: scrollable::Scroller {
                    color: pal::GOLD,
                    border: self.no_border(),
                },
            },
            gap: Some(Background::Color(pal::BG)),
        }
    }
}

impl rule::StyleSheet for Pixel {
    type Style = ();

    fn appearance(&self, _style: &Self::Style) -> rule::Appearance {
        rule::Appearance {
            color: pal::BORDER_DIM,
            width: self.dev(2.0) as u16,
            radius: iced::border::Radius::from(0.0),
            fill_mode: rule::FillMode::Full,
        }
    }
}

impl pick_list::StyleSheet for Pixel {
    type Style = PickKind;

    fn active(&self, _style: &Self::Style) -> pick_list::Appearance {
        pick_list::Appearance {
            text_color: pal::TEXT,
            placeholder_color: pal::MUTED,
            handle_color: pal::GOLD,
            background: Background::Color(pal::INSET),
            border: self.border(pal::BORDER_DIM),
        }
    }

    fn hovered(&self, _style: &Self::Style) -> pick_list::Appearance {
        pick_list::Appearance {
            text_color: pal::TEXT,
            placeholder_color: pal::MUTED,
            handle_color: pal::GOLD,
            background: Background::Color(pal::INSET),
            border: self.border(pal::BORDER),
        }
    }
}

impl menu::StyleSheet for Pixel {
    type Style = PickKind;

    fn appearance(&self, _style: &Self::Style) -> menu::Appearance {
        menu::Appearance {
            text_color: pal::TEXT,
            background: Background::Color(pal::PANEL),
            border: self.border(pal::BORDER),
            // 选中的那一项反白：金字底黑字，跟激活的页签一个道理
            selected_text_color: pal::BG,
            selected_background: Background::Color(pal::GOLD),
        }
    }
}

impl iced::application::StyleSheet for Pixel {
    type Style = ();

    fn appearance(&self, _style: &Self::Style) -> iced::application::Appearance {
        iced::application::Appearance {
            background_color: pal::BG,
            text_color: pal::TEXT,
        }
    }
}