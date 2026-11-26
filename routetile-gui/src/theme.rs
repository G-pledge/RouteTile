use iced::{
    widget::{button, column, container, row, scrollable, text},
    application, theme,
    color, 
    Background, Border, Color, Shadow, Theme, Vector,
};

/// 复古像素风格主题
pub fn pixel_theme() -> Theme {
    Theme::custom(
        String::from("Retro Pixel"),
        theme::Palette {
            background: color!(0x1a1a2e), // 深蓝黑色背景
            text: color!(0xeee5e9),       // 浅灰白色文字
            primary: color!(0x16213e),    // 主色：深蓝
            success: color!(0x0f3460),    // 成功：中蓝
            danger: color!(0x533483),     // 危险：紫色
        },
    )
}

/// 像素按钮样式
pub fn pixel_button_style(theme: &Theme, status: button::Status) -> button::Style {
    let palette = theme.palette();
    
    match status {
        button::Status::Active => button::Style {
            background: Some(Background::Color(color!(0x0f3460))),
            text_color: color!(0xeee5e9),
            border: Border {
                color: color!(0x533483),
                width: 2.0,
                radius: 0.0.into(), // 无圆角
            },
            shadow: Shadow::default(),
        },
        button::Status::Hovered => button::Style {
            background: Some(Background::Color(color!(0x533483))),
            text_color: color!(0xffffff),
            border: Border {
                color: color!(0xe94560),
                width: 2.0,
                radius: 0.0.into(),
            },
            shadow: Shadow::default(),
        },
        button::Status::Pressed => button::Style {
            background: Some(Background::Color(color!(0x16213e))),
            text_color: color!(0xeee5e9),
            border: Border {
                color: color!(0x0f3460),
                width: 2.0,
                radius: 0.0.into(),
            },
            shadow: Shadow::default(),
        },
        button::Status::Disabled => button::Style {
            background: Some(Background::Color(color!(0x2a2a3e))),
            text_color: color!(0x666666),
            border: Border {
                color: color!(0x333333),
                width: 2.0,
                radius: 0.0.into(),
            },
            shadow: Shadow::default(),
        },
    }
}

/// 像素容器样式
pub fn pixel_container_style(theme: &Theme) -> container::Style {
    container::Style {
        text_color: Some(color!(0xeee5e9)),
        background: Some(Background::Color(color!(0x1a1a2e))),
        border: Border {
            color: color!(0x0f3460),
            width: 1.0,
            radius: 0.0.into(),
        },
        shadow: Shadow::default(),
    }
}
