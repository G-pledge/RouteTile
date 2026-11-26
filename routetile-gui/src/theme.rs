use iced::{
    widget::button,
    Border, Color, Shadow, Theme, Background,
};

/// 复古像素风格主题
pub fn pixel_theme() -> Theme {
    Theme::TokyoNightStorm
}

/// 像素按钮样式
pub fn pixel_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg_color = match status {
        button::Status::Active => Color::from_rgb(0.06, 0.20, 0.38),
        button::Status::Hovered => Color::from_rgb(0.33, 0.26, 0.51),
        button::Status::Pressed => Color::from_rgb(0.09, 0.13, 0.24),
        button::Status::Disabled => Color::from_rgb(0.16, 0.16, 0.24),
    };
    
    let border_color = match status {
        button::Status::Active => Color::from_rgb(0.33, 0.26, 0.51),
        button::Status::Hovered => Color::from_rgb(0.91, 0.27, 0.38),
        button::Status::Pressed => Color::from_rgb(0.06, 0.20, 0.38),
        button::Status::Disabled => Color::from_rgb(0.20, 0.20, 0.20),
    };
    
    button::Style {
        background: Some(iced::Background::Color(bg_color)),
        text_color: Color::from_rgb(0.93, 0.90, 0.91),
        border: Border {
            color: border_color,
            width: 2.0,
            radius: 0.0.into(),
        },
        shadow: Shadow::default(),
    }
}
