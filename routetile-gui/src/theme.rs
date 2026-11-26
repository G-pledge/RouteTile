use iced::Theme;

/// 复古像素风格主题
pub fn pixel_theme() -> Theme {
    Theme::TokyoNightStorm
}

/// 像素按钮样式 - 简化版本，先让它编译通过
pub fn pixel_button_style(_theme: &Theme, _status: iced::widget::button::Status) -> iced::widget::button::Style {
    iced::widget::button::Style::default()
}
