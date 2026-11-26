use iced::{
    widget::{button, column, container, row, text},
    Application, Command, Element, Length, Settings, Theme, Size,
};

pub fn main() -> iced::Result {
    RouteTileGui::run(Settings {
        window: iced::window::Settings {
            size: Size::new(1024.0, 768.0),
            ..Default::default()
        },
        ..Default::default()
    })
}

#[derive(Debug, Clone)]
enum Message {
    TabSelected(Tab),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Dashboard,
    Rules,
    Connections,
    Logs,
}

struct RouteTileGui {
    current_tab: Tab,
}

impl Application for RouteTileGui {
    type Executor = iced::executor::Default;
    type Message = Message;
    type Theme = Theme;
    type Flags = ();

    fn new(_flags: ()) -> (Self, Command<Message>) {
        (
            Self {
                current_tab: Tab::Dashboard,
            },
            Command::none(),
        )
    }

    fn title(&self) -> String {
        String::from("RouteTile")
    }

    fn update(&mut self, message: Message) -> Command<Message> {
        match message {
            Message::TabSelected(tab) => {
                self.current_tab = tab;
            }
        }
        Command::none()
    }

    fn view(&self) -> Element<Message> {
        let tab_bar = row![
            tab_button("仪表盘", Tab::Dashboard, self.current_tab),
            tab_button("规则", Tab::Rules, self.current_tab),
            tab_button("连接", Tab::Connections, self.current_tab),
            tab_button("日志", Tab::Logs, self.current_tab),
        ]
        .spacing(10);

        let content = match self.current_tab {
            Tab::Dashboard => dashboard_view(),
            Tab::Rules => rules_view(),
            Tab::Connections => connections_view(),
            Tab::Logs => logs_view(),
        };

        let layout = column![tab_bar, content]
            .spacing(20)
            .padding(20);

        container(layout)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn theme(&self) -> Theme {
        Theme::Dark
    }
}

fn tab_button<'a>(label: &'a str, tab: Tab, current: Tab) -> Element<'a, Message> {
    let btn = button(text(label).size(16))
        .on_press(Message::TabSelected(tab))
        .padding(10);

    btn.into()
}

fn dashboard_view<'a>() -> Element<'a, Message> {
    column![
        text("RouteTile 守护进程").size(24),
        text("状态：运行中").size(16),
        text("活跃连接：0").size(16),
        text("已处理：0 个连接").size(16),
    ]
    .spacing(10)
    .into()
}

fn rules_view<'a>() -> Element<'a, Message> {
    column![
        text("规则管理").size(24),
        text("规则列表将在这里显示").size(16),
    ]
    .spacing(10)
    .into()
}

fn connections_view<'a>() -> Element<'a, Message> {
    column![
        text("实时连接").size(24),
        text("连接列表将在这里显示").size(16),
    ]
    .spacing(10)
    .into()
}

fn logs_view<'a>() -> Element<'a, Message> {
    column![
        text("日志").size(24),
        text("日志将在这里显示").size(16),
    ]
    .spacing(10)
    .into()
}
